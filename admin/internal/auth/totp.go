package auth

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: RFC 6238 / RFC 4226 TOTP specifies HMAC-SHA1 for authenticator app compatibility
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/secrets"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	totpKeyFile     = "auth_totp.key"      //nolint:gosec // G101: relative state filename, not a credential
	totpNextKeyFile = "auth_totp.key.next" //nolint:gosec // G101: relative state filename, not a credential
	totpKeyLockFile = "auth_totp_key.lock" //nolint:gosec // G101: relative lock filename, not a credential
	totpEncFile     = "auth_totp.enc.json" //nolint:gosec // G101: relative encrypted store filename
	totpEncLockFile = "auth_totp.lock"     //nolint:gosec // G101: relative lock filename
	totpAADPrefix   = "totp:"
	totpRecordType  = "totp_secret"

	// TOTPSecretBytes is the RFC 6238 shared secret length (160 bits).
	TOTPSecretBytes = 20
	// TOTPPeriodSeconds is the RFC 6238 time-step duration.
	TOTPPeriodSeconds = 30
	// TOTPDigits is the number of digits in generated TOTP codes.
	TOTPDigits = 6
	// DefaultTOTPIssuer is shown in authenticator apps.
	DefaultTOTPIssuer = "LiteHTTPD"

	// TOTPPendingTTL limits how long an unconfirmed enrollment secret stays in memory.
	TOTPPendingTTL = 10 * time.Minute
	// MaxPendingTOTP caps concurrent in-memory TOTP enrollment states.
	MaxPendingTOTP = 64

	// RecoveryCodeCount is the fixed number of single-use recovery codes issued per enrollment/regen.
	RecoveryCodeCount = 8
	// RecoveryCodeBytes is the raw random entropy per recovery code (exact 80 bits).
	RecoveryCodeBytes = 10
	recoverySaltBytes = 16

	// MFAChallengeBytes is the random entropy length of an MFA challenge token.
	MFAChallengeBytes = 32
	// MFAChallengeTTL is how long a password-verified MFA challenge remains valid.
	MFAChallengeTTL = 5 * time.Minute
	// MFAChallengeMaxAttempts caps verification attempts per individual challenge.
	MFAChallengeMaxAttempts = 5
	// MaxMFAChallenges caps active in-memory MFA challenges.
	MaxMFAChallenges = 256
	// MFAAccountMaxFailures caps cumulative MFA failures per username across ALL challenges.
	MFAAccountMaxFailures = 10
	// MFAAccountWindow is the sliding window for MFAAccountMaxFailures.
	MFAAccountWindow = 15 * time.Minute
)

var (
	ErrTOTPAlreadyEnabled  = errors.New("TOTP is already enabled for this user")
	ErrTOTPNotEnabled      = errors.New("TOTP is not enabled for this user")
	ErrTOTPSetupMissing    = errors.New("no pending TOTP setup found or setup expired")
	ErrTOTPUnavailable     = errors.New("TOTP secret unavailable; contact an administrator to reset 2FA")
	ErrInvalidMFACode      = errors.New("invalid verification or recovery code")
	ErrInvalidMFAChallenge = errors.New("invalid or expired MFA challenge")

	base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)
)

// TOTPEnablePartialError is returned when TOTP has already been committed in
// users.json (and recovery codes were issued), but a post-commit step such as
// directory durability sync or rotated session creation failed.
// Callers must treat TOTP as enabled, present RecoveryCodes, and require
// re-authentication when SessionRotated is false.
type TOTPEnablePartialError struct {
	Err            error
	Committed      bool
	SessionRotated bool
	RecoveryCodes  []string
}

func (e *TOTPEnablePartialError) Error() string {
	return fmt.Sprintf("TOTP enabled but post-commit step failed: %v", e.Err)
}

func (e *TOTPEnablePartialError) Unwrap() error {
	return e.Err
}

// TOTPSetupResponse is returned by BeginTOTPSetup.
type TOTPSetupResponse struct {
	EnrollmentID string `json:"enrollment_id,omitempty"`
	SecretBase32 string `json:"secret_base32"`
	OTPAuthURI   string `json:"otpauth_uri"`
	QRSVG        string `json:"qr_svg"`
	ExpiresAt    string `json:"expires_at"`
}

// LoginResult is returned by AuthenticateLogin for both single-stage and two-stage MFA flows.
type LoginResult struct {
	MFARequired    bool
	ChallengeToken string
	ExpiresAt      time.Time
	RawCookie      string
	Session        *Session
	User           UserView
}

type pendingTOTPEntry struct {
	enrollmentID string
	secret       []byte
	userGen      uint64
	credVersion  uint64
	createdAt    time.Time
	expiresAt    time.Time
}

type mfaChallengeEntry struct {
	username    string
	userGen     uint64
	credVersion uint64
	originKey   string
	attempts    int
	createdAt   time.Time
	expiresAt   time.Time
}

type totpEncStore struct {
	SchemaVersion int             `json:"schema_version"`
	KeyVersion    int             `json:"key_version"`
	Records       []totpEncRecord `json:"records"`
}

type totpEncRecord struct {
	Username   string `json:"username"`
	KeyVersion int    `json:"key_version"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func toSecretRecords(recs []totpEncRecord) []secrets.Record {
	out := make([]secrets.Record, len(recs))
	for i, r := range recs {
		out[i] = secrets.Record{
			ID:         r.Username,
			Type:       totpRecordType,
			KeyVersion: r.KeyVersion,
			Nonce:      r.Nonce,
			Ciphertext: r.Ciphertext,
		}
	}
	return out
}

func (m *Manager) readTOTPEncStoreLocked() (totpEncStore, bool, error) {
	var es totpEncStore
	err := m.store.ReadJSON(totpEncFile, &es)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return totpEncStore{SchemaVersion: 1, KeyVersion: 1, Records: []totpEncRecord{}}, false, nil
		}
		return totpEncStore{}, false, err
	}
	if es.KeyVersion <= 0 {
		es.KeyVersion = 1
	}
	if es.Records == nil {
		es.Records = []totpEncRecord{}
	}
	return es, true, nil
}

func (m *Manager) writeTOTPEncStoreLocked(es totpEncStore) error {
	es.SchemaVersion = 1
	if es.KeyVersion <= 0 {
		es.KeyVersion = 1
	}
	if es.Records == nil {
		es.Records = []totpEncRecord{}
	}
	return m.store.WriteJSON(totpEncFile, es)
}

func (m *Manager) putTOTPSecretLocked(username string, rawSecret []byte) error {
	return m.totpBox.WithLocks(func() error {
		es, exists, err := m.readTOTPEncStoreLocked()
		if err != nil {
			return err
		}
		keyBytes, err := m.totpBox.LoadOrCreateKeyLocked(exists, toSecretRecords(es.Records))
		if err != nil {
			return err
		}
		nonceB64, ctB64, err := m.totpBox.Encrypt(keyBytes, username, totpRecordType, rawSecret)
		if err != nil {
			return err
		}
		newRec := totpEncRecord{
			Username:   username,
			KeyVersion: es.KeyVersion,
			Nonce:      nonceB64,
			Ciphertext: ctB64,
		}
		replaced := false
		for i := range es.Records {
			if es.Records[i].Username == username {
				es.Records[i] = newRec
				replaced = true
				break
			}
		}
		if !replaced {
			es.Records = append(es.Records, newRec)
		}
		return m.writeTOTPEncStoreLocked(es)
	})
}

func (m *Manager) loadTOTPSecretLocked(username string) ([]byte, error) {
	var raw []byte
	err := m.totpBox.WithLocks(func() error {
		es, exists, rerr := m.readTOTPEncStoreLocked()
		if rerr != nil {
			return rerr
		}
		if !exists {
			return store.ErrNotFound
		}
		keyBytes, kerr := m.totpBox.LoadKeyLocked(true, toSecretRecords(es.Records))
		if kerr != nil {
			return kerr
		}
		for _, rec := range es.Records {
			if rec.Username != username {
				continue
			}
			plain, derr := m.totpBox.Decrypt(keyBytes, secrets.Record{
				ID:         rec.Username,
				Type:       totpRecordType,
				KeyVersion: rec.KeyVersion,
				Nonce:      rec.Nonce,
				Ciphertext: rec.Ciphertext,
			})
			if derr != nil {
				return derr
			}
			raw = plain
			return nil
		}
		return store.ErrNotFound
	})
	return raw, err
}

func (m *Manager) deleteTOTPSecretBestEffortLocked(username string) error {
	return m.totpBox.WithLocks(func() error {
		es, exists, err := m.readTOTPEncStoreLocked()
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
		kept := make([]totpEncRecord, 0, len(es.Records))
		removed := false
		for _, rec := range es.Records {
			if rec.Username == username {
				removed = true
				continue
			}
			kept = append(kept, rec)
		}
		if !removed {
			return nil
		}
		es.Records = kept
		return m.writeTOTPEncStoreLocked(es)
	})
}

// RecoverPendingTOTPRotation finishes or cleans up any crash-interrupted auth_totp.key rotation.
func (m *Manager) RecoverPendingTOTPRotation() error {
	return m.totpBox.RecoverPendingRotation(func() ([]secrets.Record, bool, error) {
		es, exists, err := m.readTOTPEncStoreLocked()
		if err != nil {
			return nil, false, err
		}
		return toSecretRecords(es.Records), exists, nil
	})
}

func (m *Manager) totpEncFileExists() bool {
	_, err := os.Stat(m.store.Path(totpEncFile))
	return err == nil || !errors.Is(err, os.ErrNotExist)
}

func (m *Manager) hasPendingTOTPEnrollment(username string, now time.Time) bool {
	m.mfaMu.Lock()
	defer m.mfaMu.Unlock()
	m.prunePendingTOTPLocked(now)
	_, ok := m.pendingTOTP[username]
	return ok
}

func (m *Manager) rollbackTOTPSecretIfUncommittedLocked(username string) bool {
	diskUS, err := m.loadUsersStoreLocked()
	if err != nil {
		// Unreadable or ambiguous users.json: preserve the secret so we never lock out the account.
		return false
	}
	u, ok := diskUS.Users[username]
	if !ok {
		return false
	}
	if u.TOTPEnabled {
		return true
	}
	_ = m.deleteTOTPSecretBestEffortLocked(username) //nolint:errcheck // best-effort rollback of confirmed-uncommitted secret
	return false
}

// ReconcileTOTPState recovers pending key rotation and removes orphan encrypted TOTP
// secrets ONLY when users.json parses strictly into a non-empty valid user map and
// the target user is absent or has TOTPEnabled=false with no active enrollment.
// Users with TOTPEnabled=true whose secret is missing remain fail-closed!
func (m *Manager) ReconcileTOTPState() error {
	return m.store.LockFile(setupLock, func() error {
		if err := m.RecoverPendingTOTPRotation(); err != nil {
			return err
		}
		us, err := m.loadUsersStoreLocked()
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				consumed, cerr := m.isSetupConsumed()
				if cerr != nil {
					return cerr
				}
				if consumed || m.totpEncFileExists() {
					return ErrUsersStoreMissing
				}
				return nil
			}
			return err
		}
		if len(us.Users) == 0 {
			if m.totpEncFileExists() {
				return fmt.Errorf("%w: refusing to reconcile TOTP secrets against empty users map", ErrUsersStoreInvalid)
			}
			return nil
		}
		now := m.nowFn()
		return m.totpBox.WithLocks(func() error {
			es, exists, rerr := m.readTOTPEncStoreLocked()
			if rerr != nil {
				return rerr
			}
			if !exists {
				return nil
			}
			kept := make([]totpEncRecord, 0, len(es.Records))
			changed := false
			for _, rec := range es.Records {
				u, ok := us.Users[rec.Username]
				if (!ok || !u.TOTPEnabled) && !m.hasPendingTOTPEnrollment(rec.Username, now) {
					changed = true
					continue
				}
				kept = append(kept, rec)
			}
			if !changed {
				return nil
			}
			es.Records = kept
			return m.writeTOTPEncStoreLocked(es)
		})
	})
}

// GenerateTOTPSecret generates a 20-byte RFC 6238 random secret.
func GenerateTOTPSecret() ([]byte, error) {
	buf := make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// EncodeTOTPSecret encodes raw secret bytes as unpadded uppercase RFC 4648 Base32.
func EncodeTOTPSecret(raw []byte) string {
	return base32NoPad.EncodeToString(raw)
}

func computeHOTP(rawKey []byte, counter uint64, digits int) (string, error) {
	if len(rawKey) == 0 {
		return "", errors.New("TOTP key must not be empty")
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, rawKey)
	if _, err := mac.Write(msg[:]); err != nil {
		return "", err
	}
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	codeNum := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, codeNum%mod), nil
}

// ComputeTOTP computes the 6-digit RFC 6238 SHA-1 TOTP code for unixSec.
func ComputeTOTP(rawKey []byte, unixSec int64) (string, error) {
	if unixSec < 0 {
		return "", errors.New("timestamp must be non-negative")
	}
	return computeHOTP(rawKey, uint64(unixSec/TOTPPeriodSeconds), TOTPDigits)
}

// VerifyTOTPCode verifies a 6-digit code within +/-1 30s time step using constant-time
// comparison and enforces strict replay resistance (matchedStep > lastStep).
func VerifyTOTPCode(rawKey []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	norm := strings.TrimSpace(code)
	if len(norm) != TOTPDigits {
		return 0, false
	}
	for i := 0; i < len(norm); i++ {
		if norm[i] < '0' || norm[i] > '9' {
			return 0, false
		}
	}
	unixSec := now.Unix()
	if unixSec < 0 {
		return 0, false
	}
	curStep := unixSec / TOTPPeriodSeconds
	matched := false
	var bestStep int64
	for _, delta := range []int64{-1, 0, 1} {
		step := curStep + delta
		if step < 0 {
			continue
		}
		cand, err := computeHOTP(rawKey, uint64(step), TOTPDigits)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(norm), []byte(cand)) == 1 {
			matched = true
			bestStep = step
		}
	}
	if !matched || bestStep <= lastStep {
		return 0, false
	}
	return bestStep, true
}

// FormatOTPAuthURI builds the standard otpauth://totp URI for authenticator apps.
func FormatOTPAuthURI(issuer, username, secretBase32 string) string {
	if issuer == "" {
		issuer = DefaultTOTPIssuer
	}
	escIssuer := url.PathEscape(issuer)
	escUser := url.PathEscape(username)
	qIssuer := url.QueryEscape(issuer)
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
		escIssuer, escUser, secretBase32, qIssuer, TOTPDigits, TOTPPeriodSeconds)
}

// GenerateRecoveryCodes generates 8 single-use 80-bit recovery codes (XXXX-XXXX-XXXX-XXXX)
// and their independent 16B-salted SHA-256 hashes.
func GenerateRecoveryCodes() ([]string, []RecoveryCodeHash, error) {
	plain := make([]string, RecoveryCodeCount)
	hashes := make([]RecoveryCodeHash, RecoveryCodeCount)
	for i := 0; i < RecoveryCodeCount; i++ {
		var raw [RecoveryCodeBytes]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, nil, err
		}
		enc := base32NoPad.EncodeToString(raw[:]) // exact 16 uppercase Base32 chars (80 bits)
		plain[i] = fmt.Sprintf("%s-%s-%s-%s", enc[0:4], enc[4:8], enc[8:12], enc[12:16])

		var salt [recoverySaltBytes]byte
		if _, err := rand.Read(salt[:]); err != nil {
			return nil, nil, err
		}
		digest := hashRecoveryCode(salt[:], enc)
		hashes[i] = RecoveryCodeHash{
			SaltHex: hex.EncodeToString(salt[:]),
			HashHex: hex.EncodeToString(digest),
		}
	}
	return plain, hashes, nil
}

func normalizeRecoveryCode(code string) (string, bool) {
	var b strings.Builder
	b.Grow(16)
	for _, r := range code {
		if r == '-' || r == ' ' || r == '\t' {
			continue
		}
		if r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		if (r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7') {
			b.WriteRune(r)
			continue
		}
		return "", false
	}
	norm := b.String()
	if len(norm) != 16 {
		return "", false
	}
	return norm, true
}

func hashRecoveryCode(salt []byte, normalized string) []byte {
	h := sha256.New()
	//archcheck:ignore-err sha256 hash.Hash.Write never returns an error
	_, _ = h.Write(salt)
	//archcheck:ignore-err sha256 hash.Hash.Write never returns an error
	_, _ = h.Write([]byte(normalized))
	return h.Sum(nil)
}

func matchAndRemoveRecoveryCode(hashes []RecoveryCodeHash, input string) ([]RecoveryCodeHash, bool) {
	norm, ok := normalizeRecoveryCode(input)
	if !ok || len(hashes) == 0 {
		return hashes, false
	}
	matchedIdx := -1
	for i, h := range hashes {
		salt, err1 := hex.DecodeString(h.SaltHex)
		want, err2 := hex.DecodeString(h.HashHex)
		if err1 != nil || err2 != nil || len(salt) != recoverySaltBytes || len(want) != sha256.Size {
			continue
		}
		got := hashRecoveryCode(salt, norm)
		if subtle.ConstantTimeCompare(got, want) == 1 {
			matchedIdx = i
		}
	}
	if matchedIdx < 0 {
		return hashes, false
	}
	out := make([]RecoveryCodeHash, 0, len(hashes)-1)
	out = append(out, hashes[:matchedIdx]...)
	out = append(out, hashes[matchedIdx+1:]...)
	return out, true
}

func generateEnrollmentID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (m *Manager) readPendingTOTP(username, enrollmentID string, now time.Time) (pendingTOTPEntry, bool) {
	m.mfaMu.Lock()
	defer m.mfaMu.Unlock()
	m.prunePendingTOTPLocked(now)
	pend, ok := m.pendingTOTP[username]
	if !ok {
		return pendingTOTPEntry{}, false
	}
	if enrollmentID != "" && subtle.ConstantTimeCompare([]byte(pend.enrollmentID), []byte(enrollmentID)) != 1 {
		return pendingTOTPEntry{}, false
	}
	pend.secret = append([]byte(nil), pend.secret...)
	return pend, true
}

// BeginTOTPSetup creates an ephemeral in-memory TOTP enrollment secret (10m TTL,
// bound to an opaque EnrollmentID, UserGen, and CredVersion) and returns the Base32
// secret, otpauth URI, and QR SVG.
func (m *Manager) BeginTOTPSetup(username string) (TOTPSetupResponse, error) {
	username = strings.TrimSpace(username)
	us, err := m.loadUsersStoreLocked()
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return TOTPSetupResponse{}, ErrUserNotFound
		}
		return TOTPSetupResponse{}, err
	}
	u, ok := us.Users[username]
	if !ok {
		return TOTPSetupResponse{}, ErrUserNotFound
	}
	if !u.Enabled {
		return TOTPSetupResponse{}, ErrInvalidCreds
	}
	if u.TOTPEnabled {
		return TOTPSetupResponse{}, ErrTOTPAlreadyEnabled
	}

	raw, err := GenerateTOTPSecret()
	if err != nil {
		return TOTPSetupResponse{}, err
	}
	enrollID, err := generateEnrollmentID()
	if err != nil {
		return TOTPSetupResponse{}, err
	}
	secretB32 := EncodeTOTPSecret(raw)
	uri := FormatOTPAuthURI(DefaultTOTPIssuer, username, secretB32)
	qrSVG, err := GenerateQRCodeSVG(uri)
	if err != nil {
		return TOTPSetupResponse{}, err
	}

	var exp time.Time
	err = m.store.LockFile(setupLock, func() error {
		curUS, lerr := m.loadUsersStoreLocked()
		if lerr != nil {
			if errors.Is(lerr, store.ErrNotFound) {
				return ErrUserNotFound
			}
			return lerr
		}
		curU, exists := curUS.Users[username]
		if !exists {
			return ErrUserNotFound
		}
		if !curU.Enabled || curU.UserGen != u.UserGen || curU.CredVersion != u.CredVersion {
			return ErrInvalidCreds
		}
		if curU.TOTPEnabled {
			return ErrTOTPAlreadyEnabled
		}
		now := m.nowFn()
		exp = now.Add(TOTPPendingTTL)
		m.mfaMu.Lock()
		m.prunePendingTOTPLocked(now)
		if _, has := m.pendingTOTP[username]; !has && len(m.pendingTOTP) >= MaxPendingTOTP {
			evictOldestPendingTOTP(m.pendingTOTP)
		}
		m.pendingTOTP[username] = pendingTOTPEntry{
			enrollmentID: enrollID,
			secret:       raw,
			userGen:      curU.UserGen,
			credVersion:  curU.CredVersion,
			createdAt:    now,
			expiresAt:    exp,
		}
		m.mfaMu.Unlock()
		return nil
	})
	if err != nil {
		return TOTPSetupResponse{}, err
	}

	return TOTPSetupResponse{
		EnrollmentID: enrollID,
		SecretBase32: secretB32,
		OTPAuthURI:   uri,
		QRSVG:        qrSVG,
		ExpiresAt:    exp.Format(time.RFC3339),
	}, nil
}

// ConfirmTOTPEnable verifies the initial 6-digit code against the current pending secret,
// persists the encrypted secret FIRST, atomically enables TOTP and writes 8 recovery
// code hashes in users.json, revokes all prior sessions (anti-fixation), and issues a
// rotated brand-new session + CSRF token.
func (m *Manager) ConfirmTOTPEnable(username, code, currentSessionRawCookie, remoteIP, userAgent string) (rawCookie string, sess Session, recoveryCodes []string, err error) {
	return m.ConfirmTOTPEnableForEnrollment(username, "", code, currentSessionRawCookie, remoteIP, userAgent)
}

// ConfirmTOTPEnableForEnrollment behaves like ConfirmTOTPEnable and additionally binds
// confirmation to the opaque EnrollmentID returned by BeginTOTPSetup when non-empty.
func (m *Manager) ConfirmTOTPEnableForEnrollment(username, enrollmentID, code, currentSessionRawCookie, remoteIP, userAgent string) (rawCookie string, sess Session, recoveryCodes []string, err error) {
	username = strings.TrimSpace(username)
	_ = currentSessionRawCookie // all prior sessions for username are revoked and rotated

	pend, ok := m.readPendingTOTP(username, enrollmentID, m.nowFn())
	if !ok {
		return "", Session{}, nil, ErrTOTPSetupMissing
	}

	var plainCodes []string
	var enabledUser UserRecord
	var committedWithSyncErr error
	err = m.store.LockFile(setupLock, func() error {
		now := m.nowFn()
		curPend, stillOK := m.readPendingTOTP(username, pend.enrollmentID, now)
		if !stillOK || curPend.userGen != pend.userGen || curPend.credVersion != pend.credVersion {
			return ErrTOTPSetupMissing
		}
		if m.mfaAccountLimiter.IsLimited(username, now) {
			return ErrRateLimited
		}
		us, lerr := m.loadUsersStoreLocked()
		if lerr != nil {
			if errors.Is(lerr, store.ErrNotFound) {
				return ErrUserNotFound
			}
			return lerr
		}
		u, exists := us.Users[username]
		if !exists || !u.Enabled || u.UserGen != curPend.userGen || u.CredVersion != curPend.credVersion {
			return ErrTOTPSetupMissing
		}
		if u.TOTPEnabled {
			return ErrTOTPAlreadyEnabled
		}
		matchedStep, valid := VerifyTOTPCode(curPend.secret, code, now, 0)
		if !valid {
			if !m.mfaAccountLimiter.Allow(username, now) {
				return ErrRateLimited
			}
			return ErrInvalidMFACode
		}
		codes, hashes, gerr := GenerateRecoveryCodes()
		if gerr != nil {
			return gerr
		}
		// Step 1: Write encrypted TOTP secret FIRST.
		if serr := m.putTOTPSecretLocked(username, curPend.secret); serr != nil {
			return serr
		}
		// Step 2: Atomically update users.json; only roll back secret when confirmed uncommitted.
		u.TOTPEnabled = true
		u.TOTPLastStep = matchedStep
		u.RecoveryCodeHashes = hashes
		if u.CredVersion == 0 {
			u.CredVersion = 1
		}
		u.CredVersion++
		u.UpdatedAt = now.Format(time.RFC3339)
		us.Users[username] = u
		if werr := m.writeUsersStoreLocked(us); werr != nil {
			if m.rollbackTOTPSecretIfUncommittedLocked(username) {
				plainCodes = codes
				enabledUser = u
				committedWithSyncErr = werr
				return nil
			}
			return werr
		}
		plainCodes = codes
		enabledUser = u
		return nil
	})
	if err != nil {
		return "", Session{}, nil, err
	}

	m.mfaAccountLimiter.Reset(username)
	m.clearUserMFATransient(username)
	// Step 3: Revoke all old sessions (anti-fixation) and issue rotated fresh session.
	m.RevokeUserSessions(username)
	if committedWithSyncErr != nil {
		return "", Session{}, plainCodes, &TOTPEnablePartialError{
			Err:            committedWithSyncErr,
			Committed:      true,
			SessionRotated: false,
			RecoveryCodes:  plainCodes,
		}
	}
	rawCookie, sess, serr := m.createSessionForUser(enabledUser, remoteIP, userAgent, AuthMethodTOTP)
	if serr != nil {
		return "", Session{}, plainCodes, &TOTPEnablePartialError{
			Err:            serr,
			Committed:      true,
			SessionRotated: false,
			RecoveryCodes:  plainCodes,
		}
	}
	return rawCookie, sess, plainCodes, nil
}

// DisableTOTP verifies currentPassword and a valid TOTP or recovery code, disables
// TOTP in users.json FIRST (bumps CredVersion so running daemons kick sessions),
// and THEN deletes the encrypted secret from auth_totp.enc.json.
func (m *Manager) DisableTOTP(username, currentPassword, code string) error {
	username = strings.TrimSpace(username)
	snap, err := m.verifyPasswordSnapshot(username, currentPassword)
	if err != nil {
		return err
	}
	var secretErr error
	err = m.store.LockFile(setupLock, func() error {
		now := m.nowFn()
		if m.mfaAccountLimiter.IsLimited(username, now) {
			return ErrRateLimited
		}
		us, lerr := m.loadUsersStoreLocked()
		if lerr != nil {
			return lerr
		}
		u, ok := us.Users[username]
		if !ok || !u.Enabled || u.UserGen != snap.UserGen || u.CredVersion != snap.CredVersion {
			return ErrInvalidCreds
		}
		if !u.TOTPEnabled {
			return ErrTOTPNotEnabled
		}
		_, _, _, verr := m.verifySecondFactorLocked(&u, code, now)
		if verr != nil {
			if errors.Is(verr, ErrInvalidMFACode) && !m.mfaAccountLimiter.Allow(username, now) {
				return ErrRateLimited
			}
			return verr
		}
		// Step 1: Atomically update users.json FIRST.
		u.TOTPEnabled = false
		u.TOTPLastStep = 0
		u.RecoveryCodeHashes = nil
		if u.CredVersion == 0 {
			u.CredVersion = 1
		}
		u.CredVersion++
		u.UpdatedAt = now.Format(time.RFC3339)
		us.Users[username] = u
		if werr := m.writeUsersStoreLocked(us); werr != nil {
			return werr
		}
		// Step 2: Delete secret AFTER users.json update.
		secretErr = m.deleteTOTPSecretBestEffortLocked(username)
		return nil
	})
	if err != nil {
		return err
	}
	m.mfaAccountLimiter.Reset(username)
	m.clearUserMFATransient(username)
	m.RevokeUserSessions(username)
	return secretErr
}

// RegenerateRecoveryCodes verifies currentPassword and a fresh TOTP code (not a recovery code),
// advances TOTPLastStep, replaces all recovery code hashes with 8 new 80-bit codes, and returns them once.
func (m *Manager) RegenerateRecoveryCodes(username, currentPassword, code string) ([]string, error) {
	username = strings.TrimSpace(username)
	snap, err := m.verifyPasswordSnapshot(username, currentPassword)
	if err != nil {
		return nil, err
	}
	var plainCodes []string
	err = m.store.LockFile(setupLock, func() error {
		now := m.nowFn()
		if m.mfaAccountLimiter.IsLimited(username, now) {
			return ErrRateLimited
		}
		us, lerr := m.loadUsersStoreLocked()
		if lerr != nil {
			return lerr
		}
		u, ok := us.Users[username]
		if !ok || !u.Enabled || u.UserGen != snap.UserGen || u.CredVersion != snap.CredVersion {
			return ErrInvalidCreds
		}
		if !u.TOTPEnabled {
			return ErrTOTPNotEnabled
		}
		rawKey, kerr := m.loadTOTPSecretLocked(username)
		if kerr != nil {
			return ErrTOTPUnavailable
		}
		matchedStep, valid := VerifyTOTPCode(rawKey, code, now, u.TOTPLastStep)
		if !valid {
			if !m.mfaAccountLimiter.Allow(username, now) {
				return ErrRateLimited
			}
			return ErrInvalidMFACode
		}
		codes, hashes, gerr := GenerateRecoveryCodes()
		if gerr != nil {
			return gerr
		}
		u.TOTPLastStep = matchedStep
		u.RecoveryCodeHashes = hashes
		u.UpdatedAt = now.Format(time.RFC3339)
		us.Users[username] = u
		if werr := m.writeUsersStoreLocked(us); werr != nil {
			return werr
		}
		plainCodes = codes
		return nil
	})
	if err != nil {
		return nil, err
	}
	m.mfaAccountLimiter.Reset(username)
	return plainCodes, nil
}

// AdminResetTOTP clears TOTP and recovery codes for username (used by admin API and
// root CLI break-glass reset-totp). Updates users.json FIRST (bumping CredVersion so
// cross-process daemons revoke sessions immediately), THEN deletes the encrypted secret.
func (m *Manager) AdminResetTOTP(username string) error {
	username = strings.TrimSpace(username)
	if err := validateUsername(username); err != nil {
		return err
	}
	var secretErr error
	err := m.store.LockFile(setupLock, func() error {
		now := m.nowFn()
		us, lerr := m.loadUsersStoreLocked()
		if lerr != nil {
			if errors.Is(lerr, store.ErrNotFound) {
				return ErrUserNotFound
			}
			return lerr
		}
		u, ok := us.Users[username]
		if !ok {
			return ErrUserNotFound
		}
		// Step 1: Update users.json FIRST.
		u.TOTPEnabled = false
		u.TOTPLastStep = 0
		u.RecoveryCodeHashes = nil
		if u.CredVersion == 0 {
			u.CredVersion = 1
		}
		u.CredVersion++
		u.UpdatedAt = now.Format(time.RFC3339)
		us.Users[username] = u
		if werr := m.writeUsersStoreLocked(us); werr != nil {
			return werr
		}
		// Step 2: Delete encrypted secret AFTER users.json update.
		secretErr = m.deleteTOTPSecretBestEffortLocked(username)
		return nil
	})
	if err != nil {
		return err
	}
	m.mfaAccountLimiter.Reset(username)
	m.clearUserMFATransient(username)
	m.RevokeUserSessions(username)
	return secretErr
}

// AuthenticateLogin performs stage-1 password verification (always running 600k PBKDF2
// for timing equalization even on nonexistent or disabled accounts). When TOTPEnabled is
// false, it creates and returns a session immediately. When TOTPEnabled is true, it
// verifies the secret exists (fail-closed) and returns a bound in-memory challenge token.
func (m *Manager) AuthenticateLogin(username, password, originKey, userAgent string) (LoginResult, error) {
	username = strings.TrimSpace(username)
	if m.isLoginBackoffActive(originKey, username, m.nowFn()) {
		return LoginResult{}, ErrRateLimited
	}
	snap, userExists, err := m.verifyPasswordSnapshotWithSemEx(username, password, m.acquireLoginPBKDF2, m.releaseLoginPBKDF2)
	if err != nil {
		if errors.Is(err, ErrInvalidCreds) && userExists {
			m.recordLoginFailure(originKey, username, m.nowFn())
		}
		return LoginResult{}, err
	}
	var now time.Time
	var verifiedUser UserRecord
	var mfaReq bool
	err = m.store.LockFile(setupLock, func() error {
		now = m.nowFn()
		us, lerr := m.loadUsersStoreLocked()
		if lerr != nil {
			return ErrInvalidCreds
		}
		u, ok := us.Users[username]
		if !ok || !u.Enabled || u.UserGen != snap.UserGen || u.CredVersion != snap.CredVersion {
			return ErrInvalidCreds
		}
		if u.TOTPEnabled {
			// Fail closed if TOTP is enabled but the encrypted secret is missing or corrupt.
			if _, kerr := m.loadTOTPSecretLocked(username); kerr != nil {
				return ErrTOTPUnavailable
			}
			mfaReq = true
			verifiedUser = u
			return nil
		}
		u.LastLoginAt = now.Format(time.RFC3339)
		us.Users[username] = u
		if werr := m.writeUsersStoreLocked(us); werr != nil {
			return werr
		}
		verifiedUser = u
		return nil
	})
	if err != nil {
		return LoginResult{}, err
	}
	if !mfaReq {
		m.resetLoginBackoff(originKey, username)
		rawCookie, sess, serr := m.createSessionForUser(verifiedUser, originKey, userAgent, AuthMethodPassword)
		if serr != nil {
			return LoginResult{}, serr
		}
		return LoginResult{
			RawCookie: rawCookie,
			Session:   &sess,
			User:      userToView(verifiedUser),
		}, nil
	}

	m.resetLoginBackoff(originKey, username)
	rawTok, exp, terr := m.issueMFAChallenge(verifiedUser, originKey, now)
	if terr != nil {
		return LoginResult{}, terr
	}
	return LoginResult{
		MFARequired:    true,
		ChallengeToken: rawTok,
		ExpiresAt:      exp,
	}, nil
}

func (m *Manager) issueMFAChallenge(u UserRecord, originKey string, now time.Time) (string, time.Time, error) {
	var raw [MFAChallengeBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, err
	}
	tok := base64.RawURLEncoding.EncodeToString(raw[:])
	key := hashSessionID(tok)
	exp := now.Add(MFAChallengeTTL)

	m.mfaMu.Lock()
	m.pruneMFAChallengesLocked(now)
	if len(m.mfaChallenges) >= MaxMFAChallenges {
		evictOldestMFAChallenge(m.mfaChallenges)
	}
	m.mfaChallenges[key] = mfaChallengeEntry{
		username:    u.Username,
		userGen:     u.UserGen,
		credVersion: u.CredVersion,
		originKey:   originKey,
		createdAt:   now,
		expiresAt:   exp,
	}
	m.mfaMu.Unlock()
	return tok, exp, nil
}

// VerifyMFAChallenge completes stage-2 MFA login atomically under setup.lock.
// Enforces per-account cross-challenge rate limiting, originKey binding, UserGen/CredVersion
// binding, strict TOTP replay rejection, single-use recovery code consumption, and
// single-winner concurrent challenge destruction.
func (m *Manager) VerifyMFAChallenge(challengeToken, code, originKey, userAgent string) (rawCookie string, sess Session, recoveryRemaining int, err error) {
	challengeToken = strings.TrimSpace(challengeToken)
	if challengeToken == "" {
		return "", Session{}, 0, ErrInvalidMFAChallenge
	}
	chKey := hashSessionID(challengeToken)
	now := m.nowFn()

	ch, ok := m.peekMFAChallenge(chKey, originKey, now)
	if !ok {
		return "", Session{}, 0, ErrInvalidMFAChallenge
	}
	if m.mfaAccountLimiter.IsLimited(ch.username, now) {
		return "", Session{}, 0, ErrRateLimited
	}

	var verifiedUser UserRecord
	var authMethod string
	err = m.store.LockFile(setupLock, func() error {
		now = m.nowFn()
		cur, stillOK := m.peekMFAChallenge(chKey, originKey, now)
		if !stillOK || cur.username != ch.username || cur.userGen != ch.userGen || cur.credVersion != ch.credVersion {
			return ErrInvalidMFAChallenge
		}
		if m.mfaAccountLimiter.IsLimited(cur.username, now) {
			return ErrRateLimited
		}
		us, lerr := m.loadUsersStoreLocked()
		if lerr != nil {
			m.deleteMFAChallenge(chKey)
			return ErrInvalidMFAChallenge
		}
		u, exists := us.Users[cur.username]
		if !exists || !u.Enabled || !u.TOTPEnabled || u.UserGen != cur.userGen || u.CredVersion != cur.credVersion {
			m.deleteMFAChallenge(chKey)
			return ErrInvalidMFAChallenge
		}

		method, step, remaining, verr := m.verifySecondFactorLocked(&u, code, now)
		if verr != nil {
			if errors.Is(verr, ErrInvalidMFACode) {
				m.recordMFAChallengeFailure(chKey)
				if !m.mfaAccountLimiter.Allow(cur.username, now) {
					return ErrRateLimited
				}
			}
			return verr
		}

		// Consume challenge atomically before persisting so concurrent replays fail.
		if !m.consumeMFAChallenge(chKey) {
			return ErrInvalidMFAChallenge
		}
		if method == AuthMethodTOTP {
			u.TOTPLastStep = step
		} else {
			u.RecoveryCodeHashes = remaining
		}
		u.LastLoginAt = now.Format(time.RFC3339)
		us.Users[u.Username] = u
		if werr := m.writeUsersStoreLocked(us); werr != nil {
			return werr
		}
		verifiedUser = u
		authMethod = method
		recoveryRemaining = len(u.RecoveryCodeHashes)
		return nil
	})
	if err != nil {
		return "", Session{}, 0, err
	}

	m.mfaAccountLimiter.Reset(verifiedUser.Username)
	rawCookie, sess, serr := m.createSessionForUser(verifiedUser, originKey, userAgent, authMethod)
	if serr != nil {
		return "", Session{}, recoveryRemaining, serr
	}
	return rawCookie, sess, recoveryRemaining, nil
}

func (m *Manager) verifySecondFactorLocked(u *UserRecord, code string, now time.Time) (method string, matchedStep int64, remaining []RecoveryCodeHash, err error) {
	trimmed := strings.TrimSpace(code)
	isSixDigits := isASCIIAllDigits(trimmed, TOTPDigits)

	if isSixDigits {
		rawKey, kerr := m.loadTOTPSecretLocked(u.Username)
		if kerr != nil {
			return "", 0, nil, ErrTOTPUnavailable
		}
		step, ok := VerifyTOTPCode(rawKey, trimmed, now, u.TOTPLastStep)
		if !ok {
			return "", 0, nil, ErrInvalidMFACode
		}
		return AuthMethodTOTP, step, u.RecoveryCodeHashes, nil
	}

	nextHashes, ok := matchAndRemoveRecoveryCode(u.RecoveryCodeHashes, trimmed)
	if !ok {
		return "", 0, nil, ErrInvalidMFACode
	}
	return AuthMethodRecoveryCode, u.TOTPLastStep, nextHashes, nil
}

func isASCIIAllDigits(s string, exactLen int) bool {
	if len(s) != exactLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (m *Manager) verifyPasswordSnapshot(username, password string) (UserRecord, error) {
	rec, _, err := m.verifyPasswordSnapshotWithSemEx(username, password, m.acquireAuthOpPBKDF2, m.releaseAuthOpPBKDF2)
	return rec, err
}

func (m *Manager) verifyPasswordSnapshotWithSemEx(username, password string, acquire func() error, release func()) (UserRecord, bool, error) {
	if err := acquire(); err != nil {
		return UserRecord{}, false, err
	}
	defer release()

	us, err := m.loadUsersStoreLocked()
	if err != nil {
		_, _ = pbkdf2.Key(sha256.New, password, m.dummySalt, PBKDF2Iterations, PBKDF2KeyLen) //nolint:errcheck // timing equalization
		return UserRecord{}, false, ErrInvalidCreds
	}
	rec, ok := us.Users[username]
	if !ok {
		_, _ = pbkdf2.Key(sha256.New, password, m.dummySalt, PBKDF2Iterations, PBKDF2KeyLen) //nolint:errcheck // timing equalization
		return UserRecord{}, false, ErrInvalidCreds
	}
	if !rec.Enabled {
		_, _ = pbkdf2.Key(sha256.New, password, m.dummySalt, PBKDF2Iterations, PBKDF2KeyLen) //nolint:errcheck // timing equalization
		return UserRecord{}, true, ErrInvalidCreds
	}
	salt, err1 := hex.DecodeString(rec.SaltHex)
	want, err2 := hex.DecodeString(rec.HashHex)
	iters := rec.Iterations
	if err1 != nil || err2 != nil || iters < 100000 || len(want) != PBKDF2KeyLen {
		_, _ = pbkdf2.Key(sha256.New, password, m.dummySalt, PBKDF2Iterations, PBKDF2KeyLen) //nolint:errcheck // timing equalization
		return UserRecord{}, true, ErrInvalidCreds
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iters, PBKDF2KeyLen)
	if err != nil || subtle.ConstantTimeCompare(got, want) != 1 {
		return UserRecord{}, true, ErrInvalidCreds
	}
	return rec, true, nil
}

func (m *Manager) peekMFAChallenge(chKey, originKey string, now time.Time) (mfaChallengeEntry, bool) {
	m.mfaMu.Lock()
	defer m.mfaMu.Unlock()
	m.pruneMFAChallengesLocked(now)
	ch, ok := m.mfaChallenges[chKey]
	if !ok || ch.attempts >= MFAChallengeMaxAttempts || ch.originKey != originKey {
		return mfaChallengeEntry{}, false
	}
	return ch, true
}

func (m *Manager) consumeMFAChallenge(chKey string) bool {
	m.mfaMu.Lock()
	defer m.mfaMu.Unlock()
	if _, ok := m.mfaChallenges[chKey]; !ok {
		return false
	}
	delete(m.mfaChallenges, chKey)
	return true
}

func (m *Manager) deleteMFAChallenge(chKey string) {
	m.mfaMu.Lock()
	delete(m.mfaChallenges, chKey)
	m.mfaMu.Unlock()
}

func (m *Manager) recordMFAChallengeFailure(chKey string) {
	m.mfaMu.Lock()
	defer m.mfaMu.Unlock()
	ch, ok := m.mfaChallenges[chKey]
	if !ok {
		return
	}
	ch.attempts++
	if ch.attempts >= MFAChallengeMaxAttempts {
		delete(m.mfaChallenges, chKey)
		return
	}
	m.mfaChallenges[chKey] = ch
}

func (m *Manager) clearUserMFATransient(username string) {
	m.mfaMu.Lock()
	delete(m.pendingTOTP, username)
	for k, ch := range m.mfaChallenges {
		if ch.username == username {
			delete(m.mfaChallenges, k)
		}
	}
	m.mfaMu.Unlock()
}

func (m *Manager) prunePendingTOTPLocked(now time.Time) {
	for k, v := range m.pendingTOTP {
		if !v.expiresAt.After(now) {
			delete(m.pendingTOTP, k)
		}
	}
}

func (m *Manager) pruneMFAChallengesLocked(now time.Time) {
	for k, v := range m.mfaChallenges {
		if !v.expiresAt.After(now) {
			delete(m.mfaChallenges, k)
		}
	}
}

func evictOldestPendingTOTP(m map[string]pendingTOTPEntry) {
	var oldestKey string
	var oldest time.Time
	for k, v := range m {
		if oldestKey == "" || v.createdAt.Before(oldest) {
			oldestKey = k
			oldest = v.createdAt
		}
	}
	if oldestKey != "" {
		delete(m, oldestKey)
	}
}

func evictOldestMFAChallenge(m map[string]mfaChallengeEntry) {
	var oldestKey string
	var oldest time.Time
	for k, v := range m {
		if oldestKey == "" || v.createdAt.Before(oldest) {
			oldestKey = k
			oldest = v.createdAt
		}
	}
	if oldestKey != "" {
		delete(m, oldestKey)
	}
}
