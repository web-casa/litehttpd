package accesslist

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// EdgeAuthModeOff disables native .htaccess Edge Auth directives on an AccessList.
	EdgeAuthModeOff = "off"
	// EdgeAuthModeNative emits managed # BEGIN LITEHTTPD-EDGE-AUTH directives in docRoot/.htaccess.
	EdgeAuthModeNative = "native"

	// EdgeJWTModeEdDSA verifies JWTs with an asymmetric Ed25519 public key embedded as eddsa:pub:<b64url>.
	EdgeJWTModeEdDSA = "eddsa"
	// EdgeJWTModeHS256File verifies JWTs with an external HS256 secret file strictly outside webroot.
	EdgeJWTModeHS256File = "hs256_file"

	// EdgeAuthBlockBegin marks the start of the managed native Edge Auth block in .htaccess.
	EdgeAuthBlockBegin = "# BEGIN LITEHTTPD-EDGE-AUTH"
	// EdgeAuthBlockEnd marks the end of the managed native Edge Auth block in .htaccess.
	EdgeAuthBlockEnd = "# END LITEHTTPD-EDGE-AUTH"

	// MaxEdgeAPIKeys matches the C parser cap of 64 EdgeApiKey entries per directory.
	MaxEdgeAPIKeys = 64

	maxEdgeHeaderLen   = 64
	maxEdgeLabelLen    = 32
	maxEdgeJWTPathLen  = 511
	maxEdgeJWTClaimLen = 256
	maxEdgeJWTLeeway   = 300
	maxEdgeRateLimitN  = 1000000
	maxEdgeRateLimitW  = 86400
)

var (
	edgeAPIKeyIDRE     = regexp.MustCompile(`^edgk_[a-f0-9]{8}$`)
	edgeAPIKeyLabelRE  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	edgeAPIKeyHeaderRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	edgeSHA256HexRE    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	edgeEdDSAPubKeyRE  = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// EdgeAPIKeyEntry stores a SHA-256 verifier hash for native EdgeApiKey authentication.
// Plaintext keys are never persisted; SHA256Hex is stripped by AccessList.Sanitized().
type EdgeAPIKeyEntry struct {
	ID        string `json:"id"`
	Label     string `json:"label,omitempty"`
	SHA256Hex string `json:"sha256_hex,omitempty"`
	RateLimit string `json:"rate_limit,omitempty"`
	Enabled   bool   `json:"enabled"`
	CreatedAt string `json:"created_at,omitempty"`
}

// CreatedEdgeAPIKey returns a newly generated native Edge API key secret exactly once.
type CreatedEdgeAPIKey struct {
	Entry  EdgeAPIKeyEntry `json:"entry"`
	Secret string          `json:"secret"`
}

// EdgeJWTConfig configures native EdgeJwtVerify directives.
// Symmetric HS256 secrets must NEVER be stored inline in access_lists.json or .htaccess;
// hs256_file mode references only an external secret file under <olsRoot>/conf/.
type EdgeJWTConfig struct {
	Enabled         bool   `json:"enabled"`
	Mode            string `json:"mode"`
	EdDSAPubKey     string `json:"eddsa_pub_key,omitempty"`
	HS256SecretFile string `json:"hs256_secret_file,omitempty"`
	HasHS256Secret  bool   `json:"has_hs256_secret,omitempty"`
	Issuer          string `json:"issuer,omitempty"`
	Audience        string `json:"audience,omitempty"`
	LeewaySec       int    `json:"leeway_sec,omitempty"`
	Header          string `json:"header,omitempty"`
}

func normalizeEdgeAuthMode(raw string) string {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		return EdgeAuthModeOff
	}
	return mode
}

// ValidateEdgeAPIKeyHeader validates an optional custom EdgeApiKeyHeader value.
// Empty string and "default" (case-insensitive) normalize to "".
func ValidateEdgeAPIKeyHeader(hdr string) (string, error) {
	trimmed := strings.TrimSpace(hdr)
	if trimmed == "" || strings.EqualFold(trimmed, "default") {
		return "", nil
	}
	if len(trimmed) > maxEdgeHeaderLen || !edgeAPIKeyHeaderRE.MatchString(trimmed) {
		return "", validationf("invalid edge_api_key_header %q (allowed: ^[A-Za-z0-9-]{1,64}$ or default)", hdr)
	}
	return trimmed, nil
}

// ValidateEdgeAPIKeyLabel validates an Edge API key label against ^[A-Za-z0-9._-]{1,32}$.
func ValidateEdgeAPIKeyLabel(label string) error {
	if !edgeAPIKeyLabelRE.MatchString(label) || len(label) > maxEdgeLabelLen {
		return validationf("invalid edge api key label %q (allowed: ^[A-Za-z0-9._-]{1,32}$)", label)
	}
	return nil
}

// ValidateEdgeAPIKeyRateLimit validates an optional <N>/<W>s rate limit with
// N in 1..1000000 and W in 1..86400, returning canonical "<N>/<W>s".
func ValidateEdgeAPIKeyRateLimit(rate string) (string, error) {
	trimmed := strings.TrimSpace(rate)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) < 4 || (trimmed[len(trimmed)-1] != 's' && trimmed[len(trimmed)-1] != 'S') {
		return "", validationf("invalid edge api key rate_limit %q (expected <N>/<W>s)", rate)
	}
	body := trimmed[:len(trimmed)-1]
	nStr, wStr, ok := strings.Cut(body, "/")
	if !ok || nStr == "" || wStr == "" || strings.ContainsRune(wStr, '/') {
		return "", validationf("invalid edge api key rate_limit %q (expected <N>/<W>s)", rate)
	}
	n, err := parseBoundedUint(nStr, 1, maxEdgeRateLimitN)
	if err != nil {
		return "", validationf("invalid edge api key rate_limit count in %q (must be 1..%d)", rate, maxEdgeRateLimitN)
	}
	w, err := parseBoundedUint(wStr, 1, maxEdgeRateLimitW)
	if err != nil {
		return "", validationf("invalid edge api key rate_limit window in %q (must be 1..%d)", rate, maxEdgeRateLimitW)
	}
	return strconv.Itoa(n) + "/" + strconv.Itoa(w) + "s", nil
}

func parseBoundedUint(s string, minVal, maxVal int) (int, error) {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, validationf("expected unsigned integer")
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < minVal || v > maxVal {
		return 0, validationf("integer out of bounds")
	}
	return v, nil
}

// ValidateEdgeEdDSAPubKey verifies a 43-char unpadded base64url canonical 32-byte Ed25519 public key.
func ValidateEdgeEdDSAPubKey(pk string) error {
	if !edgeEdDSAPubKeyRE.MatchString(pk) {
		return validationf("invalid eddsa_pub_key (must be 43-character unpadded base64url Ed25519 public key)")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(pk)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return validationf("invalid eddsa_pub_key (must decode canonically to 32 bytes)")
	}
	allZero := true
	for _, b := range raw {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return validationf("invalid eddsa_pub_key (all-zero public key rejected)")
	}
	return nil
}

// ValidateEdgeHS256SecretFile validates that an HS256 secret file path is an absolute,
// clean, whitespace-free path containing no ".." and scoped under a /conf/ directory.
// Callers with OLSRoot (such as site sync) must additionally enforce <olsRoot>/conf confinement
// and verify the path does not reside under docRoot.
func ValidateEdgeHS256SecretFile(p string) error {
	if len(p) < 2 || len(p) > maxEdgeJWTPathLen || p[0] != '/' {
		return validationf("invalid hs256_secret_file %q (must be absolute path of length 2..%d)", p, maxEdgeJWTPathLen)
	}
	if !isPrintableNoSpace(p, maxEdgeJWTPathLen) {
		return validationf("invalid hs256_secret_file %q (must contain only printable non-whitespace ASCII)", p)
	}
	if strings.Contains(p, "..") || strings.Contains(p, "//") {
		return validationf("invalid hs256_secret_file %q (must not contain '..' or '//')", p)
	}
	if !strings.Contains(p, "/conf/") {
		return validationf("invalid hs256_secret_file %q (must reside under OLS conf/ directory outside webroot)", p)
	}
	if strings.HasSuffix(p, "/") {
		return validationf("invalid hs256_secret_file %q (must point to a file, not a directory)", p)
	}
	return nil
}

func isPrintableNoSpace(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// ValidateEdgeJWTClaims validates optional EdgeJwtVerify claim/header metadata
// (issuer, audience, leeway_sec, header) and returns the normalized header value.
func ValidateEdgeJWTClaims(issuer, audience string, leewaySec int, header string) (string, error) {
	if issuer != "" {
		if !isPrintableNoSpace(issuer, maxEdgeJWTClaimLen) {
			return "", validationf("invalid edge_jwt issuer (must be 1..%d printable non-whitespace ASCII bytes)", maxEdgeJWTClaimLen)
		}
	}
	if audience != "" {
		if !isPrintableNoSpace(audience, maxEdgeJWTClaimLen) {
			return "", validationf("invalid edge_jwt audience (must be 1..%d printable non-whitespace ASCII bytes)", maxEdgeJWTClaimLen)
		}
	}
	if leewaySec < 0 || leewaySec > maxEdgeJWTLeeway {
		return "", validationf("invalid edge_jwt leeway_sec %d (must be 0..%d)", leewaySec, maxEdgeJWTLeeway)
	}
	if header != "" {
		trimmedHdr := strings.TrimSpace(header)
		if len(trimmedHdr) > maxEdgeHeaderLen || !edgeAPIKeyHeaderRE.MatchString(trimmedHdr) {
			return "", validationf("invalid edge_jwt header %q (allowed: ^[A-Za-z0-9-]{1,64}$)", header)
		}
		return trimmedHdr, nil
	}
	return "", nil
}

// ValidateEdgeJWTConfig validates an EdgeJWTConfig and normalizes its Mode and derived flags.
func ValidateEdgeJWTConfig(cfg *EdgeJWTConfig) error {
	if cfg == nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if !cfg.Enabled && mode == "" {
		return nil
	}
	switch mode {
	case EdgeJWTModeEdDSA:
		pk := strings.TrimSpace(cfg.EdDSAPubKey)
		if err := ValidateEdgeEdDSAPubKey(pk); err != nil {
			return err
		}
		if strings.TrimSpace(cfg.HS256SecretFile) != "" {
			return validationf("hs256_secret_file must be empty when edge_jwt mode is %q", EdgeJWTModeEdDSA)
		}
		cfg.EdDSAPubKey = pk
		cfg.HS256SecretFile = ""
		cfg.HasHS256Secret = false
	case EdgeJWTModeHS256File:
		path := strings.TrimSpace(cfg.HS256SecretFile)
		if err := ValidateEdgeHS256SecretFile(path); err != nil {
			return err
		}
		if strings.TrimSpace(cfg.EdDSAPubKey) != "" {
			return validationf("eddsa_pub_key must be empty when edge_jwt mode is %q", EdgeJWTModeHS256File)
		}
		cfg.EdDSAPubKey = ""
		cfg.HS256SecretFile = path
		cfg.HasHS256Secret = true
	default:
		return validationf("invalid edge_jwt mode %q (expected %q or %q; inline HS256 secrets are forbidden)", cfg.Mode, EdgeJWTModeEdDSA, EdgeJWTModeHS256File)
	}
	cfg.Mode = mode

	normHdr, err := ValidateEdgeJWTClaims(cfg.Issuer, cfg.Audience, cfg.LeewaySec, cfg.Header)
	if err != nil {
		return err
	}
	cfg.Header = normHdr
	return nil
}

func validateEdgeAuthFields(al *AccessList) error {
	mode := normalizeEdgeAuthMode(al.EdgeAuthMode)
	if mode != EdgeAuthModeOff && mode != EdgeAuthModeNative {
		return validationf("invalid edge_auth_mode %q (expected off or native)", al.EdgeAuthMode)
	}
	al.EdgeAuthMode = mode

	hdr, err := ValidateEdgeAPIKeyHeader(al.EdgeAPIKeyHeader)
	if err != nil {
		return err
	}
	al.EdgeAPIKeyHeader = hdr

	if len(al.EdgeAPIKeys) > MaxEdgeAPIKeys {
		return validationf("too many edge_api_keys (%d > %d)", len(al.EdgeAPIKeys), MaxEdgeAPIKeys)
	}
	seenIDs := make(map[string]bool, len(al.EdgeAPIKeys))
	for i := range al.EdgeAPIKeys {
		k := &al.EdgeAPIKeys[i]
		if !edgeAPIKeyIDRE.MatchString(k.ID) {
			return validationf("invalid edge api key id %q", k.ID)
		}
		if seenIDs[k.ID] {
			return validationf("duplicate edge api key id %q", k.ID)
		}
		seenIDs[k.ID] = true
		if k.Label != "" {
			if err := ValidateEdgeAPIKeyLabel(k.Label); err != nil {
				return err
			}
		}
		h := strings.ToLower(strings.TrimSpace(k.SHA256Hex))
		if !edgeSHA256HexRE.MatchString(h) {
			return validationf("invalid edge api key sha256_hex for %q (must be 64 lowercase hex chars)", k.ID)
		}
		k.SHA256Hex = h
		rl, rerr := ValidateEdgeAPIKeyRateLimit(k.RateLimit)
		if rerr != nil {
			return rerr
		}
		k.RateLimit = rl
	}
	if al.EdgeJWT != nil {
		if err := ValidateEdgeJWTConfig(al.EdgeJWT); err != nil {
			return err
		}
	}
	return nil
}

// HasEdgeAuth reports whether list enables native Edge Auth with at least one
// active Edge API key (with SHA-256 verifier) or active Edge JWT verifier.
func HasEdgeAuth(list AccessList) bool {
	if normalizeEdgeAuthMode(list.EdgeAuthMode) != EdgeAuthModeNative {
		return false
	}
	for _, k := range list.EdgeAPIKeys {
		if k.Enabled && edgeSHA256HexRE.MatchString(strings.ToLower(strings.TrimSpace(k.SHA256Hex))) {
			return true
		}
	}
	if list.EdgeJWT != nil && list.EdgeJWT.Enabled {
		cp := *list.EdgeJWT
		if ValidateEdgeJWTConfig(&cp) == nil {
			return true
		}
	}
	return false
}

// AddEdgeAPIKey generates a random lhtek_<43-char-b64url> Edge API key, persists
// only its SHA-256 hex verifier, promotes EdgeAuthMode to "native" if currently off,
// syncs dependent sites, and returns the plaintext secret exactly once.
func (m *Manager) AddEdgeAPIKey(ctx context.Context, listID, label, rateLimit string) (AccessList, CreatedEdgeAPIKey, error) {
	if err := ValidateID(listID); err != nil {
		return AccessList{}, CreatedEdgeAPIKey{}, err
	}
	trimmedLabel := strings.TrimSpace(label)
	if trimmedLabel != "" {
		if err := ValidateEdgeAPIKeyLabel(trimmedLabel); err != nil {
			return AccessList{}, CreatedEdgeAPIKey{}, err
		}
	}
	canonRate, err := ValidateEdgeAPIKeyRateLimit(rateLimit)
	if err != nil {
		return AccessList{}, CreatedEdgeAPIKey{}, err
	}

	var created CreatedEdgeAPIKey
	updated, err := m.mutateAndSync(ctx, listID, func(al *AccessList) error {
		if len(al.EdgeAPIKeys) >= MaxEdgeAPIKeys {
			return validationf("edge_api_keys limit reached (%d)", MaxEdgeAPIKeys)
		}
		var cerr error
		created, cerr = generateEdgeAPIKey(trimmedLabel, canonRate)
		if cerr != nil {
			return cerr
		}
		al.EdgeAPIKeys = append(al.EdgeAPIKeys, created.Entry)
		if normalizeEdgeAuthMode(al.EdgeAuthMode) != EdgeAuthModeNative {
			al.EdgeAuthMode = EdgeAuthModeNative
		}
		return nil
	})
	if err != nil {
		return AccessList{}, CreatedEdgeAPIKey{}, err
	}
	created.Entry.SHA256Hex = ""
	return updated, created, nil
}

// DeleteEdgeAPIKey removes a native Edge API key by ID and syncs dependent sites.
func (m *Manager) DeleteEdgeAPIKey(ctx context.Context, listID, keyID string) (AccessList, error) {
	if err := ValidateID(listID); err != nil {
		return AccessList{}, err
	}
	if !edgeAPIKeyIDRE.MatchString(keyID) {
		return AccessList{}, validationf("invalid edge api key id %q", keyID)
	}
	return m.mutateAndSync(ctx, listID, func(al *AccessList) error {
		kept := make([]EdgeAPIKeyEntry, 0, len(al.EdgeAPIKeys))
		removed := false
		for _, k := range al.EdgeAPIKeys {
			if k.ID == keyID {
				removed = true
				continue
			}
			kept = append(kept, k)
		}
		if !removed {
			return ErrNotFound
		}
		al.EdgeAPIKeys = kept
		return nil
	})
}

// RenderEdgeAuthHtaccessBlock renders the managed # BEGIN LITEHTTPD-EDGE-AUTH block
// for list. It returns ("", nil) when EdgeAuthMode is not "native" or when there are
// zero enabled Edge API keys and no enabled Edge JWT verifier.
func RenderEdgeAuthHtaccessBlock(list AccessList) (string, error) {
	if normalizeEdgeAuthMode(list.EdgeAuthMode) != EdgeAuthModeNative {
		return "", nil
	}
	hdr, err := ValidateEdgeAPIKeyHeader(list.EdgeAPIKeyHeader)
	if err != nil {
		return "", err
	}

	var lines []string
	hasKey := false
	for _, k := range list.EdgeAPIKeys {
		if !k.Enabled {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(k.SHA256Hex))
		if !edgeSHA256HexRE.MatchString(h) {
			return "", validationf("invalid edge api key sha256_hex for %q", k.ID)
		}
		var sb strings.Builder
		sb.WriteString("EdgeApiKey sha256:")
		sb.WriteString(h)
		if k.Label != "" {
			if err := ValidateEdgeAPIKeyLabel(k.Label); err != nil {
				return "", err
			}
			sb.WriteString(" label=")
			sb.WriteString(k.Label)
		}
		if k.RateLimit != "" {
			rl, rerr := ValidateEdgeAPIKeyRateLimit(k.RateLimit)
			if rerr != nil {
				return "", rerr
			}
			sb.WriteString(" rate=")
			sb.WriteString(rl)
		}
		lines = append(lines, sb.String())
		hasKey = true
	}

	if hasKey && hdr != "" {
		lines = append([]string{"EdgeApiKeyHeader " + hdr}, lines...)
	}

	if list.EdgeJWT != nil && list.EdgeJWT.Enabled {
		jwtCopy := *list.EdgeJWT
		if err := ValidateEdgeJWTConfig(&jwtCopy); err != nil {
			return "", err
		}
		var sb strings.Builder
		sb.WriteString("EdgeJwtVerify ")
		switch jwtCopy.Mode {
		case EdgeJWTModeEdDSA:
			sb.WriteString("eddsa:pub:")
			sb.WriteString(jwtCopy.EdDSAPubKey)
		case EdgeJWTModeHS256File:
			sb.WriteString("hs256:file:")
			sb.WriteString(jwtCopy.HS256SecretFile)
		}
		if jwtCopy.Issuer != "" {
			sb.WriteString(" iss=")
			sb.WriteString(jwtCopy.Issuer)
		}
		if jwtCopy.Audience != "" {
			sb.WriteString(" aud=")
			sb.WriteString(jwtCopy.Audience)
		}
		if jwtCopy.LeewaySec > 0 {
			sb.WriteString(" leeway=")
			sb.WriteString(strconv.Itoa(jwtCopy.LeewaySec))
		}
		if jwtCopy.Header != "" {
			sb.WriteString(" header=")
			sb.WriteString(jwtCopy.Header)
		}
		lines = append(lines, sb.String())
	}

	if len(lines) == 0 {
		return "", nil
	}

	var out strings.Builder
	out.WriteString(EdgeAuthBlockBegin)
	out.WriteByte('\n')
	for _, line := range lines {
		out.WriteString(line)
		out.WriteByte('\n')
	}
	out.WriteString(EdgeAuthBlockEnd)
	out.WriteByte('\n')
	return out.String(), nil
}

func generateEdgeAPIKey(label, rateLimit string) (CreatedEdgeAPIKey, error) {
	var idBytes [4]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return CreatedEdgeAPIKey{}, err
	}
	keyID := "edgk_" + hex.EncodeToString(idBytes[:])

	var secretBytes [apiKeySecretByteCount]byte
	if _, err := rand.Read(secretBytes[:]); err != nil {
		return CreatedEdgeAPIKey{}, err
	}
	secret := "lhtek_" + base64.RawURLEncoding.EncodeToString(secretBytes[:])
	sum := sha256.Sum256([]byte(secret))
	return CreatedEdgeAPIKey{
		Entry: EdgeAPIKeyEntry{
			ID:        keyID,
			Label:     label,
			SHA256Hex: hex.EncodeToString(sum[:]),
			RateLimit: rateLimit,
			Enabled:   true,
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
		},
		Secret: secret,
	}, nil
}

func cloneEdgeJWT(in *EdgeJWTConfig) *EdgeJWTConfig {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}
