package accesslist

import (
	"crypto/md5" //nolint:gosec // G501: MD5 is required strictly for Apache $apr1$ htpasswd compatibility
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

const (
	// DefaultRounds is the default SHA-512 crypt iteration count for generated hashes.
	DefaultRounds = 10000
	// MinRounds is the minimum accepted custom rounds value for HashPasswordWithRounds.
	MinRounds = 5000
	// MaxRounds is the maximum accepted custom rounds value for HashPasswordWithRounds.
	MaxRounds = 100000

	sha512SpecDefaultRounds = 5000
	sha512SpecMinRounds     = 1000
	// sha512MaxRounds caps parsed $6$rounds=N$ counts to prevent CPU DoS from
	// untrusted hashes (the Drepper specification permits up to 999999999).
	sha512MaxRounds  = 100000
	sha512MaxSaltLen = 16
	apr1MaxSaltLen   = 8
	apr1Rounds       = 1000

	cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// HashPassword hashes password using standard SHA-512 crypt ($6$rounds=10000$<16B-salt>$<86B-b64>).
func HashPassword(password string) (string, error) {
	return HashPasswordWithRounds(password, DefaultRounds)
}

// HashPasswordWithRounds hashes password using standard SHA-512 crypt with a random
// 16-byte salt and rounds constrained to [MinRounds, MaxRounds].
func HashPasswordWithRounds(password string, rounds int) (string, error) {
	if password == "" {
		return "", fmt.Errorf("%w: password must not be empty", ErrValidation)
	}
	if strings.ContainsRune(password, 0) {
		return "", fmt.Errorf("%w: password must not contain NUL bytes", ErrValidation)
	}
	if rounds < MinRounds || rounds > MaxRounds {
		return "", fmt.Errorf("%w: rounds must be between %d and %d", ErrValidation, MinRounds, MaxRounds)
	}
	salt, err := randomCryptSalt(sha512MaxSaltLen)
	if err != nil {
		return "", err
	}
	return computeSHA512Crypt([]byte(password), []byte(salt), rounds, true), nil
}

// CryptSHA512 implements Ulrich Drepper's SHA-512 crypt ($6$) specification.
// setting accepts "$6$<salt>[$...]" or "$6$rounds=<N>$<salt>[$...]".
func CryptSHA512(password, setting string) (string, error) {
	if strings.ContainsRune(password, 0) {
		return "", errors.New("password must not contain NUL bytes")
	}
	if !strings.HasPrefix(setting, "$6$") {
		return "", errors.New("unsupported SHA-512 crypt prefix")
	}
	rest := setting[3:]
	rounds := sha512SpecDefaultRounds
	explicitRounds := false

	if strings.HasPrefix(rest, "rounds=") {
		after := rest[len("rounds="):]
		dollar := strings.IndexByte(after, '$')
		if dollar <= 0 {
			return "", errors.New("malformed SHA-512 crypt rounds parameter")
		}
		roundsStr := after[:dollar]
		for i := 0; i < len(roundsStr); i++ {
			if roundsStr[i] < '0' || roundsStr[i] > '9' {
				return "", errors.New("malformed SHA-512 crypt rounds value")
			}
		}
		n, err := strconv.Atoi(roundsStr)
		if err != nil || n > sha512MaxRounds {
			return "", fmt.Errorf("SHA-512 crypt rounds exceeds maximum %d", sha512MaxRounds)
		}
		if n < sha512SpecMinRounds {
			n = sha512SpecMinRounds
		}
		rounds = n
		explicitRounds = true
		rest = after[dollar+1:]
	}

	if dollar := strings.IndexByte(rest, '$'); dollar >= 0 {
		rest = rest[:dollar]
	}
	if len(rest) > sha512MaxSaltLen {
		rest = rest[:sha512MaxSaltLen]
	}
	if rest == "" || strings.ContainsRune(rest, 0) {
		return "", errors.New("salt must be non-empty and contain no NUL bytes")
	}
	return computeSHA512Crypt([]byte(password), []byte(rest), rounds, explicitRounds), nil
}

func computeSHA512Crypt(key, salt []byte, rounds int, explicitRounds bool) string {
	keyLen := len(key)
	saltLen := len(salt)

	// Step 1-3: digest A starts with key and salt.
	hA := sha512.New()
	writeNoErr(hA, key)
	writeNoErr(hA, salt)

	// Step 4-6: digest B = SHA512(key + salt + key).
	hB := sha512.New()
	writeNoErr(hB, key)
	writeNoErr(hB, salt)
	writeNoErr(hB, key)
	altResult := hB.Sum(nil) // 64 bytes

	// Step 7: add len(key) bytes of altResult to digest A (per Drepper spec:
	// track remaining cnt so exact multiples of 64 bytes write full blocks).
	cnt := keyLen
	for ; cnt > sha512.Size; cnt -= sha512.Size {
		writeNoErr(hA, altResult)
	}
	writeNoErr(hA, altResult[:cnt])

	// Step 8: for each bit of keyLen, add altResult (1) or key (0).
	for cnt := keyLen; cnt > 0; cnt >>= 1 {
		if cnt&1 != 0 {
			writeNoErr(hA, altResult)
		} else {
			writeNoErr(hA, key)
		}
	}

	// Step 9: finish digest A.
	altResult = hA.Sum(altResult[:0])

	// Step 10-11: build byte sequence P of length keyLen from DP.
	hDP := sha512.New()
	for i := 0; i < keyLen; i++ {
		writeNoErr(hDP, key)
	}
	tempResult := hDP.Sum(nil)
	pBytes := repeatToLen(tempResult, keyLen)

	// Step 12-13: build byte sequence S of length saltLen from DS.
	hDS := sha512.New()
	dsCount := 16 + int(altResult[0])
	for i := 0; i < dsCount; i++ {
		writeNoErr(hDS, salt)
	}
	tempResult = hDS.Sum(tempResult[:0])
	sBytes := repeatToLen(tempResult, saltLen)

	// Step 14: rounds loop reusing single hash instance.
	hC := sha512.New()
	for cnt := 0; cnt < rounds; cnt++ {
		hC.Reset()
		if cnt&1 != 0 {
			writeNoErr(hC, pBytes)
		} else {
			writeNoErr(hC, altResult)
		}
		if cnt%3 != 0 {
			writeNoErr(hC, sBytes)
		}
		if cnt%7 != 0 {
			writeNoErr(hC, pBytes)
		}
		if cnt&1 != 0 {
			writeNoErr(hC, altResult)
		} else {
			writeNoErr(hC, pBytes)
		}
		altResult = hC.Sum(altResult[:0])
	}

	// Step 15: format output with Drepper base64 permutation.
	var out strings.Builder
	out.Grow(3 + 18 + sha512MaxSaltLen + 1 + 86)
	out.WriteString("$6$")
	if explicitRounds {
		out.WriteString("rounds=")
		out.WriteString(strconv.Itoa(rounds))
		out.WriteByte('$')
	}
	for _, ch := range salt {
		out.WriteByte(ch)
	}
	out.WriteByte('$')

	b64From24Bit(&out, altResult[0], altResult[21], altResult[42], 4)
	b64From24Bit(&out, altResult[22], altResult[43], altResult[1], 4)
	b64From24Bit(&out, altResult[44], altResult[2], altResult[23], 4)
	b64From24Bit(&out, altResult[3], altResult[24], altResult[45], 4)
	b64From24Bit(&out, altResult[25], altResult[46], altResult[4], 4)
	b64From24Bit(&out, altResult[47], altResult[5], altResult[26], 4)
	b64From24Bit(&out, altResult[6], altResult[27], altResult[48], 4)
	b64From24Bit(&out, altResult[28], altResult[49], altResult[7], 4)
	b64From24Bit(&out, altResult[50], altResult[8], altResult[29], 4)
	b64From24Bit(&out, altResult[9], altResult[30], altResult[51], 4)
	b64From24Bit(&out, altResult[31], altResult[52], altResult[10], 4)
	b64From24Bit(&out, altResult[53], altResult[11], altResult[32], 4)
	b64From24Bit(&out, altResult[12], altResult[33], altResult[54], 4)
	b64From24Bit(&out, altResult[34], altResult[55], altResult[13], 4)
	b64From24Bit(&out, altResult[56], altResult[14], altResult[35], 4)
	b64From24Bit(&out, altResult[15], altResult[36], altResult[57], 4)
	b64From24Bit(&out, altResult[37], altResult[58], altResult[16], 4)
	b64From24Bit(&out, altResult[59], altResult[17], altResult[38], 4)
	b64From24Bit(&out, altResult[18], altResult[39], altResult[60], 4)
	b64From24Bit(&out, altResult[40], altResult[61], altResult[19], 4)
	b64From24Bit(&out, altResult[62], altResult[20], altResult[41], 4)
	b64From24Bit(&out, 0, 0, altResult[63], 2)
	return out.String()
}

// HashAPR1 generates an Apache MD5 ($apr1$) htpasswd hash using a random 8-byte salt.
// Prefer HashPassword ($6$ SHA-512 crypt) for all new credentials; $apr1$ is provided
// strictly for legacy interoperability.
func HashAPR1(password string) (string, error) {
	if password == "" {
		return "", fmt.Errorf("%w: password must not be empty", ErrValidation)
	}
	if strings.ContainsRune(password, 0) {
		return "", fmt.Errorf("%w: password must not contain NUL bytes", ErrValidation)
	}
	salt, err := randomCryptSalt(apr1MaxSaltLen)
	if err != nil {
		return "", err
	}
	return computeAPR1([]byte(password), []byte(salt)), nil
}

// CryptAPR1 computes an Apache MD5 ($apr1$) hash from password and an existing setting.
func CryptAPR1(password, setting string) (string, error) {
	if strings.ContainsRune(password, 0) {
		return "", errors.New("password must not contain NUL bytes")
	}
	if !strings.HasPrefix(setting, "$apr1$") {
		return "", errors.New("unsupported apr1 prefix")
	}
	rest := setting[len("$apr1$"):]
	if dollar := strings.IndexByte(rest, '$'); dollar >= 0 {
		rest = rest[:dollar]
	}
	if len(rest) > apr1MaxSaltLen {
		rest = rest[:apr1MaxSaltLen]
	}
	if rest == "" || strings.ContainsRune(rest, 0) {
		return "", errors.New("salt must be non-empty and contain no NUL bytes")
	}
	return computeAPR1([]byte(password), []byte(rest)), nil
}

func computeAPR1(key, salt []byte) string {
	const magic = "$apr1$"
	h := md5.New() //nolint:gosec // G401: required for Apache $apr1$ compatibility
	writeNoErr(h, key)
	writeNoErr(h, []byte(magic))
	writeNoErr(h, salt)

	hAlt := md5.New() //nolint:gosec // G401: required for Apache $apr1$ compatibility
	writeNoErr(hAlt, key)
	writeNoErr(hAlt, salt)
	writeNoErr(hAlt, key)
	alt := hAlt.Sum(nil)

	for pl := len(key); pl > 0; pl -= md5.Size {
		n := pl
		if n > md5.Size {
			n = md5.Size
		}
		writeNoErr(h, alt[:n])
	}
	var zeroByte = [1]byte{0}
	for i := len(key); i > 0; i >>= 1 {
		if i&1 != 0 {
			writeNoErr(h, zeroByte[:])
		} else {
			writeNoErr(h, key[:1])
		}
	}
	final := h.Sum(nil)

	for i := 0; i < apr1Rounds; i++ {
		h.Reset()
		if i&1 != 0 {
			writeNoErr(h, key)
		} else {
			writeNoErr(h, final)
		}
		if i%3 != 0 {
			writeNoErr(h, salt)
		}
		if i%7 != 0 {
			writeNoErr(h, key)
		}
		if i&1 != 0 {
			writeNoErr(h, final)
		} else {
			writeNoErr(h, key)
		}
		final = h.Sum(final[:0])
	}

	var out strings.Builder
	out.Grow(len(magic) + len(salt) + 1 + 22)
	out.WriteString(magic)
	for _, ch := range salt {
		out.WriteByte(ch)
	}
	out.WriteByte('$')
	b64From24Bit(&out, final[0], final[6], final[12], 4)
	b64From24Bit(&out, final[1], final[7], final[13], 4)
	b64From24Bit(&out, final[2], final[8], final[14], 4)
	b64From24Bit(&out, final[3], final[9], final[15], 4)
	b64From24Bit(&out, final[4], final[10], final[5], 4)
	b64From24Bit(&out, 0, 0, final[11], 2)
	return out.String()
}

// VerifyPassword verifies password against a stored $6$ (SHA-512 crypt) or $apr1$ hash
// using constant-time comparison.
func VerifyPassword(password, encoded string) bool {
	if encoded == "" || password == "" {
		return false
	}
	var computed string
	var err error
	switch {
	case strings.HasPrefix(encoded, "$6$"):
		computed, err = CryptSHA512(password, encoded)
	case strings.HasPrefix(encoded, "$apr1$"):
		computed, err = CryptAPR1(password, encoded)
	default:
		return false
	}
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(computed), []byte(encoded)) == 1
}

func b64From24Bit(dst *strings.Builder, b2, b1, b0 byte, n int) {
	w := (uint32(b2) << 16) | (uint32(b1) << 8) | uint32(b0)
	for i := 0; i < n; i++ {
		dst.WriteByte(cryptAlphabet[w&0x3f])
		w >>= 6
	}
}

func repeatToLen(src []byte, n int) []byte {
	if n <= 0 || len(src) == 0 {
		return nil
	}
	out := make([]byte, n)
	for pos := 0; pos < n; pos += len(src) {
		copy(out[pos:], src)
	}
	return out
}

func randomCryptSalt(n int) (string, error) {
	if n <= 0 {
		return "", errors.New("salt length must be positive")
	}
	maxVal := big.NewInt(int64(len(cryptAlphabet)))
	buf := make([]byte, n)
	for i := 0; i < n; i++ {
		idx, err := rand.Int(rand.Reader, maxVal)
		if err != nil {
			return "", fmt.Errorf("generate random salt: %w", err)
		}
		buf[i] = cryptAlphabet[idx.Int64()]
	}
	return string(buf), nil
}

func writeNoErr(dst interface{ Write([]byte) (int, error) }, p []byte) {
	if len(p) == 0 {
		return
	}
	// hash.Hash.Write never returns an error.
	//archcheck:ignore-err hash.Hash.Write always returns nil error
	_, _ = dst.Write(p) //nolint:errcheck // hash.Hash.Write contract guarantees nil error
}
