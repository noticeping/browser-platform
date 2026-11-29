package center

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

const (
	totpPeriodSeconds = 30
	totpDigits        = 6
	totpSkewSteps     = 1
	totpRecoveryCount = 8
	totpSetupTTL      = 10 * time.Minute
	totpLoginTTL      = 5 * time.Minute
	totpIssuer        = "Browser Platform"
)

var (
	errTOTPInvalid    = errors.New("invalid TOTP or recovery code")
	errTOTPAlreadyOn  = errors.New("TOTP is already enabled")
	errTOTPNotEnabled = errors.New("TOTP is disabled")
	totpBase32        = base32.StdEncoding.WithPadding(base32.NoPadding)
)

// GenerateTOTPSecret returns a 160-bit Base32 secret (no padding) per RFC 6238.
func GenerateTOTPSecret() (string, error) {
	var raw [20]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	return totpBase32.EncodeToString(raw[:]), nil
}

// TOTPCode computes the 6-digit RFC 6238 HMAC-SHA1 code for a 30-second time step.
func TOTPCode(secret string, step int64) (string, error) {
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := totpBase32.DecodeString(cleaned)
	if err != nil || len(key) < 10 {
		return "", errTOTPInvalid
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1000000), nil
}

func normalizeTOTPInput(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r == ' ' || r == '-' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isSixDigits(s string) bool {
	if len(s) != totpDigits {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// VerifyTOTP checks code against now's step ±1 while rejecting replayed steps <= lastStep.
func VerifyTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	norm := normalizeTOTPInput(code)
	if !isSixDigits(norm) {
		return 0, false
	}
	baseStep := now.Unix() / totpPeriodSeconds
	for delta := int64(-totpSkewSteps); delta <= totpSkewSteps; delta++ {
		step := baseStep + delta
		if step <= 0 || step <= lastStep {
			continue
		}
		expected, err := TOTPCode(secret, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(norm), []byte(expected)) == 1 {
			return step, true
		}
	}
	return 0, false
}

func recoveryCodeHash(code string) string {
	norm := strings.ToUpper(normalizeTOTPInput(code))
	sum := sha256.Sum256([]byte("bp-recovery-v1:" + norm))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// GenerateRecoveryCodes returns n one-time recovery codes (XXXX-XXXX) and their SHA-256 hashes.
func GenerateRecoveryCodes(n int) ([]string, []string, error) {
	const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	plain := make([]string, 0, n)
	hashes := make([]string, 0, n)
	var buf [8]byte
	for len(plain) < n {
		if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
			return nil, nil, err
		}
		var chars [8]byte
		for j := 0; j < 8; j++ {
			chars[j] = alphabet[int(buf[j])%len(alphabet)]
		}
		code := string(chars[:4]) + "-" + string(chars[4:])
		if matchRecoveryHash(hashes, code) >= 0 {
			continue
		}
		plain = append(plain, code)
		hashes = append(hashes, recoveryCodeHash(code))
	}
	return plain, hashes, nil
}

// TOTPProvisioningURI builds an otpauth:// URI compatible with standard authenticator apps.
func TOTPProvisioningURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func formatSecretGroups(secret string) string {
	var parts []string
	for i := 0; i < len(secret); i += 4 {
		end := min(len(secret), i+4)
		parts = append(parts, secret[i:end])
	}
	return strings.Join(parts, " ")
}

func matchRecoveryHash(hashes []string, code string) int {
	norm := normalizeTOTPInput(code)
	if len(norm) != 8 {
		return -1
	}
	target := recoveryCodeHash(norm)
	for i, h := range hashes {
		if subtle.ConstantTimeCompare([]byte(h), []byte(target)) == 1 {
			return i
		}
	}
	return -1
}
