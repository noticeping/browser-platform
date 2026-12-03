//go:build !windows

package noderuntime

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"

	"golang.org/x/crypto/pbkdf2"
)

func decryptChromixValue(encrypted []byte, hostOS, hostKey string, version int64, _ string) ([]byte, bool) {
	if len(encrypted) < 3 || string(encrypted[:3]) != "v10" && string(encrypted[:3]) != "v11" {
		return nil, false
	}
	if len(encrypted[3:]) == 0 || len(encrypted[3:])%aes.BlockSize != 0 {
		return nil, false
	}
	type candidate struct {
		password   string
		iterations int
	}
	candidates := []candidate{{password: "peanuts", iterations: 1}}
	if hostOS == "darwin" {
		candidates = []candidate{{password: "mock_password", iterations: 1003}, {password: "peanuts", iterations: 1}}
	}
	for _, candidate := range candidates {
		key := pbkdf2.Key([]byte(candidate.password), []byte("saltysalt"), candidate.iterations, 16, sha1.New)
		block, err := aes.NewCipher(key)
		if err != nil {
			continue
		}
		plain := make([]byte, len(encrypted)-3)
		cipher.NewCBCDecrypter(block, []byte("                ")).CryptBlocks(plain, encrypted[3:])
		padding := int(plain[len(plain)-1])
		if padding == 0 || padding > aes.BlockSize || padding > len(plain) {
			continue
		}
		valid := true
		for _, value := range plain[len(plain)-padding:] {
			if int(value) != padding {
				valid = false
			}
		}
		if !valid {
			continue
		}
		plain = plain[:len(plain)-padding]
		if version >= 24 {
			plain, valid = setSessionHashPrefix(plain, hostKey)
			if !valid {
				continue
			}
		}
		return plain, true
	}
	return nil, false
}
