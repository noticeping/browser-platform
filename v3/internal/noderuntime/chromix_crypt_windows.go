//go:build windows

package noderuntime

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func decryptChromixValue(encrypted []byte, _ string, hostKey string, version int64, localStatePath string) ([]byte, bool) {
	if len(encrypted) < 15 || string(encrypted[:3]) != "v10" {
		return nil, false
	}
	encoded, err := os.ReadFile(localStatePath)
	if err != nil {
		return nil, false
	}
	var state struct {
		OSCrypt struct {
			EncryptedKey string `json:"encrypted_key"`
		} `json:"os_crypt"`
	}
	if json.Unmarshal(encoded, &state) != nil {
		return nil, false
	}
	keyBytes, err := base64.StdEncoding.DecodeString(state.OSCrypt.EncryptedKey)
	if err != nil || !strings.HasPrefix(string(keyBytes), "DPAPI") {
		return nil, false
	}
	input := windows.DataBlob{Size: uint32(len(keyBytes) - 5), Data: &keyBytes[5]}
	var output windows.DataBlob
	if err := windows.CryptUnprotectData(&input, nil, nil, 0, nil, 0, &output); err != nil {
		return nil, false
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(output.Data)))
	key := append([]byte(nil), unsafe.Slice(output.Data, output.Size)...)
	if len(key) != 32 {
		return nil, false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	plain, err := aead.Open(nil, encrypted[3:15], encrypted[15:], nil)
	if err != nil {
		return nil, false
	}
	if version >= 24 {
		var valid bool
		plain, valid = setSessionHashPrefix(plain, hostKey)
		if !valid {
			return nil, false
		}
	}
	return plain, true
}
