package capsule

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"

	"golang.org/x/crypto/argon2"
)

const (
	dekPublicAAD   = "bpbundle-v1-dek-pub|"
	privKeyWrapAAD = "bpbundle-v1-privkey-wrap|"
	x25519KEKInfo  = "bpbundle-v1-x25519-kek"
)

func GenerateVaultKey(encKeyID, passphrase string) (VaultKeyPair, error) {
	if encKeyID == "" || len([]rune(passphrase)) < 12 {
		return VaultKeyPair{}, errors.New("vault key ID and a 12-character passphrase are required")
	}
	unique := make(map[rune]struct{})
	for _, character := range passphrase {
		unique[character] = struct{}{}
	}
	if len(unique) < 6 {
		return VaultKeyPair{}, errors.New("passphrase requires at least 6 distinct characters")
	}
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return VaultKeyPair{}, err
	}
	slot := &PassphraseSlot{Time: 3, MemoryKiB: 65536, Threads: 4}
	slot.Salt = make([]byte, 16)
	if _, err := rand.Read(slot.Salt); err != nil {
		return VaultKeyPair{}, err
	}
	slot.Nonce = make([]byte, 12)
	if _, err := rand.Read(slot.Nonce); err != nil {
		return VaultKeyPair{}, err
	}
	derivedKey := argon2.IDKey([]byte(passphrase), slot.Salt, slot.Time, slot.MemoryKiB, uint8(slot.Threads), 32)
	block, err := aes.NewCipher(derivedKey)
	clear(derivedKey)
	if err != nil {
		return VaultKeyPair{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return VaultKeyPair{}, err
	}
	slot.WrappedPrivKey = aead.Seal(nil, slot.Nonce, privateKey.Bytes(), []byte(privKeyWrapAAD+encKeyID))
	return VaultKeyPair{PublicKey: privateKey.PublicKey().Bytes(), PrivateKey: privateKey.Bytes(), PassSlot: slot}, nil
}

func RewrapVaultKey(encKeyID string, privateKey []byte, passphrase string) (*PassphraseSlot, error) {
	if encKeyID == "" || len(privateKey) != 32 || len([]rune(passphrase)) < 12 {
		return nil, errors.New("vault key ID, private key, and a 12-character passphrase are required")
	}
	unique := make(map[rune]struct{})
	for _, character := range passphrase {
		unique[character] = struct{}{}
	}
	if len(unique) < 6 {
		return nil, errors.New("passphrase requires at least 6 distinct characters")
	}
	if _, err := ecdh.X25519().NewPrivateKey(privateKey); err != nil {
		return nil, err
	}
	slot := &PassphraseSlot{Time: 3, MemoryKiB: 65536, Threads: 4, Salt: make([]byte, 16), Nonce: make([]byte, 12)}
	if _, err := rand.Read(slot.Salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(slot.Nonce); err != nil {
		return nil, err
	}
	derivedKey := argon2.IDKey([]byte(passphrase), slot.Salt, slot.Time, slot.MemoryKiB, uint8(slot.Threads), 32)
	block, err := aes.NewCipher(derivedKey)
	clear(derivedKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	slot.WrappedPrivKey = aead.Seal(nil, slot.Nonce, privateKey, []byte(privKeyWrapAAD+encKeyID))
	return slot, nil
}

func RecoverPrivateKey(slot PassphraseSlot, encKeyID, passphrase string) ([]byte, error) {
	if err := validatePassphraseSlot(slot); err != nil {
		return nil, err
	}
	derivedKey := argon2.IDKey([]byte(passphrase), slot.Salt, slot.Time, slot.MemoryKiB, uint8(slot.Threads), 32)
	block, err := aes.NewCipher(derivedKey)
	clear(derivedKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	privateKey, err := aead.Open(nil, slot.Nonce, slot.WrappedPrivKey, []byte(privKeyWrapAAD+encKeyID))
	if err != nil {
		return nil, errors.New("passphrase recovery failed")
	}
	if _, err := ecdh.X25519().NewPrivateKey(privateKey); err != nil {
		clear(privateKey)
		return nil, errors.New("invalid recovered private key")
	}
	return privateKey, nil
}

func UnwrapVaultKey(encKeyID string, slot *PassphraseSlot, passphrase string) ([]byte, error) {
	if slot == nil {
		return nil, errors.New("capsule has no passphrase recovery slot")
	}
	return RecoverPrivateKey(*slot, encKeyID, passphrase)
}

func ValidatePassphraseSlot(slot PassphraseSlot) error {
	return validatePassphraseSlot(slot)
}

func WrapDEK(dek, recipientPublicKey []byte, meta SealMeta) (PublicKeySlot, error) {
	if len(dek) != 32 || meta.EncKeyID == "" || meta.BrowserID == "" {
		return PublicKeySlot{}, errors.New("invalid data encryption key wrapping input")
	}
	return wrapDEK(dek, recipientPublicKey, meta)
}

func UnwrapDEK(hdr PublicHeader, recipientPrivKey []byte) ([]byte, error) {
	return unwrapDEK(hdr, hdr.PubSlot, recipientPrivKey)
}

func UnwrapCenterDEK(hdr PublicHeader, recipientPrivKey []byte) ([]byte, error) {
	if hdr.CenterSlot == nil {
		return nil, errors.New("capsule has no center recovery slot")
	}
	return unwrapDEK(hdr, *hdr.CenterSlot, recipientPrivKey)
}

func unwrapDEK(hdr PublicHeader, slot PublicSlot, recipientPrivKey []byte) ([]byte, error) {
	if err := validatePublicHeader(hdr); err != nil {
		return nil, err
	}
	privateKey, err := ecdh.X25519().NewPrivateKey(recipientPrivKey)
	if err != nil {
		return nil, err
	}
	publicKey, err := ecdh.X25519().NewPublicKey(slot.EphemPubKey)
	if err != nil {
		return nil, err
	}
	shared, err := privateKey.ECDH(publicKey)
	if err != nil {
		return nil, err
	}
	peerPublicKey := privateKey.PublicKey().Bytes()
	kek, err := hkdf.Key(sha256.New, shared, append(append([]byte(nil), slot.EphemPubKey...), peerPublicKey...), x25519KEKInfo, 32)
	clear(shared)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(kek)
	clear(kek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, slot.Nonce, slot.WrappedDEK, []byte(dekAAD(hdr)))
	if err != nil {
		return nil, errors.New("data encryption key unwrap failed")
	}
	return plain, nil
}

func wrapDEK(dek, recipientPublicKey []byte, meta SealMeta) (PublicSlot, error) {
	recipient, err := ecdh.X25519().NewPublicKey(recipientPublicKey)
	if err != nil {
		return PublicSlot{}, err
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return PublicSlot{}, err
	}
	shared, err := ephemeral.ECDH(recipient)
	if err != nil {
		return PublicSlot{}, err
	}
	salt := append(append([]byte(nil), ephemeral.PublicKey().Bytes()...), recipient.Bytes()...)
	kek, err := hkdf.Key(sha256.New, shared, salt, x25519KEKInfo, 32)
	clear(shared)
	if err != nil {
		return PublicSlot{}, err
	}
	block, err := aes.NewCipher(kek)
	clear(kek)
	if err != nil {
		return PublicSlot{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return PublicSlot{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return PublicSlot{}, err
	}
	hdr := PublicHeader{EncKeyID: meta.EncKeyID, BrowserID: meta.BrowserID, StateSeq: meta.StateSeq}
	return PublicSlot{
		EphemPubKey: ephemeral.PublicKey().Bytes(),
		Nonce:       nonce,
		WrappedDEK:  aead.Seal(nil, nonce, dek, []byte(dekAAD(hdr))),
	}, nil
}

func dekAAD(hdr PublicHeader) string {
	return fmt.Sprintf("%s%s|%s|%s", dekPublicAAD, hdr.EncKeyID, hdr.BrowserID, strconv.FormatUint(hdr.StateSeq, 10))
}
