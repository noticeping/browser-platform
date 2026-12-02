package capsule

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const (
	Magic           = "BPBNDL01"
	PublicHeaderLen = 64 * 1024
	ChunkSize       = 4 * 1024 * 1024
)

const headerSignatureDomain = "bpbundle-v1-hdr\x00"

type PublicSlot struct {
	EphemPubKey []byte `json:"ephem_pub_key"`
	Nonce       []byte `json:"nonce"`
	WrappedDEK  []byte `json:"wrapped_dek"`
}

type PublicKeySlot = PublicSlot

type PassphraseSlot struct {
	Salt           []byte `json:"salt"`
	Time           uint32 `json:"time"`
	MemoryKiB      uint32 `json:"memory_kib"`
	Threads        uint32 `json:"threads"`
	Nonce          []byte `json:"nonce"`
	WrappedPrivKey []byte `json:"wrapped_priv_key"`
}

type PublicHeader struct {
	FormatVersion   uint32          `json:"format_version"`
	BrowserID       string          `json:"browser_id"`
	OwnerEpoch      uint64          `json:"owner_epoch"`
	StateSeq        uint64          `json:"state_seq"`
	EncKeyID        string          `json:"enc_key_id"`
	SigKeyID        string          `json:"sig_key_id"`
	StreamBaseNonce []byte          `json:"stream_base_nonce"`
	PubSlot         PublicSlot      `json:"pub_slot"`
	CenterSlot      *PublicSlot     `json:"center_slot,omitempty"`
	PassSlot        *PassphraseSlot `json:"pass_slot,omitempty"`
	Signature       []byte          `json:"signature,omitempty"`
}

type Manifest struct {
	BrowserID      string          `json:"browser_id"`
	Name           string          `json:"name"`
	Engine         string          `json:"engine"`
	EngineVersion  string          `json:"engine_version"`
	OriginPlatform string          `json:"origin_platform"`
	OSPersona      string          `json:"os_persona"`
	Tags           []string        `json:"tags"`
	CacheMode      string          `json:"cache_mode,omitempty"`
	LeasePolicy    string          `json:"lease_policy,omitempty"`
	Notes          string          `json:"notes"`
	Proxy          string          `json:"proxy"`
	Fingerprint    json.RawMessage `json:"fingerprint"`
	ResinState     json.RawMessage `json:"resin_state"`
	Policy         json.RawMessage `json:"policy"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

type VaultKeyPair struct {
	PublicKey       []byte
	PrivateKey      []byte
	CenterPublicKey []byte
	PassSlot        *PassphraseSlot
}

func (key *VaultKeyPair) PublicOnly() VaultKeyPair {
	clear(key.PrivateKey)
	key.PrivateKey = nil
	return VaultKeyPair{
		PublicKey:       append([]byte(nil), key.PublicKey...),
		CenterPublicKey: append([]byte(nil), key.CenterPublicKey...),
		PassSlot:        clonePassphraseSlot(key.PassSlot),
	}
}

type SealMeta struct {
	BrowserID  string
	OwnerEpoch uint64
	StateSeq   uint64
	EncKeyID   string
}

type Signer struct {
	SigKeyID   string
	PrivateKey ed25519.PrivateKey
}

type Limits struct {
	MaxBytes   int64
	MaxFiles   int
	MaxPathLen int
}

type OpenResult struct {
	Manifest     Manifest
	SessionFiles map[string][]byte
}

func InspectHeader(r io.Reader) (PublicHeader, error) {
	hdr, _, err := readPublicHeader(r)
	return hdr, err
}

func Seal(w io.Writer, profileDir string, sessionFiles map[string][]byte, meta SealMeta, manifest Manifest, vaultPub VaultKeyPair, signer Signer) (PublicHeader, error) {
	if meta.BrowserID == "" || meta.EncKeyID == "" || signer.SigKeyID == "" || manifest.BrowserID != meta.BrowserID || len(vaultPub.PublicKey) != 32 || len(signer.PrivateKey) != ed25519.PrivateKeySize {
		return PublicHeader{}, errors.New("invalid capsule sealing input")
	}
	if vaultPub.PassSlot != nil {
		if err := validatePassphraseSlot(*vaultPub.PassSlot); err != nil {
			return PublicHeader{}, err
		}
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return PublicHeader{}, err
	}
	baseNonce := make([]byte, 12)
	if _, err := rand.Read(baseNonce); err != nil {
		return PublicHeader{}, err
	}
	pubSlot, err := wrapDEK(dek, vaultPub.PublicKey, meta)
	if err != nil {
		return PublicHeader{}, err
	}
	var centerSlot *PublicSlot
	if len(vaultPub.CenterPublicKey) != 0 {
		if len(vaultPub.CenterPublicKey) != 32 {
			return PublicHeader{}, errors.New("invalid center vault public key")
		}
		wrapped, err := wrapDEK(dek, vaultPub.CenterPublicKey, meta)
		if err != nil {
			return PublicHeader{}, err
		}
		centerSlot = &wrapped
	}
	hdr := PublicHeader{
		FormatVersion:   1,
		BrowserID:       meta.BrowserID,
		OwnerEpoch:      meta.OwnerEpoch,
		StateSeq:        meta.StateSeq,
		EncKeyID:        meta.EncKeyID,
		SigKeyID:        signer.SigKeyID,
		StreamBaseNonce: baseNonce,
		PubSlot:         pubSlot,
		CenterSlot:      centerSlot,
		PassSlot:        clonePassphraseSlot(vaultPub.PassSlot),
	}
	unsigned, err := json.Marshal(hdr)
	if err != nil {
		return PublicHeader{}, err
	}
	hdr.Signature = ed25519.Sign(signer.PrivateKey, append([]byte(headerSignatureDomain), unsigned...))
	encoded, err := json.Marshal(hdr)
	if err != nil {
		return PublicHeader{}, err
	}
	if len(encoded) > PublicHeaderLen {
		return PublicHeader{}, errors.New("public header is too large")
	}
	if _, err := io.WriteString(w, Magic); err != nil {
		return PublicHeader{}, err
	}
	if err := binary.Write(w, binary.BigEndian, uint32(len(encoded))); err != nil {
		return PublicHeader{}, err
	}
	if _, err := w.Write(encoded); err != nil {
		return PublicHeader{}, err
	}
	if err := writeArchive(w, profileDir, sessionFiles, manifest, dek, baseNonce, encoded); err != nil {
		return PublicHeader{}, err
	}
	return hdr, nil
}

func OpenWithDEK(r io.Reader, dek []byte, dstProfileDir string, limits Limits) (OpenResult, error) {
	hdr, encoded, err := readPublicHeader(r)
	if err != nil {
		return OpenResult{}, err
	}
	if len(dek) != 32 {
		return OpenResult{}, errors.New("invalid data encryption key")
	}
	return openArchive(r, hdr, encoded, dek, dstProfileDir, limits)
}

func InspectManifestWithDEK(r io.Reader, dek []byte) (Manifest, error) {
	hdr, encoded, err := readPublicHeader(r)
	if err != nil {
		return Manifest{}, err
	}
	if len(dek) != 32 {
		return Manifest{}, errors.New("invalid data encryption key")
	}
	return inspectArchiveManifest(r, hdr, encoded, dek)
}

func OpenWithPrivateKey(r io.Reader, recipientPrivKey []byte, dstProfileDir string, limits Limits) (OpenResult, error) {
	hdr, encoded, err := readPublicHeader(r)
	if err != nil {
		return OpenResult{}, err
	}
	dek, err := UnwrapDEK(hdr, recipientPrivKey)
	if err != nil {
		return OpenResult{}, err
	}
	return openArchive(r, hdr, encoded, dek, dstProfileDir, limits)
}

func OpenWithPassphrase(r io.Reader, passphrase, dstProfileDir string, limits Limits) (OpenResult, error) {
	hdr, encoded, err := readPublicHeader(r)
	if err != nil {
		return OpenResult{}, err
	}
	if hdr.PassSlot == nil {
		return OpenResult{}, errors.New("capsule has no passphrase recovery slot")
	}
	privateKey, err := RecoverPrivateKey(*hdr.PassSlot, hdr.EncKeyID, passphrase)
	if err != nil {
		return OpenResult{}, err
	}
	dek, err := UnwrapDEK(hdr, privateKey)
	clear(privateKey)
	if err != nil {
		return OpenResult{}, err
	}
	return openArchive(r, hdr, encoded, dek, dstProfileDir, limits)
}

func readPublicHeader(r io.Reader) (PublicHeader, []byte, error) {
	magic := make([]byte, len(Magic))
	if _, err := io.ReadFull(r, magic); err != nil || string(magic) != Magic {
		return PublicHeader{}, nil, errors.New("invalid capsule magic")
	}
	var size uint32
	if err := binary.Read(r, binary.BigEndian, &size); err != nil || size == 0 || size > PublicHeaderLen {
		return PublicHeader{}, nil, errors.New("invalid public header length")
	}
	encoded := make([]byte, size)
	if _, err := io.ReadFull(r, encoded); err != nil {
		return PublicHeader{}, nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var hdr PublicHeader
	if err := decoder.Decode(&hdr); err != nil {
		return PublicHeader{}, nil, err
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return PublicHeader{}, nil, errors.New("invalid public header JSON")
	}
	canonical, err := json.Marshal(hdr)
	if err != nil || !bytes.Equal(canonical, encoded) {
		return PublicHeader{}, nil, errors.New("public header JSON is not canonical")
	}
	if err := validatePublicHeader(hdr); err != nil {
		return PublicHeader{}, nil, err
	}
	return hdr, encoded, nil
}

func validatePublicHeader(hdr PublicHeader) error {
	if hdr.FormatVersion != 1 || hdr.BrowserID == "" || hdr.EncKeyID == "" || hdr.SigKeyID == "" || len(hdr.StreamBaseNonce) != 12 || len(hdr.PubSlot.EphemPubKey) != 32 || len(hdr.PubSlot.Nonce) != 12 || len(hdr.PubSlot.WrappedDEK) != 48 || len(hdr.Signature) != ed25519.SignatureSize {
		return errors.New("invalid public header fields")
	}
	if hdr.PassSlot != nil {
		if err := validatePassphraseSlot(*hdr.PassSlot); err != nil {
			return err
		}
	}
	if hdr.CenterSlot != nil && !validPublicSlot(*hdr.CenterSlot) {
		return errors.New("invalid center public slot")
	}
	return nil
}

func validPublicSlot(slot PublicSlot) bool {
	return len(slot.EphemPubKey) == 32 && len(slot.Nonce) == 12 && len(slot.WrappedDEK) == 48
}

func validatePassphraseSlot(slot PassphraseSlot) error {
	if slot.Time < 1 || slot.Time > 10 || slot.MemoryKiB < 16384 || slot.MemoryKiB > 262144 || slot.Threads < 1 || slot.Threads > 16 || len(slot.Salt) != 16 || len(slot.Nonce) != 12 || len(slot.WrappedPrivKey) != 48 {
		return errors.New("invalid passphrase recovery slot")
	}
	return nil
}

func clonePassphraseSlot(slot *PassphraseSlot) *PassphraseSlot {
	if slot == nil {
		return nil
	}
	return &PassphraseSlot{
		Salt:           append([]byte(nil), slot.Salt...),
		Time:           slot.Time,
		MemoryKiB:      slot.MemoryKiB,
		Threads:        slot.Threads,
		Nonce:          append([]byte(nil), slot.Nonce...),
		WrappedPrivKey: append([]byte(nil), slot.WrappedPrivKey...),
	}
}

func VerifyHeaderSignature(hdr PublicHeader, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize || len(hdr.Signature) != ed25519.SignatureSize {
		return errors.New("invalid header signature")
	}
	signature := append([]byte(nil), hdr.Signature...)
	hdr.Signature = nil
	unsigned, err := json.Marshal(hdr)
	if err != nil || !ed25519.Verify(pub, append([]byte(headerSignatureDomain), unsigned...), signature) {
		return errors.New("invalid header signature")
	}
	return nil
}
