package centerbackup

import (
	"archive/tar"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/osutil"
	"github.com/klauspost/compress/zstd"
)

const (
	Magic           = "BPCNTR01"
	HeaderLen       = 64 * 1024
	maxCompressed   = 256 << 20
	maxUncompressed = 512 << 20
	gcmTagSize      = 16
	backupScopeID   = "center-backup"
)

var centerFiles = [...]string{"center.db", "ca.json", "secret.key", "vault_key.json"}

type Header struct {
	FormatVersion uint32                  `json:"format_version"`
	CreatedAt     int64                   `json:"created_at"`
	CenterVersion string                  `json:"center_version,omitempty"`
	EncKeyID      string                  `json:"enc_key_id"`
	PubSlot       capsule.PublicKeySlot   `json:"pub_slot"`
	PassSlot      *capsule.PassphraseSlot `json:"pass_slot"`
	CACertPEM     string                  `json:"ca_cert_pem"`
	Signature     []byte                  `json:"signature,omitempty"`
}

type PackInput struct {
	DBPath        string
	CAJSON        []byte
	SecretKey     []byte
	VaultKeyJSON  []byte
	Vault         capsule.VaultKeyPair
	EncKeyID      string
	CASigner      ed25519.PrivateKey
	CACertPEM     []byte
	CenterVersion string
}

type RestoreMeta struct {
	CreatedAt     int64
	CenterVersion string
	EncKeyID      string
	Files         []string
}

func Pack(input PackInput, dst io.Writer) (string, int64, error) {
	if dst == nil || input.DBPath == "" || len(input.CAJSON) == 0 || len(input.SecretKey) == 0 || len(input.VaultKeyJSON) == 0 || input.Vault.PassSlot == nil || len(input.Vault.PublicKey) != 32 || len(input.CASigner) != ed25519.PrivateKeySize || len(input.CACertPEM) == 0 || input.EncKeyID == "" {
		return "", 0, errors.New("invalid center backup input")
	}
	if err := capsule.ValidatePassphraseSlot(*input.Vault.PassSlot); err != nil {
		return "", 0, err
	}
	certPublicKey, err := certificatePublicKey(input.CACertPEM)
	if err != nil {
		return "", 0, err
	}
	if !bytes.Equal(certPublicKey, input.CASigner.Public().(ed25519.PublicKey)) {
		return "", 0, errors.New("center backup signer does not match CA certificate")
	}
	db, err := os.Open(input.DBPath)
	if err != nil {
		return "", 0, err
	}
	defer db.Close()
	dbInfo, err := db.Stat()
	if err != nil {
		return "", 0, err
	}
	if !dbInfo.Mode().IsRegular() || dbInfo.Size() == 0 {
		return "", 0, errors.New("center.db must be a non-empty regular file")
	}
	if err := validateArchiveSize(dbInfo.Size(), input); err != nil {
		return "", 0, err
	}
	compressed, err := compressArchive(db, dbInfo.Size(), input)
	if err != nil {
		return "", 0, err
	}
	defer clear(compressed)
	dek := make([]byte, 32)
	defer clear(dek)
	if _, err := rand.Read(dek); err != nil {
		return "", 0, err
	}
	pubSlot, err := capsule.WrapDEK(dek, input.Vault.PublicKey, capsule.SealMeta{BrowserID: backupScopeID, EncKeyID: input.EncKeyID})
	if err != nil {
		return "", 0, err
	}
	header := Header{
		FormatVersion: 1,
		CreatedAt:     time.Now().Unix(),
		CenterVersion: input.CenterVersion,
		EncKeyID:      input.EncKeyID,
		PubSlot:       pubSlot,
		PassSlot:      input.Vault.PassSlot,
		CACertPEM:     string(input.CACertPEM),
	}
	unsignedHeader, err := json.Marshal(header)
	if err != nil {
		return "", 0, err
	}
	header.Signature = ed25519.Sign(input.CASigner, unsignedHeader)
	encodedHeader, err := json.Marshal(header)
	if err != nil {
		return "", 0, err
	}
	if len(encodedHeader) == 0 || len(encodedHeader) > HeaderLen {
		return "", 0, errors.New("center backup header is too large")
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return "", 0, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", 0, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", 0, err
	}
	unsignedHash := sha256.Sum256(unsignedHeader)
	ciphertext := aead.Seal(nil, nonce, compressed, unsignedHash[:])
	defer clear(ciphertext)
	output := &digestWriter{writer: dst, hash: sha256.New()}
	if _, err := io.WriteString(output, Magic); err != nil {
		return "", output.size, err
	}
	var encodedLength [4]byte
	binary.BigEndian.PutUint32(encodedLength[:], uint32(len(encodedHeader)))
	if _, err := output.Write(encodedLength[:]); err != nil {
		return "", output.size, err
	}
	if _, err := output.Write(encodedHeader); err != nil {
		return "", output.size, err
	}
	if _, err := output.Write(nonce); err != nil {
		return "", output.size, err
	}
	if _, err := output.Write(ciphertext); err != nil {
		return "", output.size, err
	}
	return hex.EncodeToString(output.hash.Sum(nil)), output.size, nil
}

func InspectHeader(src io.Reader) (Header, error) {
	header, _, err := readHeader(src)
	return header, err
}

func Restore(src io.Reader, passphrase, dstDir string, force bool) (RestoreMeta, error) {
	if passphrase == "" || dstDir == "" {
		return RestoreMeta{}, errors.New("passphrase and destination directory are required")
	}
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return RestoreMeta{}, err
	}
	if err := osutil.RejectNetworkFS(dstDir); err != nil {
		return RestoreMeta{}, err
	}
	root, err := os.OpenRoot(dstDir)
	if err != nil {
		return RestoreMeta{}, err
	}
	defer root.Close()
	if !force {
		if err := requireEmptyTargets(root); err != nil {
			return RestoreMeta{}, err
		}
	}
	header, unsignedHeader, err := readHeader(src)
	if err != nil {
		return RestoreMeta{}, err
	}
	privateKey, err := capsule.UnwrapVaultKey(header.EncKeyID, header.PassSlot, passphrase)
	if err != nil {
		return RestoreMeta{}, err
	}
	defer clear(privateKey)
	dek, err := capsule.UnwrapDEK(capsule.PublicHeader{
		FormatVersion:   1,
		BrowserID:       backupScopeID,
		EncKeyID:        header.EncKeyID,
		SigKeyID:        backupScopeID,
		StreamBaseNonce: make([]byte, 12),
		PubSlot:         header.PubSlot,
		Signature:       make([]byte, ed25519.SignatureSize),
	}, privateKey)
	if err != nil {
		return RestoreMeta{}, err
	}
	defer clear(dek)
	block, err := aes.NewCipher(dek)
	if err != nil {
		return RestoreMeta{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return RestoreMeta{}, err
	}
	var nonce [12]byte
	if _, err := io.ReadFull(src, nonce[:]); err != nil {
		return RestoreMeta{}, err
	}
	ciphertext, err := io.ReadAll(io.LimitReader(src, maxCompressed+gcmTagSize+1))
	if err != nil {
		return RestoreMeta{}, err
	}
	defer clear(ciphertext)
	if int64(len(ciphertext)) > maxCompressed+gcmTagSize {
		return RestoreMeta{}, errors.New("center backup compressed payload is too large")
	}
	unsignedHash := sha256.Sum256(unsignedHeader)
	compressed, err := aead.Open(nil, nonce[:], ciphertext, unsignedHash[:])
	if err != nil {
		return RestoreMeta{}, errors.New("center backup authentication failed")
	}
	defer clear(compressed)
	decoded, err := decompressArchive(compressed)
	if err != nil {
		return RestoreMeta{}, err
	}
	defer clear(decoded)
	files, err := parseArchive(decoded)
	defer clearFiles(files)
	if err != nil {
		return RestoreMeta{}, err
	}
	if err := stageAndInstall(root, dstDir, files, force); err != nil {
		return RestoreMeta{}, err
	}
	return RestoreMeta{
		CreatedAt:     header.CreatedAt,
		CenterVersion: header.CenterVersion,
		EncKeyID:      header.EncKeyID,
		Files:         append([]string(nil), centerFiles[:]...),
	}, nil
}

func readHeader(src io.Reader) (Header, []byte, error) {
	magic := make([]byte, len(Magic))
	if _, err := io.ReadFull(src, magic); err != nil || string(magic) != Magic {
		return Header{}, nil, errors.New("invalid center backup magic")
	}
	var headerSize uint32
	if err := binary.Read(src, binary.BigEndian, &headerSize); err != nil || headerSize == 0 || headerSize > HeaderLen {
		return Header{}, nil, errors.New("invalid center backup header length")
	}
	encoded := make([]byte, headerSize)
	if _, err := io.ReadFull(src, encoded); err != nil {
		return Header{}, nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var header Header
	if err := decoder.Decode(&header); err != nil {
		return Header{}, nil, err
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return Header{}, nil, errors.New("invalid center backup header JSON")
	}
	canonical, err := json.Marshal(header)
	if err != nil || !bytes.Equal(canonical, encoded) {
		return Header{}, nil, errors.New("center backup header JSON is not canonical")
	}
	if err := validateHeader(header); err != nil {
		return Header{}, nil, err
	}
	signature := append([]byte(nil), header.Signature...)
	header.Signature = nil
	unsigned, err := json.Marshal(header)
	if err != nil {
		return Header{}, nil, err
	}
	publicKey, err := certificatePublicKey([]byte(header.CACertPEM))
	if err != nil {
		return Header{}, nil, err
	}
	if !ed25519.Verify(publicKey, unsigned, signature) {
		return Header{}, nil, errors.New("invalid center backup header signature")
	}
	header.Signature = signature
	return header, unsigned, nil
}

func validateHeader(header Header) error {
	if header.FormatVersion != 1 || header.CreatedAt <= 0 || header.EncKeyID == "" || header.PassSlot == nil || header.CACertPEM == "" || len(header.Signature) != ed25519.SignatureSize {
		return errors.New("invalid center backup header fields")
	}
	if len(header.PubSlot.EphemPubKey) != 32 || len(header.PubSlot.Nonce) != 12 || len(header.PubSlot.WrappedDEK) != 48 {
		return errors.New("invalid center backup public key slot")
	}
	return capsule.ValidatePassphraseSlot(*header.PassSlot)
}

func certificatePublicKey(data []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid center CA certificate PEM")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	publicKey, ok := certificate.PublicKey.(ed25519.PublicKey)
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.New("center CA certificate must use Ed25519")
	}
	return publicKey, nil
}

func validateArchiveSize(dbSize int64, input PackInput) error {
	fileSizes := []int64{dbSize, int64(len(input.CAJSON)), int64(len(input.SecretKey)), int64(len(input.VaultKeyJSON))}
	total := int64(1024)
	for _, size := range fileSizes {
		if size <= 0 || size > maxUncompressed {
			return errors.New("center backup contains an empty or oversized file")
		}
		padded := (size + 511) / 512 * 512
		total += 512 + padded
	}
	if total > maxUncompressed {
		return errors.New("center backup archive exceeds the uncompressed size limit")
	}
	return nil
}

func compressArchive(db *os.File, dbSize int64, input PackInput) ([]byte, error) {
	var compressed bytes.Buffer
	limited := &limitedWriter{writer: &compressed, remaining: maxCompressed}
	encoder, err := zstd.NewWriter(limited, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(8<<20))
	if err != nil {
		return nil, err
	}
	tarWriter := tar.NewWriter(encoder)
	writeErr := writeTarFile(tarWriter, "center.db", db, dbSize)
	if writeErr == nil {
		writeErr = writeTarBytes(tarWriter, "ca.json", input.CAJSON)
	}
	if writeErr == nil {
		writeErr = writeTarBytes(tarWriter, "secret.key", input.SecretKey)
	}
	if writeErr == nil {
		writeErr = writeTarBytes(tarWriter, "vault_key.json", input.VaultKeyJSON)
	}
	tarErr := tarWriter.Close()
	encoderErr := encoder.Close()
	if writeErr != nil {
		return nil, writeErr
	}
	if tarErr != nil {
		return nil, tarErr
	}
	if encoderErr != nil {
		return nil, encoderErr
	}
	return compressed.Bytes(), nil
}

func writeTarFile(writer *tar.Writer, name string, source io.Reader, size int64) error {
	if err := writer.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600, Size: size}); err != nil {
		return err
	}
	_, err := io.CopyN(writer, source, size)
	return err
}

func writeTarBytes(writer *tar.Writer, name string, content []byte) error {
	if err := writer.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(content))}); err != nil {
		return err
	}
	_, err := writer.Write(content)
	return err
}

func decompressArchive(compressed []byte) ([]byte, error) {
	decoder, err := zstd.NewReader(bytes.NewReader(compressed), zstd.WithDecoderMaxWindow(8<<20), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer decoder.Close()
	decoded, err := io.ReadAll(io.LimitReader(decoder, maxUncompressed+1))
	if err != nil {
		clear(decoded)
		return nil, err
	}
	if int64(len(decoded)) > maxUncompressed {
		clear(decoded)
		return nil, errors.New("center backup archive exceeds the uncompressed size limit")
	}
	return decoded, nil
}

func parseArchive(decoded []byte) (map[string][]byte, error) {
	files := make(map[string][]byte, len(centerFiles))
	reader := bytes.NewReader(decoded)
	tarReader := tar.NewReader(reader)
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return files, err
		}
		if strings.ContainsAny(header.Name, `/\`) {
			return files, errors.New("center backup archive contains a path")
		}
		if !isCenterFile(header.Name) {
			return files, fmt.Errorf("center backup archive contains unknown file %q", header.Name)
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			return files, errors.New("center backup archive contains a non-regular file")
		}
		if _, exists := files[header.Name]; exists {
			return files, fmt.Errorf("center backup archive contains duplicate file %q", header.Name)
		}
		if header.Size <= 0 || header.Size > maxUncompressed {
			return files, errors.New("center backup archive contains an empty or oversized file")
		}
		content, err := io.ReadAll(tarReader)
		if err != nil {
			return files, err
		}
		if int64(len(content)) != header.Size {
			clear(content)
			return files, errors.New("center backup archive file size mismatch")
		}
		files[header.Name] = content
	}
	if len(files) != len(centerFiles) {
		return files, errors.New("center backup archive is missing required files")
	}
	trailing, err := io.ReadAll(reader)
	if err != nil {
		return files, err
	}
	for _, value := range trailing {
		if value != 0 {
			return files, errors.New("center backup archive has trailing data")
		}
	}
	return files, nil
}

func isCenterFile(name string) bool {
	for _, candidate := range centerFiles {
		if name == candidate {
			return true
		}
	}
	return false
}

func requireEmptyTargets(root *os.Root) error {
	for _, name := range centerFiles {
		_, err := root.Lstat(name)
		if err == nil {
			return fmt.Errorf("destination already contains %s", name)
		}
		if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func stageAndInstall(root *os.Root, dstDir string, files map[string][]byte, force bool) error {
	stageDir, err := os.MkdirTemp(dstDir, ".bpcenter-restore-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageDir)
	stageName := filepath.Base(stageDir)
	if err := root.Mkdir(filepath.Join(stageName, "previous"), 0o700); err != nil {
		return err
	}
	for _, name := range centerFiles {
		path := filepath.Join(stageName, name)
		file, err := root.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, writeErr := io.Copy(file, bytes.NewReader(files[name]))
		syncErr := file.Sync()
		closeErr := file.Close()
		if writeErr != nil {
			return writeErr
		}
		if syncErr != nil {
			return syncErr
		}
		if closeErr != nil {
			return closeErr
		}
		if err := root.Chmod(path, 0o600); err != nil {
			return err
		}
	}
	backupNames := append([]string(nil), centerFiles[:]...)
	backupNames = append(backupNames, "center.db-wal", "center.db-shm")
	var moved []string
	if force {
		for _, name := range backupNames {
			_, err := root.Lstat(name)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return rollbackFiles(root, stageName, nil, moved, err)
			}
			if err := root.Rename(name, filepath.Join(stageName, "previous", name)); err != nil {
				return rollbackFiles(root, stageName, nil, moved, err)
			}
			moved = append(moved, name)
		}
	}
	var installed []string
	for _, name := range centerFiles {
		if err := root.Rename(filepath.Join(stageName, name), name); err != nil {
			return rollbackFiles(root, stageName, installed, moved, err)
		}
		installed = append(installed, name)
	}
	return os.RemoveAll(stageDir)
}

func rollbackFiles(root *os.Root, stageName string, installed, moved []string, cause error) error {
	var rollbackErr error
	for index := len(installed) - 1; index >= 0; index-- {
		if err := root.Remove(installed[index]); err != nil && !os.IsNotExist(err) {
			rollbackErr = errors.Join(rollbackErr, err)
		}
	}
	for index := len(moved) - 1; index >= 0; index-- {
		backup := filepath.Join(stageName, "previous", moved[index])
		if err := root.Rename(backup, moved[index]); err != nil {
			rollbackErr = errors.Join(rollbackErr, err)
		}
	}
	return errors.Join(cause, rollbackErr)
}

func clearFiles(files map[string][]byte) {
	for _, content := range files {
		clear(content)
	}
}

type limitedWriter struct {
	writer    io.Writer
	remaining int64
}

func (writer *limitedWriter) Write(data []byte) (int, error) {
	if int64(len(data)) > writer.remaining {
		return 0, errors.New("center backup compressed payload exceeds the size limit")
	}
	n, err := writer.writer.Write(data)
	writer.remaining -= int64(n)
	return n, err
}

type digestWriter struct {
	writer io.Writer
	hash   hash.Hash
	size   int64
}

func (writer *digestWriter) Write(data []byte) (int, error) {
	n, err := writer.writer.Write(data)
	if n > 0 {
		_, _ = writer.hash.Write(data[:n])
		writer.size += int64(n)
	}
	if err == nil && n != len(data) {
		return n, io.ErrShortWrite
	}
	return n, err
}
