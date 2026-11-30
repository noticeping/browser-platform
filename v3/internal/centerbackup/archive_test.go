package centerbackup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	"browser-platform/v3/internal/capsule"
)

const testPassphrase = "forest-canvas-4827-harbor"

type archiveFixture struct {
	input PackInput
	files map[string][]byte
	pass  string
}

func newArchiveFixture(t *testing.T) archiveFixture {
	t.Helper()
	root := t.TempDir()
	dbPath := filepath.Join(root, "center.db")
	files := map[string][]byte{
		"center.db":      []byte("sqlite center database contents"),
		"ca.json":        []byte(`{"ca":"configuration"}`),
		"secret.key":     []byte("private ca secret"),
		"vault_key.json": []byte(`{"enc_key_id":"key-1"}`),
	}
	if err := os.WriteFile(dbPath, files["center.db"], 0o600); err != nil {
		t.Fatal(err)
	}
	vault, err := capsule.GenerateVaultKey("key-1", testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	caPublicKey, caSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Browser Platform Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, caPublicKey, caSigner)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	return archiveFixture{
		input: PackInput{
			DBPath:        dbPath,
			CAJSON:        files["ca.json"],
			SecretKey:     files["secret.key"],
			VaultKeyJSON:  files["vault_key.json"],
			Vault:         vault,
			EncKeyID:      "key-1",
			CASigner:      caSigner,
			CACertPEM:     certificatePEM,
			CenterVersion: "v3.0",
		},
		files: files,
		pass:  testPassphrase,
	}
}

func packFixture(t *testing.T, fixture archiveFixture) []byte {
	t.Helper()
	var encoded bytes.Buffer
	digest, size, err := Pack(fixture.input, &encoded)
	if err != nil {
		t.Fatal(err)
	}
	if size != int64(encoded.Len()) {
		t.Fatalf("reported size = %d, encoded size = %d", size, encoded.Len())
	}
	actualDigest := sha256.Sum256(encoded.Bytes())
	if digest != hex.EncodeToString(actualDigest[:]) {
		t.Fatalf("reported digest = %s", digest)
	}
	return encoded.Bytes()
}

func TestPackInspectAndRestoreRoundTrip(t *testing.T) {
	fixture := newArchiveFixture(t)
	encoded := packFixture(t, fixture)
	header, err := InspectHeader(bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	if header.EncKeyID != "key-1" || header.CenterVersion != "v3.0" || header.PassSlot == nil {
		t.Fatalf("inspected header = %#v", header)
	}
	dstDir := filepath.Join(t.TempDir(), "restored")
	meta, err := Restore(bytes.NewReader(encoded), fixture.pass, dstDir, false)
	if err != nil {
		t.Fatal(err)
	}
	if meta.EncKeyID != "key-1" || meta.CenterVersion != "v3.0" || !reflect.DeepEqual(meta.Files, centerFiles[:]) {
		t.Fatalf("restore metadata = %#v", meta)
	}
	for name, want := range fixture.files {
		path := filepath.Join(dstDir, name)
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %04o, want 0600", name, info.Mode().Perm())
		}
	}
}

func TestRestoreWrongPassphraseDoesNotInstallFiles(t *testing.T) {
	fixture := newArchiveFixture(t)
	encoded := packFixture(t, fixture)
	dstDir := t.TempDir()
	sentinel := filepath.Join(dstDir, "operator-note")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(bytes.NewReader(encoded), "incorrect passphrase", dstDir, false); err == nil {
		t.Fatal("incorrect passphrase was accepted")
	}
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "keep" {
		t.Fatalf("sentinel after failed restore = %q, error = %v", got, err)
	}
	for _, name := range centerFiles {
		if _, err := os.Stat(filepath.Join(dstDir, name)); !os.IsNotExist(err) {
			t.Fatalf("failed restore installed %s", name)
		}
	}
}

func TestRestoreRejectsTamperedCiphertext(t *testing.T) {
	fixture := newArchiveFixture(t)
	encoded := packFixture(t, fixture)
	changed := append([]byte(nil), encoded...)
	headerSize := binary.BigEndian.Uint32(changed[len(Magic) : len(Magic)+4])
	ciphertextOffset := len(Magic) + 4 + int(headerSize) + 12
	changed[ciphertextOffset] ^= 1
	if _, err := Restore(bytes.NewReader(changed), fixture.pass, t.TempDir(), false); err == nil {
		t.Fatal("tampered ciphertext was accepted")
	}
}

func TestInspectRejectsTamperedHeader(t *testing.T) {
	fixture := newArchiveFixture(t)
	encoded := packFixture(t, fixture)
	changed := append([]byte(nil), encoded...)
	field := []byte(`"center_version":"v3.0"`)
	index := bytes.Index(changed, field)
	if index < 0 {
		t.Fatal("center version was not present in header")
	}
	changed[index+len(field)-2] = '1'
	if _, err := InspectHeader(bytes.NewReader(changed)); err == nil {
		t.Fatal("tampered header was accepted")
	}
}

func TestRestoreForceReplacesFilesAndRemovesSQLiteSidecars(t *testing.T) {
	fixture := newArchiveFixture(t)
	encoded := packFixture(t, fixture)
	dstDir := t.TempDir()
	for name, content := range map[string]string{
		"center.db":     "old database",
		"center.db-wal": "stale wal",
		"center.db-shm": "stale shm",
	} {
		if err := os.WriteFile(filepath.Join(dstDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Restore(bytes.NewReader(encoded), fixture.pass, dstDir, false); err == nil {
		t.Fatal("restore accepted an existing center.db")
	}
	if got, err := os.ReadFile(filepath.Join(dstDir, "center.db")); err != nil || string(got) != "old database" {
		t.Fatalf("center.db after rejected restore = %q, error = %v", got, err)
	}
	if _, err := Restore(bytes.NewReader(encoded), fixture.pass, dstDir, true); err != nil {
		t.Fatal(err)
	}
	for name, want := range fixture.files {
		got, err := os.ReadFile(filepath.Join(dstDir, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("restored %s = %q, error = %v", name, got, err)
		}
	}
	for _, name := range []string{"center.db-wal", "center.db-shm"} {
		if _, err := os.Stat(filepath.Join(dstDir, name)); !os.IsNotExist(err) {
			t.Fatalf("stale SQLite sidecar %s remains", name)
		}
	}
}
