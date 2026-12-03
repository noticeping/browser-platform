package capsule

import (
	"archive/tar"
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

const recoveryPassphrase = "forest-canvas-4827-harbor"

type testCapsule struct {
	data       []byte
	dek        []byte
	vault      VaultKeyPair
	signer     Signer
	manifest   Manifest
	profileDir string
}

func newTestCapsule(t *testing.T, largeProfile bool) testCapsule {
	t.Helper()
	profileDir := filepath.Join(t.TempDir(), "profile")
	for name, content := range map[string]string{
		"Cookies":             "encrypted cookies",
		"Default/Cookies":     "default encrypted cookies",
		"Default/Preferences": "frozen preferences",
		"Cache/junk":          "temporary data",
		"Downloads/download":  "downloaded data",
	} {
		path := filepath.Join(profileDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if largeProfile {
		file, err := os.Create(filepath.Join(profileDir, "large.bin"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.CopyN(file, rand.Reader, ChunkSize+64*1024); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	vault, err := GenerateVaultKey("enc-key-1", recoveryPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest := Manifest{
		BrowserID:      "br-0123456789abcdef0123456789abcdef",
		Name:           "secret browser name",
		Engine:         "chromium",
		EngineVersion:  "125.0",
		OriginPlatform: "linux/amd64",
		OSPersona:      "windows",
		Tags:           []string{"private", "research"},
		Notes:          "secret operator note",
		Proxy:          "http://user:secret-proxy-password@127.0.0.1:8080",
		Fingerprint:    json.RawMessage(`{"seed":"private-seed"}`),
		ResinState:     json.RawMessage(`{"round":4}`),
		Policy:         json.RawMessage(`{"network":"proxy-only"}`),
		UpdatedAt:      time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
	}
	var data bytes.Buffer
	publicVaultInput := VaultKeyPair{
		PublicKey:  append([]byte(nil), vault.PublicKey...),
		PrivateKey: append([]byte(nil), vault.PrivateKey...),
		PassSlot:   clonePassphraseSlot(vault.PassSlot),
	}
	_, err = Seal(&data, profileDir, map[string][]byte{"cookies.json": []byte(`{"cookie":"private"}`)}, SealMeta{
		BrowserID:  manifest.BrowserID,
		OwnerEpoch: 7,
		StateSeq:   9,
		EncKeyID:   "enc-key-1",
	}, manifest, publicVaultInput.PublicOnly(), Signer{SigKeyID: "sig-key-1", PrivateKey: signingKey})
	if err != nil {
		t.Fatal(err)
	}
	return testCapsule{data: data.Bytes(), vault: vault, signer: Signer{SigKeyID: "sig-key-1", PrivateKey: signingKey}, manifest: manifest, profileDir: profileDir}
}

func TestCapsuleRoundTripAndRecovery(t *testing.T) {
	fixture := newTestCapsule(t, false)
	header, err := InspectHeader(bytes.NewReader(fixture.data))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyHeaderSignature(header, fixture.signer.PrivateKey.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(fixture.data[:headerLength(t, fixture.data)], []byte(fixture.manifest.Notes)) || bytes.Contains(fixture.data[:headerLength(t, fixture.data)], []byte("secret-proxy-password")) || bytes.Contains(fixture.data[:headerLength(t, fixture.data)], []byte(fixture.manifest.Name)) {
		t.Fatal("sensitive manifest data is present in the public header")
	}
	if len(fixture.vault.PrivateKey) != 32 {
		t.Fatal("PublicOnly changed the vault's private key")
	}
	publicVaultInput := VaultKeyPair{
		PublicKey:  append([]byte(nil), fixture.vault.PublicKey...),
		PrivateKey: append([]byte(nil), fixture.vault.PrivateKey...),
		PassSlot:   clonePassphraseSlot(fixture.vault.PassSlot),
	}
	publicVault := publicVaultInput.PublicOnly()
	if len(publicVault.PrivateKey) != 0 || len(publicVault.PublicKey) != 32 || publicVault.PassSlot == nil {
		t.Fatal("public vault retained its private key or lost recovery data")
	}
	fixture.dek, err = UnwrapDEK(header, fixture.vault.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	destinations := []string{filepath.Join(t.TempDir(), "center-profile"), filepath.Join(t.TempDir(), "blind-profile")}
	openers := []func(string) (OpenResult, error){
		func(dest string) (OpenResult, error) {
			return OpenWithDEK(bytes.NewReader(fixture.data), fixture.dek, dest, Limits{})
		},
		func(dest string) (OpenResult, error) {
			return OpenWithPassphrase(bytes.NewReader(fixture.data), recoveryPassphrase, dest, Limits{})
		},
	}
	for i, open := range openers {
		result, err := open(destinations[i])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(manifestContent(t, result.Manifest), manifestContent(t, fixture.manifest)) {
			t.Fatalf("manifest mismatch: %#v", result.Manifest)
		}
		if string(result.SessionFiles["cookies.json"]) != `{"cookie":"private"}` {
			t.Fatalf("session contents = %#v", result.SessionFiles)
		}
		for name, expected := range map[string]string{"Cookies": "encrypted cookies", "Default/Cookies": "default encrypted cookies", "Default/Preferences": "frozen preferences"} {
			actual, err := os.ReadFile(filepath.Join(destinations[i], name))
			if err != nil {
				t.Fatal(err)
			}
			if string(actual) != expected {
				t.Fatalf("%s = %q, want %q", name, actual, expected)
			}
		}
		if _, err := os.Stat(filepath.Join(destinations[i], "Cache")); !os.IsNotExist(err) {
			t.Fatalf("cache directory was not filtered: %v", err)
		}
		if _, err := os.Stat(filepath.Join(destinations[i], "Downloads")); !os.IsNotExist(err) {
			t.Fatalf("downloads directory was not filtered: %v", err)
		}
	}
	if _, err := OpenWithPassphrase(bytes.NewReader(fixture.data), "wrong recovery passphrase", filepath.Join(t.TempDir(), "bad-profile"), Limits{}); err == nil {
		t.Fatal("incorrect recovery passphrase was accepted")
	}
}

func TestInspectManifestWithDEK(t *testing.T) {
	fixture := newTestCapsule(t, false)
	header, err := InspectHeader(bytes.NewReader(fixture.data))
	if err != nil {
		t.Fatal(err)
	}
	dek, err := UnwrapDEK(header, fixture.vault.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := InspectManifestWithDEK(bytes.NewReader(fixture.data), dek)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(manifestContent(t, manifest), manifestContent(t, fixture.manifest)) {
		t.Fatalf("manifest mismatch: %#v", manifest)
	}
	if _, err := InspectManifestWithDEK(bytes.NewReader(fixture.data), make([]byte, 32)); err == nil {
		t.Fatal("incorrect data encryption key was accepted")
	}
}

func TestCapsuleKeyRotationAndHeaderSignature(t *testing.T) {
	oldCapsule := newTestCapsule(t, false)
	oldHeader, err := InspectHeader(bytes.NewReader(oldCapsule.data))
	if err != nil {
		t.Fatal(err)
	}
	tamperedHeader := oldHeader
	tamperedHeader.StateSeq++
	if err := VerifyHeaderSignature(tamperedHeader, oldCapsule.signer.PrivateKey.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("modified public header verified")
	}
	newVault, err := GenerateVaultKey("enc-key-2", recoveryPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	_, newSigningKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var newData bytes.Buffer
	_, err = Seal(&newData, oldCapsule.profileDir, nil, SealMeta{
		BrowserID:  oldCapsule.manifest.BrowserID,
		OwnerEpoch: 8,
		StateSeq:   10,
		EncKeyID:   "enc-key-2",
	}, oldCapsule.manifest, newVault.PublicOnly(), Signer{SigKeyID: "sig-key-2", PrivateKey: newSigningKey})
	if err != nil {
		t.Fatal(err)
	}
	newHeader, err := InspectHeader(bytes.NewReader(newData.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if newHeader.EncKeyID != "enc-key-2" {
		t.Fatalf("new key ID = %q", newHeader.EncKeyID)
	}
	if err := VerifyHeaderSignature(newHeader, newSigningKey.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapDEK(newHeader, oldCapsule.vault.PrivateKey); err == nil {
		t.Fatal("old private key opened a capsule for the rotated key")
	}
	dek, err := UnwrapDEK(oldHeader, oldCapsule.vault.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithDEK(bytes.NewReader(oldCapsule.data), dek, filepath.Join(t.TempDir(), "old-profile"), Limits{}); err != nil {
		t.Fatalf("rotating keys broke old capsule recovery: %v", err)
	}
}

func TestCapsuleRejectsCiphertextTampering(t *testing.T) {
	fixture := newTestCapsule(t, false)
	tampered := append([]byte(nil), fixture.data...)
	_, chunks := splitChunks(t, tampered)
	first := chunks[0]
	tampered[first.offset+4] ^= 1
	assertOpenRejectsWithoutChangingTarget(t, fixture, tampered, Limits{})
}

func TestCapsuleRejectsTruncatedFinalAndTrailingData(t *testing.T) {
	fixture := newTestCapsule(t, false)
	_, chunks := splitChunks(t, fixture.data)
	truncated := append([]byte(nil), fixture.data[:chunks[len(chunks)-1].offset]...)
	assertOpenRejectsWithoutChangingTarget(t, fixture, truncated, Limits{})
	trailing := append(append([]byte(nil), fixture.data...), 1)
	assertOpenRejectsWithoutChangingTarget(t, fixture, trailing, Limits{})
}

func TestCapsuleRejectsReorderedChunks(t *testing.T) {
	fixture := newTestCapsule(t, true)
	headerEnd, chunks := splitChunks(t, fixture.data)
	if len(chunks) < 2 {
		t.Fatal("large fixture produced fewer than two chunks")
	}
	var reordered bytes.Buffer
	reordered.Write(fixture.data[:headerEnd])
	for _, index := range []int{1, 0} {
		reordered.Write(fixture.data[chunks[index].offset:chunks[index].end])
	}
	for _, chunk := range chunks[2:] {
		reordered.Write(fixture.data[chunk.offset:chunk.end])
	}
	assertOpenRejectsWithoutChangingTarget(t, fixture, reordered.Bytes(), Limits{})
}

func TestCapsuleRejectsUnsafeTarEntries(t *testing.T) {
	fixture := newTestCapsule(t, false)
	for _, test := range []struct {
		name    string
		entries []testTarEntry
	}{
		{name: "symbolic link", entries: []testTarEntry{{name: "manifest.json", typeflag: tar.TypeReg, content: manifestContent(t, fixture.manifest)}, {name: "profile/link", typeflag: tar.TypeSymlink, link: "../../outside"}}},
		{name: "traversal", entries: []testTarEntry{{name: "manifest.json", typeflag: tar.TypeReg, content: manifestContent(t, fixture.manifest)}, {name: "profile/../outside", typeflag: tar.TypeReg, content: []byte("bad")}}},
		{name: "duplicate path", entries: []testTarEntry{{name: "manifest.json", typeflag: tar.TypeReg, content: manifestContent(t, fixture.manifest)}, {name: "profile/Cookies", typeflag: tar.TypeReg, content: []byte("one")}, {name: "profile/Cookies", typeflag: tar.TypeReg, content: []byte("two")}}},
		{name: "hard link", entries: []testTarEntry{{name: "manifest.json", typeflag: tar.TypeReg, content: manifestContent(t, fixture.manifest)}, {name: "profile/link", typeflag: tar.TypeLink, link: "profile/Cookies"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			modified := capsuleWithTarEntries(t, fixture, test.entries)
			assertOpenRejectsWithoutChangingTarget(t, fixture, modified, Limits{})
		})
	}
}

func TestCapsuleRejectsExtractionLimit(t *testing.T) {
	fixture := newTestCapsule(t, false)
	for _, limits := range []Limits{{MaxBytes: 8}, {MaxFiles: 1}, {MaxPathLen: 4}} {
		assertOpenRejectsWithoutChangingTarget(t, fixture, fixture.data, limits)
	}
}

func TestCapsuleRejectsMissingManifest(t *testing.T) {
	fixture := newTestCapsule(t, false)
	modified := capsuleWithTarEntries(t, fixture, []testTarEntry{{name: "profile/Cookies", typeflag: tar.TypeReg, content: []byte("no manifest")}})
	assertOpenRejectsWithoutChangingTarget(t, fixture, modified, Limits{})
}

func TestArchiveFileModeKeepsWindowsFilesWritable(t *testing.T) {
	for _, mode := range []os.FileMode{0o400, 0o444, 0o644} {
		if got, want := archiveFileMode(mode, "windows"), mode|0o200; got != want {
			t.Errorf("archiveFileMode(%#o, windows) = %#o, want %#o", mode, got, want)
		}
		if got := archiveFileMode(mode, "linux"); got != mode {
			t.Errorf("archiveFileMode(%#o, linux) = %#o, want %#o", mode, got, mode)
		}
	}
}

func TestGenerateVaultKeyRequiresStrongPassphrase(t *testing.T) {
	for _, passphrase := range []string{"short", "aaaaaaaaaaaa"} {
		if _, err := GenerateVaultKey("enc-key", passphrase); err == nil {
			t.Fatalf("weak passphrase %q was accepted", passphrase)
		}
	}
}

func TestUnwrapDEKWithInvalidPrivateKey(t *testing.T) {
	if _, err := UnwrapDEK(PublicHeader{}, []byte("invalid")); err == nil {
		t.Fatal("invalid private key was accepted")
	}
}

type testTarEntry struct {
	name     string
	typeflag byte
	link     string
	content  []byte
}

type chunkSpan struct {
	offset int
	end    int
}

func headerLength(t *testing.T, data []byte) int {
	t.Helper()
	return len(Magic) + 4 + int(binary.BigEndian.Uint32(data[len(Magic):]))
}

func splitChunks(t *testing.T, data []byte) (int, []chunkSpan) {
	t.Helper()
	headerEnd := headerLength(t, data)
	var spans []chunkSpan
	for offset := headerEnd; offset < len(data); {
		if offset+4 > len(data) {
			t.Fatal("truncated chunk size")
		}
		size := int(binary.BigEndian.Uint32(data[offset : offset+4]))
		end := offset + 4 + size
		if end > len(data) {
			t.Fatal("truncated chunk data")
		}
		spans = append(spans, chunkSpan{offset: offset, end: end})
		offset = end
	}
	return headerEnd, spans
}

func assertOpenRejectsWithoutChangingTarget(t *testing.T, fixture testCapsule, data []byte, limits Limits) {
	t.Helper()
	target := filepath.Join(t.TempDir(), "target-profile")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(target, "existing.txt")
	if err := os.WriteFile(sentinel, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithPrivateKey(bytes.NewReader(data), fixture.vault.PrivateKey, target, limits); err == nil {
		t.Fatal("unsafe capsule was accepted")
	}
	actual, err := os.ReadFile(sentinel)
	if err != nil {
		t.Fatalf("existing target was modified: %v", err)
	}
	if string(actual) != "original" {
		t.Fatalf("existing target contents = %q", actual)
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "existing.txt" {
		t.Fatalf("failed extraction polluted target: %v", entries)
	}
}

func capsuleWithTarEntries(t *testing.T, fixture testCapsule, entries []testTarEntry) []byte {
	t.Helper()
	header, err := InspectHeader(bytes.NewReader(fixture.data))
	if err != nil {
		t.Fatal(err)
	}
	encodedHeader, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	dek, err := UnwrapDEK(header, fixture.vault.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	enc, err := zstd.NewWriter(&plain, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(8<<20))
	if err != nil {
		t.Fatal(err)
	}
	tarWriter := tar.NewWriter(enc)
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Typeflag: entry.typeflag, Linkname: entry.link, Mode: 0o600, Size: int64(len(entry.content))}
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if len(entry.content) > 0 {
			if _, err := tarWriter.Write(entry.content); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	data.Write(fixture.data[:headerLength(t, fixture.data)])
	if err := writeEncryptedChunks(&data, &plain, dek, header.StreamBaseNonce, encodedHeader); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func manifestContent(t *testing.T, manifest Manifest) []byte {
	t.Helper()
	content, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func TestVaultRecoveryRejectsUnsafeArgonParameters(t *testing.T) {
	_, err := RecoverPrivateKey(PassphraseSlot{Time: 11}, "enc-key", recoveryPassphrase)
	if err == nil || errors.Is(err, io.EOF) {
		t.Fatal("unsafe Argon2 parameters were accepted")
	}
}

func TestUnwrapDEKRejectsInvalidX25519Peer(t *testing.T) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hdr := PublicHeader{PubSlot: PublicSlot{EphemPubKey: make([]byte, 32)}}
	if _, err := UnwrapDEK(hdr, private.Bytes()); err == nil {
		t.Fatal("invalid ephemeral key was accepted")
	}
}

func TestCapsuleWrapsDEKForNodeAndCenter(t *testing.T) {
	fixture := newTestCapsule(t, false)
	centerRecipient, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var encoded bytes.Buffer
	header, err := Seal(&encoded, fixture.profileDir, nil, SealMeta{BrowserID: fixture.manifest.BrowserID, OwnerEpoch: 2, StateSeq: 7, EncKeyID: "node-enc-key"}, fixture.manifest,
		VaultKeyPair{PublicKey: fixture.vault.PublicKey, CenterPublicKey: centerRecipient.PublicKey().Bytes()}, fixture.signer)
	if err != nil {
		t.Fatal(err)
	}
	if header.CenterSlot == nil {
		t.Fatal("capsule is missing the center recipient slot")
	}
	localDEK, err := UnwrapDEK(header, fixture.vault.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	centerDEK, err := UnwrapCenterDEK(header, centerRecipient.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(localDEK, centerDEK) {
		t.Fatal("node and center recovered different data encryption keys")
	}
	if err := VerifyHeaderSignature(header, fixture.signer.PrivateKey.Public().(ed25519.PublicKey)); err != nil {
		t.Fatalf("signed dual-recipient header rejected: %v", err)
	}
	if _, err := UnwrapCenterDEK(header, fixture.vault.PrivateKey); err == nil {
		t.Fatal("node vault key unexpectedly opened the center recipient slot")
	}
}
