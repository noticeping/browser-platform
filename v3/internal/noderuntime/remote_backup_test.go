package noderuntime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"browser-platform/v3/internal/backupsink"
	"browser-platform/v3/internal/capsule"
	"browser-platform/v3/internal/sqlstore"
)

func TestRemoteBackupPrunesAfterUpload(t *testing.T) {
	root := t.TempDir()
	store, err := sqlstore.OpenNodeStore(filepath.Join(root, "node"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := capsule.GenerateVaultKey("enc-v1", "remote backup test passphrase")
	if err != nil {
		t.Fatal(err)
	}
	remote := backupsink.NewLocalSink(filepath.Join(root, "remote"))
	manager, err := NewManager(ManagerConfig{
		Signer: capsule.Signer{SigKeyID: "sig-v1", PrivateKey: signerKey}, VaultPub: vault.PublicOnly(), EncKeyID: "enc-v1",
		Store: store, RemoteSink: remote, RemoteKeepCount: 2, Backend: &stubBackend{},
		ProfileRoot: filepath.Join(root, "profiles"), RuntimeRoot: filepath.Join(root, "runtime"),
		CapsulesDir: filepath.Join(root, "capsules"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	const browserID = "remote-prune-browser"
	if err := store.CreateBrowser(browserID, 1); err != nil {
		t.Fatal(err)
	}
	profileDir := filepath.Join(root, "profiles", browserID)
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "Cookies"), []byte("test cookie"), 0o600); err != nil {
		t.Fatal(err)
	}

	for seq := uint64(1); seq <= 3; seq++ {
		if err := store.MarkStart(browserID); err != nil {
			t.Fatal(err)
		}
		if err := manager.sealProfile(browserID, profileDir, nil, false); err != nil {
			t.Fatal(err)
		}
		select {
		case manager.wake <- struct{}{}:
		default:
		}
		want := []uint64{seq}
		if seq == 2 {
			want = []uint64{1, 2}
		}
		if seq == 3 {
			want = []uint64{2, 3}
		}
		waitRemoteSeqs(t, remote, browserID, want)
	}
	pending, err := store.PendingOutbox()
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending outbox = %v, %v", pending, err)
	}
	seqs, err := remote.ListSeqs(context.Background(), browserID)
	if err != nil || !reflect.DeepEqual(seqs, []uint64{2, 3}) {
		t.Fatalf("remote capsule sequences = %v, %v", seqs, err)
	}
}

func TestUploadLoopMarksMissingCapsuleUploaded(t *testing.T) {
	root := t.TempDir()
	store, err := sqlstore.OpenNodeStore(filepath.Join(root, "node"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const browserID = "missing-capsule-browser"
	if err := store.CreateBrowser(browserID, 1); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkStart(browserID); err != nil {
		t.Fatal(err)
	}
	seq, err := store.BeginLocalSeal(browserID)
	if err != nil {
		t.Fatal(err)
	}
	missingPath := filepath.Join(root, "missing-capsule.bpbundle")
	if err := store.CompleteLocalSeal(browserID, seq, missingPath, "unused"); err != nil {
		t.Fatal(err)
	}
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := capsule.GenerateVaultKey("enc-v1", "missing capsule test passphrase")
	if err != nil {
		t.Fatal(err)
	}
	remote := backupsink.NewLocalSink(filepath.Join(root, "remote"))
	manager, err := NewManager(ManagerConfig{
		Signer: capsule.Signer{SigKeyID: "sig-v1", PrivateKey: signerKey}, VaultPub: vault.PublicOnly(), EncKeyID: "enc-v1",
		Store: store, RemoteSink: remote, Backend: &stubBackend{},
		ProfileRoot: filepath.Join(root, "profiles"), RuntimeRoot: filepath.Join(root, "runtime"),
		CapsulesDir: filepath.Join(root, "capsules"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	pending, err := store.PendingOutbox()
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending outbox before upload = %v, %v", pending, err)
	}
	select {
	case manager.wake <- struct{}{}:
	default:
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pending, err = store.PendingOutbox()
		if err != nil {
			t.Fatal(err)
		}
		if len(pending) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("missing capsule remained in pending outbox: %v", pending)
}

func waitRemoteSeqs(t *testing.T, sink *backupsink.LocalSink, browserID string, want []uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		seqs, err := sink.ListSeqs(context.Background(), browserID)
		if err != nil {
			t.Fatal(err)
		}
		if reflect.DeepEqual(seqs, want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("remote capsule upload did not finish")
}
