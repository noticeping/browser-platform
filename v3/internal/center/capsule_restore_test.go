package center

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"browser-platform/v3/internal/backupsink"
	"browser-platform/v3/internal/capsule"
)

func TestSaveBrowserCapsuleBackupConfigPrunesCenterVaults(t *testing.T) {
	service := newCenterBackupServer(t, filepath.Join(t.TempDir(), "center"), "recovery test passphrase 123")
	for _, browserID := range []string{"browser-a", "browser-b"} {
		directory := filepath.Join(service.cfg.Dir, "capsules", browserID)
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		for seq := uint64(1); seq <= 4; seq++ {
			path := filepath.Join(directory, fmt.Sprintf("%d.bpbundle", seq))
			if err := os.WriteFile(path, []byte("capsule"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, _, err := service.SaveBrowserCapsuleBackupConfig(false, 0, 2); err != nil {
		t.Fatal(err)
	}
	for _, browserID := range []string{"browser-a", "browser-b"} {
		entries, err := os.ReadDir(filepath.Join(service.cfg.Dir, "capsules", browserID))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		if want := []string{"3.bpbundle", "4.bpbundle"}; !reflect.DeepEqual(names, want) {
			t.Fatalf("pruned vault %q = %v, want %v", browserID, names, want)
		}
	}
	if err := service.store.SetSetting(browserCapsuleBackupSetting, `{"enabled":false,"keep_count":2}`); err != nil {
		t.Fatal(err)
	}
	if got := service.GetBrowserCapsuleBackupConfig(); got != (BrowserCapsuleBackupConfig{Enabled: false, KeepCount: 2, CenterKeepCount: 5}) {
		t.Fatalf("legacy backup config = %#v", got)
	}
	protectedDir := filepath.Join(service.cfg.Dir, "capsules", "browser-protected")
	if err := os.MkdirAll(protectedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for seq := uint64(1); seq <= 4; seq++ {
		if err := os.WriteFile(filepath.Join(protectedDir, fmt.Sprintf("%d.bpbundle", seq)), []byte("capsule"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	service.pruneCenterCapsules("browser-protected", 2, 1)
	entries, err := os.ReadDir(protectedDir)
	if err != nil {
		t.Fatal(err)
	}
	var protectedNames []string
	for _, entry := range entries {
		protectedNames = append(protectedNames, entry.Name())
	}
	if want := []string{"1.bpbundle", "3.bpbundle", "4.bpbundle"}; !reflect.DeepEqual(protectedNames, want) {
		t.Fatalf("protected center capsules = %v, want %v", protectedNames, want)
	}
}

func TestMirrorCapsuleUsesEnabledAndKeepCount(t *testing.T) {
	service := newCenterBackupServer(t, filepath.Join(t.TempDir(), "center"), "recovery test passphrase 123")
	remoteDir := filepath.Join(t.TempDir(), "remote")
	if _, _, err := service.SaveAndSyncBackupConfig(CenterBackupConfig{Kind: "local", LocalDir: remoteDir}, "", false); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "source.bpbundle")
	if err := os.WriteFile(source, []byte("capsule"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest, err := fileSHA256(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.SaveBrowserCapsuleBackupConfig(false, 1, 5); err != nil {
		t.Fatal(err)
	}
	service.mirrorCapsule("browser-mirror", 1, source, digest)
	remote := backupsink.NewLocalSink(remoteDir)
	waitForLocalSequences(t, remote, "browser-mirror", []uint64{})
	if _, _, err := service.SaveBrowserCapsuleBackupConfig(true, 1, 5); err != nil {
		t.Fatal(err)
	}
	for seq := uint64(1); seq <= 3; seq++ {
		service.mirrorCapsule("browser-mirror", seq, source, digest)
		waitForLocalSequences(t, remote, "browser-mirror", []uint64{seq})
	}
}

func TestDeleteKeepsNameMemoAndProtectsActiveLatestCapsule(t *testing.T) {
	service := newCenterBackupServer(t, filepath.Join(t.TempDir(), "center"), "recovery test passphrase 123")
	if err := service.store.RegisterNodeBrowser("deleted-browser", "offline-node", 1, "offline_autonomous", 0,
		`{"name":"Remembered Browser","run_state":"stopped"}`); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "/browsers/deleted-browser/delete", nil)
	service.deleteBrowserAction(httptest.NewRecorder(), request, "test-session", "deleted-browser")
	if _, err := service.store.GetBrowser("deleted-browser"); err == nil {
		t.Fatal("unlanded browser record was not deleted")
	}
	deletedVault := filepath.Join(service.cfg.Dir, "capsules", "deleted-browser")
	if err := os.MkdirAll(deletedVault, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deletedVault, "1.bpbundle"), []byte("deleted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.SaveAndSyncBackupConfig(CenterBackupConfig{Kind: "local", LocalDir: filepath.Join(t.TempDir(), "remote")}, "", false); err != nil {
		t.Fatal(err)
	}
	remoteSource := filepath.Join(t.TempDir(), "remote-source.bpbundle")
	if err := os.WriteFile(remoteSource, []byte("deleted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := service.currentRemoteSink().Put(context.Background(), "deleted-browser", 1, remoteSource, ""); err != nil {
		t.Fatal(err)
	}
	vaultBackups := service.ListCenterVaultBackups()
	if len(vaultBackups) != 1 || vaultBackups[0].BrowserName != "Remembered Browser" || vaultBackups[0].Active {
		t.Fatalf("deleted vault listing = %#v", vaultBackups)
	}
	remoteBackups, err := service.ListRemoteBrowserBackups(context.Background())
	if err != nil || len(remoteBackups) != 1 || remoteBackups[0].BrowserName != "Remembered Browser" || remoteBackups[0].Active {
		t.Fatalf("deleted remote listing = %#v, %v", remoteBackups, err)
	}
	if err := service.DeleteCenterVaultBackup("deleted-browser", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(deletedVault); !os.IsNotExist(err) {
		t.Fatalf("deleted vault still exists, stat error %v", err)
	}
	if err := service.store.RegisterNodeBrowser("active-browser", "offline-node", 3, "offline_autonomous", 0,
		`{"name":"Active Browser","run_state":"stopped"}`); err != nil {
		t.Fatal(err)
	}
	activeVault := filepath.Join(service.cfg.Dir, "capsules", "active-browser")
	if err := os.MkdirAll(activeVault, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, seq := range []string{"1.bpbundle", "2.bpbundle"} {
		if err := os.WriteFile(filepath.Join(activeVault, seq), []byte(seq), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := service.store.UpdateBrowserSnapshot("active-browser", 0, 2, filepath.Join(activeVault, "2.bpbundle"), "", `{"name":"Active Browser","run_state":"stopped"}`); err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteCenterVaultBackup("active-browser", 0); err == nil {
		t.Fatal("active browser allowed whole vault deletion")
	}
	if err := service.DeleteCenterVaultBackup("active-browser", 2); err == nil {
		t.Fatal("active browser allowed latest capsule deletion")
	}
	if err := service.store.UpdateBrowserSnapshot("active-browser", 0, 3, filepath.Join(activeVault, "1.bpbundle"), "", `{"name":"Active Browser","run_state":"stopped"}`); err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteCenterVaultBackup("active-browser", 1); err == nil {
		t.Fatal("active browser allowed deletion of the capsule backing its resumed sequence")
	}
	if err := service.store.UpdateBrowserSnapshot("active-browser", 0, 2, filepath.Join(activeVault, "2.bpbundle"), "", `{"name":"Active Browser","run_state":"stopped"}`); err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteCenterVaultBackup("active-browser", 1); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureCenterCapsuleRecoversFromRemoteSink(t *testing.T) {
	service := newCenterBackupServer(t, filepath.Join(t.TempDir(), "center"), "recovery test passphrase 123")
	remoteDir := filepath.Join(t.TempDir(), "remote")
	if _, _, err := service.SaveAndSyncBackupConfig(CenterBackupConfig{Kind: "local", LocalDir: remoteDir}, "", false); err != nil {
		t.Fatal(err)
	}
	capsuleBytes := createRestoreTestCapsule(t, service, "failover-browser", 4, 9, "Failover")
	source := filepath.Join(t.TempDir(), "remote-source.bpbundle")
	if err := os.WriteFile(source, capsuleBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	localRemote := service.currentRemoteSink()
	if err := localRemote.Put(context.Background(), "failover-browser", 9, source, ""); err != nil {
		t.Fatal(err)
	}
	canonical := filepath.Join(service.cfg.Dir, "capsules", "failover-browser", "9.bpbundle")
	path, err := service.ensureCenterCapsule(context.Background(), "failover-browser", 9, "")
	if err != nil || path != canonical {
		t.Fatalf("remote capsule restore path = %q, %v", path, err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, capsuleBytes) {
		t.Fatalf("restored remote capsule bytes match = %v, %v", bytes.Equal(got, capsuleBytes), err)
	}
}

func TestImportCapsuleRejectsRunningBrowserBeforeVaultChanges(t *testing.T) {
	service := newCenterBackupServer(t, filepath.Join(t.TempDir(), "center"), "recovery test passphrase 123")
	if err := service.store.RegisterNodeBrowser("running-browser", "target-node", 5, "offline_autonomous", 0,
		`{"name":"Running Browser","run_state":"running"}`); err != nil {
		t.Fatal(err)
	}
	capsuleBytes := createRestoreTestCapsule(t, service, "running-browser", 4, 3, "Replacement")
	if _, err := service.ImportCapsuleToNode("target-node", bytes.NewReader(capsuleBytes), ""); err == nil || err.Error() != "该浏览器当前正在运行，请先停止后再恢复" {
		t.Fatalf("running browser restore error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(service.cfg.Dir, "capsules", "running-browser", "3.bpbundle")); !os.IsNotExist(err) {
		t.Fatalf("running restore modified vault, stat error %v", err)
	}
}

func createRestoreTestCapsule(t *testing.T, service *Server, browserID string, ownerEpoch, seq uint64, name string) []byte {
	t.Helper()
	profile := t.TempDir()
	if err := os.WriteFile(filepath.Join(profile, "Cookies"), []byte("test profile"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	_, err = capsule.Seal(&data, profile, nil,
		capsule.SealMeta{BrowserID: browserID, OwnerEpoch: ownerEpoch, StateSeq: seq, EncKeyID: service.encKeyID},
		capsule.Manifest{BrowserID: browserID, Name: name, Engine: "chromix"},
		capsule.VaultKeyPair{PublicKey: service.vaultKey.PublicKey, CenterPublicKey: service.vaultKey.PublicKey},
		capsule.Signer{SigKeyID: "restore-test-signer", PrivateKey: signerKey})
	if err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func waitForLocalSequences(t *testing.T, sink *backupsink.LocalSink, browserID string, want []uint64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		seqs, err := sink.ListSeqs(context.Background(), browserID)
		if err == nil && reflect.DeepEqual(seqs, want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	seqs, err := sink.ListSeqs(context.Background(), browserID)
	t.Fatalf("remote sequences = %v, want %v, error %v", seqs, want, err)
}
