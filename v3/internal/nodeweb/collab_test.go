package nodeweb

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"browser-platform/v3/internal/engines"
	"browser-platform/v3/internal/fptemplates"
	"browser-platform/v3/internal/noderuntime"
	"browser-platform/v3/internal/sqlstore"
)

func TestCollabStateMachineAndWaitForHumanSemantics(t *testing.T) {
	node := startTestNode(t)
	if err := node.store.CreateBrowser("br-collab", 1); err != nil {
		t.Fatal(err)
	}
	initial := node.GetCollabState("br-collab")
	if !initial.Allowed || initial.ReadOnlyView || initial.Active || initial.Owner != "" {
		t.Fatalf("initial collab state = %#v", initial)
	}
	handed, err := node.ApplyCollabAction("br-collab", "request_handoff", "需要人工过验证")
	if err != nil || !handed.Active || handed.Owner != "human" || handed.Reason != "需要人工过验证" {
		t.Fatalf("request_handoff = %#v err=%v", handed, err)
	}
	done := make(chan error, 1)
	go func() {
		done <- node.WaitForHuman(context.Background(), "br-collab", 3*time.Second)
	}()
	time.Sleep(40 * time.Millisecond)
	resumed, err := node.ApplyCollabAction("br-collab", "resume_ai", "人工已完成")
	if err != nil || !resumed.Active || resumed.Owner != "ai" {
		t.Fatalf("resume_ai = %#v err=%v", resumed, err)
	}
	select {
	case waitErr := <-done:
		if waitErr != nil {
			t.Fatalf("WaitForHuman after resume_ai = %v", waitErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitForHuman did not unblock after resume_ai")
	}

	if _, err := node.ApplyCollabAction("br-collab", "takeover", "manual check"); err != nil {
		t.Fatal(err)
	}
	abortErrCh := make(chan error, 1)
	go func() {
		abortErrCh <- node.WaitForHuman(context.Background(), "br-collab", 3*time.Second)
	}()
	time.Sleep(40 * time.Millisecond)
	if _, err := node.ApplyCollabAction("br-collab", "abort", "operator aborted"); err != nil {
		t.Fatal(err)
	}
	select {
	case abortErr := <-abortErrCh:
		if abortErr == nil {
			t.Fatal("WaitForHuman should fail when human aborts")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitForHuman did not unblock after abort")
	}

	toggled, err := node.ApplyCollabAction("br-collab", "toggle_readonly", "")
	if err != nil || !toggled.ReadOnlyView {
		t.Fatalf("toggle_readonly = %#v err=%v", toggled, err)
	}
	disallowed, err := node.ApplyCollabAction("br-collab", "set_allowed", "")
	if err != nil || disallowed.Allowed {
		t.Fatalf("set_allowed = %#v err=%v", disallowed, err)
	}
	if _, err := node.ApplyCollabAction("br-collab", "takeover", ""); err == nil {
		t.Fatal("takeover should fail when collab is disallowed")
	}
}

func TestTouchAIOperationOwnershipAndIdleExpiry(t *testing.T) {
	node, err := New(Config{Dir: t.TempDir(), PanelOrigin: "http://127.0.0.1",
		RecoveryPassphrase: "test-node-recovery-passphrase", AIIdleTTL: 80 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := node.Close(); err != nil {
			t.Errorf("close node: %v", err)
		}
	})
	if err := node.store.CreateBrowser("br-ai-idle", 1); err != nil {
		t.Fatal(err)
	}

	active, err := node.TouchAIOperation("br-ai-idle")
	if err != nil || !active.Active || active.Owner != "ai" {
		t.Fatalf("TouchAIOperation = %#v err=%v", active, err)
	}
	firstActivity := node.LastAIActivity("br-ai-idle")
	if firstActivity.IsZero() || time.Since(firstActivity) > time.Second {
		t.Fatalf("LastAIActivity = %v", firstActivity)
	}

	if _, err := node.ApplyCollabAction("br-ai-idle", "takeover", "manual review"); err != nil {
		t.Fatal(err)
	}
	if _, err := node.TouchAIOperation("br-ai-idle"); err == nil {
		t.Fatal("TouchAIOperation succeeded while human owned input")
	}
	time.Sleep(100 * time.Millisecond)
	if state := node.GetCollabState("br-ai-idle"); !state.Active || state.Owner != "human" {
		t.Fatalf("human ownership expired: %#v", state)
	}

	if _, err := node.ApplyCollabAction("br-ai-idle", "resume_ai", ""); err != nil {
		t.Fatal(err)
	}
	resumedActivity := node.LastAIActivity("br-ai-idle")
	if resumedActivity.Before(firstActivity) {
		t.Fatalf("resume_ai activity moved backwards: %v before %v", resumedActivity, firstActivity)
	}
	time.Sleep(100 * time.Millisecond)
	state := node.GetCollabState("br-ai-idle")
	if state.Active || state.Owner != "" || state.Reason != "" || state.AutoStartedByAI {
		t.Fatalf("AI state did not expire: %#v", state)
	}
	if activity := node.LastAIActivity("br-ai-idle"); activity.Before(resumedActivity) || time.Since(activity) > time.Second {
		t.Fatalf("expiry did not reset LastAIActivity: %v", activity)
	}
}

type idleTestPlugin struct{}

func (idleTestPlugin) Name() string { return "idle-test" }
func (idleTestPlugin) BuildLaunchSpec(engines.LaunchInput) (engines.LaunchSpec, error) {
	return engines.LaunchSpec{ExecutableRel: "idle-test/browser.sh"}, nil
}

func TestStopIdleBrowsersHonorsAIActivityWindow(t *testing.T) {
	root := t.TempDir()
	engineRoot := filepath.Join(root, "engines")
	enginePath := filepath.Join(engineRoot, "idle-test", "browser.sh")
	if err := os.MkdirAll(filepath.Dir(enginePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(enginePath, []byte("#!/bin/sh\nexec /bin/sleep 600\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	node, err := New(Config{Dir: filepath.Join(root, "node"), PanelOrigin: "http://127.0.0.1",
		RecoveryPassphrase: "test-node-recovery-passphrase", EngineRoot: engineRoot,
		Plugins: map[string]engines.Plugin{"idle-test": idleTestPlugin{}}, AIIdleTTL: 80 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := node.Close(); err != nil {
			t.Errorf("close node: %v", err)
		}
	})
	browserID := "br-idle-ai"
	if err := node.store.CreateBrowser(browserID, 1); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := json.Marshal(noderuntime.FingerprintConfig{Seed: 1,
		Region: fptemplates.BuiltinRegions()[0], Display: fptemplates.BuiltinDisplays()[0], OSPersona: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := json.Marshal(noderuntime.BrowserPolicy{SessionMode: "persistent", IdleMode: "disconnected",
		IdleMinutes: 1, CacheLimitMode: "inherit", DiskWarnMode: "inherit"})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.store.UpdateBrowserConfig(browserID, func(config *sqlstore.BrowserConfig) error {
		config.Engine = "idle-test"
		config.EngineVersion = "test"
		config.DisplayDriver = "xvnc"
		config.CacheMode = "local_cached"
		config.LeasePolicy = "offline_autonomous"
		config.FingerprintJSON = string(fingerprint)
		config.ResinJSON = `{}`
		config.PolicyJSON = string(policy)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := node.manager.Start(context.Background(), browserID, noderuntime.UnlockMaterial{}); err != nil {
		t.Fatalf("start browser: %v", err)
	}
	if _, err := node.TouchAIOperation(browserID); err != nil {
		t.Fatal(err)
	}
	node.stopIdleBrowsers(time.Now().Add(2 * time.Minute))
	if node.manager.RunningPID(browserID) == 0 {
		t.Fatal("browser stopped while AI collaboration was active")
	}
	time.Sleep(100 * time.Millisecond)
	if state := node.GetCollabState(browserID); state.Active {
		t.Fatalf("AI collaboration did not expire: %#v", state)
	}
	idleSince := node.LastAIActivity(browserID)
	node.stopIdleBrowsers(idleSince.Add(time.Minute - time.Second))
	if node.manager.RunningPID(browserID) == 0 {
		t.Fatal("browser stopped before a full idle minute after AI activity")
	}
	node.stopIdleBrowsers(idleSince.Add(time.Minute + time.Second))
	deadline := time.Now().Add(3 * time.Second)
	for node.manager.RunningPID(browserID) != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if node.manager.RunningPID(browserID) != 0 {
		t.Fatal("browser did not stop after the idle window elapsed")
	}
}
