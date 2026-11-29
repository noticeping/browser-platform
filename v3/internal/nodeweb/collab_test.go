package nodeweb

import (
	"context"
	"testing"
	"time"
)

func TestCollabStateMachineAndWaitForHumanSemantics(t *testing.T) {
	node, _ := startTestNode(t, t.TempDir())
	defer node.Close()
	if err := node.store.CreateBrowser("br-collab", 1); err != nil {
		t.Fatal(err)
	}
	initial := node.server.GetCollabState("br-collab")
	if !initial.Allowed || initial.ReadOnlyView || initial.Active || initial.Owner != "" {
		t.Fatalf("initial collab state = %#v", initial)
	}
	handed, err := node.server.ApplyCollabAction("br-collab", "request_handoff", "需要人工过验证")
	if err != nil || !handed.Active || handed.Owner != "human" || handed.Reason != "需要人工过验证" {
		t.Fatalf("request_handoff = %#v err=%v", handed, err)
	}
	done := make(chan error, 1)
	go func() {
		done <- node.server.WaitForHuman(context.Background(), "br-collab", 3*time.Second)
	}()
	time.Sleep(40 * time.Millisecond)
	resumed, err := node.server.ApplyCollabAction("br-collab", "resume_ai", "人工已完成")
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

	if _, err := node.server.ApplyCollabAction("br-collab", "takeover", "manual check"); err != nil {
		t.Fatal(err)
	}
	abortErrCh := make(chan error, 1)
	go func() {
		abortErrCh <- node.server.WaitForHuman(context.Background(), "br-collab", 3*time.Second)
	}()
	time.Sleep(40 * time.Millisecond)
	if _, err := node.server.ApplyCollabAction("br-collab", "abort", "operator aborted"); err != nil {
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

	toggled, err := node.server.ApplyCollabAction("br-collab", "toggle_readonly", "")
	if err != nil || !toggled.ReadOnlyView {
		t.Fatalf("toggle_readonly = %#v err=%v", toggled, err)
	}
	disallowed, err := node.server.ApplyCollabAction("br-collab", "set_allowed", "")
	if err != nil || disallowed.Allowed {
		t.Fatalf("set_allowed = %#v err=%v", disallowed, err)
	}
	if _, err := node.server.ApplyCollabAction("br-collab", "takeover", ""); err == nil {
		t.Fatal("takeover should fail when collab is disallowed")
	}
}
