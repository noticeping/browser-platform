package center

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"browser-platform/v3/internal/noderuntime"
)

func TestP2BatchDefaultsSnapshotsRoundsAndCredBroker(t *testing.T) {
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer broker-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/status":
			_, _ = io.WriteString(w, `{"status":"ok","locked":false,"provider":"vaultwarden","vault_url":"https://vault.example","allowed_folders":["AI-Shared"],"item_count":1}`)
		case "/v1/sync":
			_, _ = io.WriteString(w, `{"status":"ok","locked":false,"item_count":1}`)
		case "/v1/lock":
			_, _ = io.WriteString(w, `{"status":"locked","locked":true}`)
		case "/v1/items":
			_, _ = io.WriteString(w, `{"items":[{"id":"vw-1","name":"Shop Login","folder":"AI-Shared","uris":["https://shop.example"],"username":"alice","has_password":true,"has_totp":true}]}`)
		case "/v1/items/vw-1":
			_, _ = io.WriteString(w, `{"id":"vw-1","name":"Shop Login","folder":"AI-Shared","uris":["https://shop.example"],"username":"alice","has_password":true,"has_totp":true}`)
		case "/v1/audit":
			_, _ = io.WriteString(w, `{"entries":[{"ts":"2026-11-28T00:00:00Z","client":"bp","action":"resolve","item_id":"vw-1","folder":"AI-Shared","field":"totp","ok":true,"duration_ms":12}]}`)
		case "/v1/resolve":
			_, _ = io.WriteString(w, `{"item_id":"vw-1","field":"totp","value":"123456","expires_in_seconds":25}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer broker.Close()

	panel := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service, err := New(Config{
		Dir: filepath.Join(t.TempDir(), "center"), PanelOrigin: panel.URL,
		AdminPassword: "center-p2-password", RecoveryPassphrase: "center p2 test recovery passphrase",
		CredBrokerURL: broker.URL, CredBrokerToken: "broker-secret",
	})
	if err != nil {
		panel.Close()
		t.Fatal(err)
	}
	panel.Config.Handler = service
	tlsConfig, err := service.NodeTLSConfig()
	if err != nil {
		service.Close()
		panel.Close()
		t.Fatal(err)
	}
	mtls := httptest.NewUnstartedServer(service)
	mtls.TLS = tlsConfig
	mtls.StartTLS()
	t.Cleanup(func() {
		mtls.Close()
		panel.Close()
		_ = service.Close()
	})

	test := &centerTest{server: service, http: panel, client: panel.Client(), now: time.Now()}
	enrollment := test.enroll(t, "node-p2", "")
	_, _, _, _ = startCenterTunnelNode(t, panel.URL, mtls.URL, enrollment, true)
	if !waitForNodeTunnels(t, service, enrollment.NodeID) {
		t.Fatal("node tunnel did not come online")
	}

	// 1. Browser Defaults sync
	defaults := noderuntime.BrowserDefaults{
		DefaultStartURL: "https://example.com", GlobalIdleMode: "disconnected",
		GlobalIdleMinutes: 20, GlobalCacheLimitMiB: 256, CacheStopMultiplier: 1.5, HeartbeatIntervalSeconds: 60,
	}
	synced, failed, err := service.SaveAndSyncBrowserDefaults(defaults, true)
	if err != nil || synced != 1 || failed != 0 {
		t.Fatalf("SaveAndSyncBrowserDefaults = %d/%d err=%v", synced, failed, err)
	}
	gotDefaults, err := service.GetBrowserDefaults()
	if err != nil || gotDefaults.DefaultStartURL != defaults.DefaultStartURL || gotDefaults.GlobalIdleMinutes != 20 {
		t.Fatalf("GetBrowserDefaults = %#v %v", gotDefaults, err)
	}

	// 2. Create browser, attach broker account policy, batch tag operations, snapshots
	if _, err := service.CreateManagedBrowser(ManagedBrowserConfig{
		BrowserID: "br-p2-center", OwnerNodeID: enrollment.NodeID, Name: "Center P2",
		Engine: "chromix", DisplayDriver: "xvnc", RegionID: "region-us", DisplayID: "auto", Tags: []string{"initial"},
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := service.UpdateBrowserPolicy(ctx, "br-p2-center", func(p *noderuntime.BrowserPolicy) error {
		p.StartURL = "https://shop.example"
		p.AccountPoolFolder = "AI-Shared"
		p.Accounts = []noderuntime.BrowserAccount{{
			ID: "acc-1", Site: "shop.example", Account: "alice", Status: "active",
			Source: "broker", ItemID: "vw-1", Folder: "AI-Shared", HasSecret: true, HasTOTP: true, UpdatedAt: time.Now().UTC(),
		}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	batchAdd := service.BatchBrowserAction(ctx, "tags_add", []string{"br-p2-center"}, []string{"vip", "eu"}, "", "")
	if batchAdd.Succeeded != 1 || batchAdd.Failed != 0 {
		t.Fatalf("batch tags_add = %#v", batchAdd)
	}
	snap, err := service.CreateBrowserSnapshot(ctx, "br-p2-center", "p2 milestone")
	if err != nil || snap.StateSeq == 0 {
		t.Fatalf("CreateBrowserSnapshot = %#v %v", snap, err)
	}
	snaps, err := service.ListBrowserSnapshots(ctx, "br-p2-center")
	if err != nil || len(snaps) != 1 || snaps[0].Note != "p2 milestone" {
		t.Fatalf("ListBrowserSnapshots = %#v %v", snaps, err)
	}

	// 3. Real cred-broker client + direct-credentials API with short-lived cred_token
	st := service.credBroker.Status(ctx)
	if !st.Reachable || st.Provider != "vaultwarden" || len(st.AllowedFolders) != 1 {
		t.Fatalf("credBroker.Status = %#v", st)
	}
	items, err := service.credBroker.Items(ctx, "AI-Shared", "", "")
	if err != nil || len(items) != 1 || items[0].SiteLabel() != "shop.example" {
		t.Fatalf("credBroker.Items = %#v %v", items, err)
	}
	audits, err := service.credBroker.Audit(ctx, 20)
	if err != nil || len(audits) != 1 || !audits[0].OK {
		t.Fatalf("credBroker.Audit = %#v %v", audits, err)
	}

	credToken, err := service.IssueCredToken("br-p2-center", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	listReq, _ := http.NewRequest(http.MethodGet, panel.URL+"/api/direct-credentials/list?browser_id=br-p2-center", nil)
	listReq.Header.Set("Authorization", "Bearer "+credToken)
	listResp, err := panel.Client().Do(listReq)
	if err != nil {
		t.Fatal(err)
	}
	listBody, _ := io.ReadAll(listResp.Body)
	listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK || !bytes.Contains(listBody, []byte("alice")) {
		t.Fatalf("direct-credentials list = %d %s", listResp.StatusCode, listBody)
	}

	resolvePayload, _ := json.Marshal(map[string]string{
		"browser_id": "br-p2-center", "item_id": "vw-1", "field": "totp", "target": "shop.example", "reason": "ui-copy",
	})
	resReq, _ := http.NewRequest(http.MethodPost, panel.URL+"/api/direct-credentials/resolve", bytes.NewReader(resolvePayload))
	resReq.Header.Set("Authorization", "Bearer "+credToken)
	resReq.Header.Set("Content-Type", "application/json")
	resResp, err := panel.Client().Do(resReq)
	if err != nil {
		t.Fatal(err)
	}
	resBody, _ := io.ReadAll(resResp.Body)
	resResp.Body.Close()
	if resResp.StatusCode != http.StatusOK || !bytes.Contains(resBody, []byte("123456")) {
		t.Fatalf("direct-credentials resolve = %d %s", resResp.StatusCode, resBody)
	}
}
