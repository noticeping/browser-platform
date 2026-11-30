package center

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"browser-platform/v3/internal/noderuntime"
)

func TestHeartbeatSettingsSyncAndLeaseWindow(t *testing.T) {
	test := newCenterTest(t)
	tlsConfig, err := test.server.NodeTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	mtlsServer := httptest.NewUnstartedServer(test.server)
	mtlsServer.TLS = tlsConfig
	mtlsServer.StartTLS()
	defer mtlsServer.Close()

	enrollmentA := test.enroll(t, "heartbeat-node-a", "")
	enrollmentB := test.enroll(t, "heartbeat-node-b", "")
	_, storeA, _, _ := startCenterTunnelNode(t, test.http.URL, mtlsServer.URL, enrollmentA, true)
	_, storeB, _, _ := startCenterTunnelNode(t, test.http.URL, mtlsServer.URL, enrollmentB, true)
	if !waitForNodeTunnels(t, test.server, enrollmentA.NodeID) || !waitForNodeTunnels(t, test.server, enrollmentB.NodeID) {
		t.Fatal("node tunnels did not come online")
	}
	if err := test.server.TriggerNodeReport(context.Background(), enrollmentA.NodeID); err != nil {
		t.Fatal(err)
	}
	if err := test.server.TriggerNodeReport(context.Background(), enrollmentB.NodeID); err != nil {
		t.Fatal(err)
	}

	defaults, err := test.server.GetBrowserDefaults()
	if err != nil {
		t.Fatal(err)
	}
	defaults.HeartbeatIntervalSeconds = 90
	if synced, failed, err := test.server.SaveAndSyncBrowserDefaults(defaults, true); err != nil || synced != 2 || failed != 0 {
		t.Fatalf("initial heartbeat policy sync = %d/%d, %v", synced, failed, err)
	}
	readNodeHeartbeat := func(store interface{ GetSetting(string) (string, error) }) int {
		t.Helper()
		encoded, err := store.GetSetting("browser_defaults_json")
		if err != nil {
			t.Fatal(err)
		}
		return noderuntime.ParseBrowserDefaults(encoded).HeartbeatIntervalSeconds
	}
	if got := readNodeHeartbeat(storeA); got != 90 {
		t.Fatalf("node A initial heartbeat interval = %d", got)
	}
	if got := readNodeHeartbeat(storeB); got != 90 {
		t.Fatalf("node B initial heartbeat interval = %d", got)
	}

	if err := test.server.SaveNodeSettings(enrollmentA.NodeID, "", false, 35); err != nil {
		t.Fatal(err)
	}
	if err := test.server.SaveNodeDirectConfig(enrollmentA.NodeID, "https://node-a.example", true); err != nil {
		t.Fatal(err)
	}
	settingsA, err := test.server.NodeDirectConfig(enrollmentA.NodeID)
	if err != nil || settingsA.HeartbeatIntervalSeconds != 35 {
		t.Fatalf("compatibility save lost node override: %#v, %v", settingsA, err)
	}
	if got := readNodeHeartbeat(storeA); got != 35 {
		t.Fatalf("node A immediate override = %d", got)
	}
	defaults.HeartbeatIntervalSeconds = 120
	if synced, failed, err := test.server.SaveAndSyncBrowserDefaults(defaults, true); err != nil || synced != 2 || failed != 0 {
		t.Fatalf("updated heartbeat policy sync = %d/%d, %v", synced, failed, err)
	}
	if got := readNodeHeartbeat(storeA); got != 35 {
		t.Fatalf("node A override after global update = %d", got)
	}
	if got := readNodeHeartbeat(storeB); got != 120 {
		t.Fatalf("node B followed global heartbeat interval = %d", got)
	}
	nodeARecord, err := test.server.store.GetNode(enrollmentA.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	rowA := test.server.nodeSummary(nodeARecord, 0)
	if rowA.HeartbeatIntervalSeconds != 35 || rowA.EffectiveHeartbeatSeconds != 35 || rowA.GlobalHeartbeatSeconds != 120 ||
		!strings.Contains(rowA.ContactDetails, "心跳：35s（节点覆写）") {
		t.Fatalf("node A heartbeat summary = %#v", rowA)
	}
	nodeBRecord, err := test.server.store.GetNode(enrollmentB.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	rowB := test.server.nodeSummary(nodeBRecord, 0)
	if rowB.HeartbeatIntervalSeconds != 0 || rowB.EffectiveHeartbeatSeconds != 120 || rowB.GlobalHeartbeatSeconds != 120 ||
		!strings.Contains(rowB.ContactDetails, "心跳：120s（跟随全局）") {
		t.Fatalf("node B heartbeat summary = %#v", rowB)
	}

	running := true
	for _, testCase := range []struct {
		nodeID        string
		serial        string
		browserID     string
		directOrigin  string
		interval      int
		offlineWindow int64
	}{
		{nodeID: enrollmentA.NodeID, serial: enrollmentA.CertSerial, browserID: "heartbeat-browser-a", directOrigin: "https://node-a.example", interval: 35, offlineWindow: 180},
		{nodeID: enrollmentB.NodeID, serial: enrollmentB.CertSerial, browserID: "heartbeat-browser-b", interval: 120, offlineWindow: 360},
	} {
		requestBody, err := json.Marshal(heartbeatRequest{CertSerial: testCase.serial, Capabilities: json.RawMessage(`{}`), Browsers: []browserReport{{
			BrowserID: testCase.browserID, OwnerEpoch: 1, MaxSeenEpoch: 1, LeasePolicy: "strict_lease",
			SnapshotJSON: `{"name":"heartbeat test"}`, Running: &running,
		}}})
		if err != nil {
			t.Fatal(err)
		}
		response := test.nodeRequest(t, http.MethodPost, "/api/v3/nodes/"+testCase.nodeID+"/heartbeat", testCase.serial, requestBody)
		var body heartbeatResponse
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			response.Body.Close()
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusOK || body.HeartbeatIntervalSeconds != testCase.interval ||
			body.DirectOrigin == nil || *body.DirectOrigin != testCase.directOrigin {
			t.Fatalf("node %s heartbeat status/settings = %d/%d/%v", testCase.nodeID, response.StatusCode, body.HeartbeatIntervalSeconds, body.DirectOrigin)
		}
		browser, err := test.server.store.GetBrowser(testCase.browserID)
		if err != nil {
			t.Fatal(err)
		}
		if delta := browser.LeaseDeadlineUnix - test.now.Unix(); delta != testCase.offlineWindow {
			t.Errorf("node %s offline lease window = %d, want %d", testCase.nodeID, delta, testCase.offlineWindow)
		}
	}
}

func TestHeartbeatRequestsSnapshotsForMissingCenterCopies(t *testing.T) {
	test := newCenterTest(t)
	enrollment := test.enroll(t, "snapshot-request-node", "")
	if err := test.server.store.RegisterNodeBrowser("snapshot-empty", enrollment.NodeID, 1, "strict_lease", 0, ""); err != nil {
		t.Fatal(err)
	}
	running := true
	requestBody, err := json.Marshal(heartbeatRequest{CertSerial: enrollment.CertSerial, Capabilities: json.RawMessage(`{}`), Browsers: []browserReport{
		{BrowserID: "snapshot-missing", OwnerEpoch: 1, MaxSeenEpoch: 1, LeasePolicy: "strict_lease", Running: &running},
		{BrowserID: "snapshot-empty", OwnerEpoch: 1, MaxSeenEpoch: 1, LeasePolicy: "strict_lease", Running: &running},
	}})
	if err != nil {
		t.Fatal(err)
	}
	response := test.nodeRequest(t, http.MethodPost, "/api/v3/nodes/"+enrollment.NodeID+"/heartbeat", enrollment.CertSerial, requestBody)
	defer response.Body.Close()
	var body heartbeatResponse
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || len(body.NeedSnapshots) != 2 ||
		!strings.Contains(strings.Join(body.NeedSnapshots, ","), "snapshot-missing") ||
		!strings.Contains(strings.Join(body.NeedSnapshots, ","), "snapshot-empty") {
		t.Fatalf("missing snapshot response = status %d, %#v", response.StatusCode, body.NeedSnapshots)
	}
}
