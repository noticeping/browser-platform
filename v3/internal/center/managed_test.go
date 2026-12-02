package center

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCallNodeStateIncludesNodeErrorBody(t *testing.T) {
	test := newCenterTest(t)
	tlsConfig, err := test.server.NodeTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	mtlsServer := httptest.NewUnstartedServer(test.server)
	mtlsServer.TLS = tlsConfig
	mtlsServer.StartTLS()
	t.Cleanup(func() { mtlsServer.Close() })

	enrollment := test.enroll(t, "managed-error-node", "")
	_, _, _, _ = startCenterTunnelNode(t, test.http.URL, mtlsServer.URL, enrollment, true)
	if !waitForNodeTunnels(t, test.server, enrollment.NodeID) {
		t.Fatal("node tunnel did not come online")
	}
	path := "/_center/browsers/missing-browser/start"
	_, err = test.server.callNodeState(context.Background(), enrollment.NodeID, http.MethodPost, path, []byte(`{}`))
	if err == nil || !strings.HasPrefix(err.Error(), "node tunnel returned HTTP 409: browser start failed: ") ||
		!strings.Contains(err.Error(), "no rows in result set") {
		t.Fatalf("node error = %v", err)
	}
	_, err = test.server.callNodeState(context.Background(), enrollment.NodeID, http.MethodHead, path, []byte(`{}`))
	if err == nil || err.Error() != "node tunnel returned HTTP 409" {
		t.Fatalf("empty node error = %v", err)
	}
}
