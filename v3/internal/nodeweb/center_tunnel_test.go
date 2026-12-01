package nodeweb

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNextTunnelBackoffSequences(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want []time.Duration
	}{
		{name: "network", err: errors.New("network failure"), want: []time.Duration{
			time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, time.Minute, time.Minute,
		}},
		{name: "authentication", err: errTunnelAuthRejected, want: []time.Duration{
			30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute,
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			current := time.Duration(0)
			for index, want := range test.want {
				current = nextTunnelBackoff(current, test.err)
				if current != want {
					t.Fatalf("backoff step %d = %s, want %s", index, current, want)
				}
			}
		})
	}
}

func TestDialCenterTunnelRejectsMismatchedTLSCertificate(t *testing.T) {
	node := startTestNode(t)
	certificates := newCenterSyncTestCertificates(t)
	keyCipher, err := node.store.SealSecret(string(certificates.clientKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	center := httptest.NewTLSServer(http.NotFoundHandler())
	defer center.Close()
	enrollment := centerEnrollment{NodeID: "tls-test-node", MTLSURL: center.URL, CertPEM: string(certificates.clientCertificatePEM),
		KeyCipher: keyCipher, CACertPEM: string(certificates.rootPEM)}
	_, _, err = node.dialCenterTunnel(enrollment)
	if !errors.Is(err, errTunnelAuthRejected) {
		t.Fatalf("dialCenterTunnel() error = %v, want authentication rejection", err)
	}
}
