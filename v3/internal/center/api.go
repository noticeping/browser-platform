package center

import (
	"bytes"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"

	"browser-platform/v3/internal/sqlstore"
)

type enrollRequest struct {
	NodeID           string          `json:"node_id"`
	Name             string          `json:"name"`
	SigPubkey        string          `json:"sig_pubkey"`
	SigPublicKey     string          `json:"sig_public_key"`
	EncKeyID         string          `json:"enc_key_id"`
	VaultPub         string          `json:"vault_public_key"`
	CapabilitiesJSON json.RawMessage `json:"capabilities"`
}

type enrollResponse struct {
	NodeID         string `json:"node_id"`
	CertSerial     string `json:"cert_serial"`
	CertPEM        string `json:"cert_pem"`
	KeyPEM         string `json:"key_pem"`
	CACertPEM      string `json:"ca_cert_pem"`
	CenterEncKeyID string `json:"center_enc_key_id"`
	CenterVaultPub string `json:"center_vault_pub_hex"`
}

func (s *Server) IssueNodeCert(nodeID string) (certPEM, keyPEM []byte, serial string, err error) {
	return s.ca.IssueNodeCert(nodeID, s.now())
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	now, ip := s.now(), clientIP(r)
	key := "enroll:" + ip
	s.loginMu.Lock()
	limited := s.rateLimitKey(w, r, key, "enroll_denied", now)
	s.loginMu.Unlock()
	if limited {
		return
	}
	recordEnrollFailure := func(reason string) {
		s.loginMu.Lock()
		s.failRateLimitKey(r, key, "enroll_denied", reason, s.now())
		s.loginMu.Unlock()
	}
	var request enrollRequest
	if err := decodeJSON(w, r, &request, 1<<20); err != nil {
		http.Error(w, "invalid enrollment request", http.StatusBadRequest)
		return
	}
	if !validIdentity(request.NodeID) {
		http.Error(w, "invalid node identity", http.StatusBadRequest)
		return
	}
	if request.Name == "" {
		request.Name = request.NodeID
	}
	sigHex := request.SigPubkey
	if sigHex == "" {
		sigHex = request.SigPublicKey
	}
	publicKey, err := hex.DecodeString(sigHex)
	if err != nil || len(publicKey) != 32 {
		http.Error(w, "invalid node signing key", http.StatusBadRequest)
		return
	}
	capabilities := request.CapabilitiesJSON
	if len(bytes.TrimSpace(capabilities)) == 0 || bytes.Equal(bytes.TrimSpace(capabilities), []byte("null")) {
		capabilities = json.RawMessage(`{}`)
	}
	capabilities = bytes.TrimSpace(capabilities)
	if !json.Valid(capabilities) || capabilities[0] != '{' {
		http.Error(w, "invalid node capabilities", http.StatusBadRequest)
		return
	}
	authorizations := r.Header.Values("Authorization")
	if len(authorizations) != 1 || !strings.HasPrefix(authorizations[0], "Bearer bpenroll1.") {
		reason := "authorization_invalid"
		if len(authorizations) == 0 {
			reason = "authorization_missing"
		}
		recordEnrollFailure(reason)
		http.Error(w, "enrollment token required", http.StatusUnauthorized)
		return
	}
	token := strings.TrimPrefix(authorizations[0], "Bearer ")
	if len(token) <= len("bpenroll1.") {
		recordEnrollFailure("token_rejected")
		http.Error(w, "enrollment token rejected", http.StatusUnauthorized)
		return
	}
	if err := s.store.ConsumeEnrollToken(token, s.now().Unix()); err != nil {
		recordEnrollFailure("token_rejected")
		http.Error(w, "enrollment token rejected", http.StatusUnauthorized)
		return
	}
	certPEM, keyPEM, serial, err := s.IssueNodeCert(request.NodeID)
	if err != nil {
		http.Error(w, "certificate issue failed", http.StatusInternalServerError)
		return
	}
	capabilities, err = nodeCapabilitiesWithMetadata(capabilities, clientIP(r), s.now().AddDate(1, 0, 0).Unix())
	if err != nil {
		http.Error(w, "node capabilities encoding failed", http.StatusInternalServerError)
		return
	}
	if err := s.store.UpsertNode(request.NodeID, request.Name, serial, publicKey, string(capabilities), s.now().Unix()); err != nil {
		http.Error(w, "node registration failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, enrollResponse{
		NodeID: request.NodeID, CertSerial: serial, CertPEM: string(certPEM), KeyPEM: string(keyPEM),
		CACertPEM: string(s.ca.certificatePEM), CenterEncKeyID: s.encKeyID, CenterVaultPub: hex.EncodeToString(s.vaultKey.PublicKey),
	})
}

func (s *Server) verifyNode(r *http.Request, nodeID string) (sqlstore.CenterNodeRecord, string, error) {
	serial := ""
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		certificate := r.TLS.PeerCertificates[0]
		roots := x509.NewCertPool()
		roots.AddCert(s.ca.certificate)
		if _, err := certificate.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: s.now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			return sqlstore.CenterNodeRecord{}, "", err
		}
		if certificate.Subject.CommonName != nodeID {
			return sqlstore.CenterNodeRecord{}, "", errors.New("node certificate identity mismatch")
		}
		serial = certificate.SerialNumber.Text(16)
	}
	if serial == "" && s.cfg.AllowLoopbackCertHeader && remoteIsLoopback(r.RemoteAddr) {
		serial = r.Header.Get("X-Node-Cert-Serial")
	}
	if serial == "" {
		return sqlstore.CenterNodeRecord{}, "", errors.New("node certificate required")
	}
	node, err := s.store.GetNode(nodeID)
	if err != nil {
		return sqlstore.CenterNodeRecord{}, "", err
	}
	if serial != node.CertSerial && serial != node.PendingCertSerial {
		return sqlstore.CenterNodeRecord{}, "", errors.New("node certificate serial mismatch")
	}
	revoked, err := s.store.IsCertRevoked(serial)
	if err != nil {
		return sqlstore.CenterNodeRecord{}, "", err
	}
	if revoked {
		return sqlstore.CenterNodeRecord{}, "", errors.New("node certificate revoked")
	}
	return node, serial, nil
}

func remoteIsLoopback(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return false
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target interface{}, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func validIdentity(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if character < 'a' || character > 'z' {
			if character < 'A' || character > 'Z' {
				if character < '0' || character > '9' {
					if character != '-' && character != '_' && character != '.' {
						return false
					}
				}
			}
		}
	}
	return true
}

func isNotFound(err error) bool {
	return errors.Is(err, sql.ErrNoRows)
}

func nodeCapabilitiesWithMetadata(raw json.RawMessage, remoteIP string, certNotAfter int64) (json.RawMessage, error) {
	values := make(map[string]json.RawMessage)
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil, err
	}
	ip, err := json.Marshal(remoteIP)
	if err != nil {
		return nil, err
	}
	cert, err := json.Marshal(certNotAfter)
	if err != nil {
		return nil, err
	}
	values["remote_ip"] = ip
	values["cert_not_after_unix"] = cert
	return json.Marshal(values)
}
