package nodeweb

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"time"
)

type centerHandoffTicket struct {
	NodeID       string `json:"node_id"`
	BrowserID    string `json:"browser_id"`
	Nonce        string `json:"nonce"`
	ExpiresAt    int64  `json:"exp"`
	CenterOrigin string `json:"center_origin,omitempty"`
	CredToken    string `json:"cred_token,omitempty"`
}

type directViewerCred struct {
	CenterOrigin string
	CredToken    string
	ExpiresAt    int64
}

func (s *Server) handleCenterHandoff(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid handoff form", http.StatusBadRequest)
		return
	}
	parts := strings.Split(r.FormValue("ticket"), ".")
	if len(parts) != 2 {
		http.Error(w, "invalid handoff ticket", http.StatusUnauthorized)
		return
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		http.Error(w, "invalid handoff ticket", http.StatusUnauthorized)
		return
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		http.Error(w, "invalid handoff ticket", http.StatusUnauthorized)
		return
	}
	enrollmentJSON, err := s.store.GetSetting("enrollment_json")
	if err != nil {
		http.Error(w, "center enrollment missing", http.StatusUnauthorized)
		return
	}
	var enrollment centerEnrollment
	if err := json.Unmarshal([]byte(enrollmentJSON), &enrollment); err != nil {
		http.Error(w, "center enrollment invalid", http.StatusUnauthorized)
		return
	}
	block, _ := pem.Decode([]byte(enrollment.CACertPEM))
	if block == nil {
		http.Error(w, "center CA certificate invalid", http.StatusUnauthorized)
		return
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		http.Error(w, "center CA certificate invalid", http.StatusUnauthorized)
		return
	}
	publicKey, ok := certificate.PublicKey.(ed25519.PublicKey)
	if !ok || !ed25519.Verify(publicKey, payload, signature) {
		http.Error(w, "handoff signature rejected", http.StatusUnauthorized)
		return
	}
	var ticket centerHandoffTicket
	if err := json.Unmarshal(payload, &ticket); err != nil || ticket.NodeID != enrollment.NodeID || ticket.BrowserID == "" || strings.ContainsAny(ticket.BrowserID, `/\\`) || ticket.Nonce == "" || ticket.ExpiresAt <= time.Now().Unix() {
		http.Error(w, "handoff ticket expired or mismatched", http.StatusUnauthorized)
		return
	}
	s.directTicketMu.Lock()
	for nonce, expiresAt := range s.usedDirectTickets {
		if expiresAt <= time.Now().Unix() {
			delete(s.usedDirectTickets, nonce)
		}
	}
	_, replayed := s.usedDirectTickets[ticket.Nonce]
	if !replayed {
		s.usedDirectTickets[ticket.Nonce] = ticket.ExpiresAt
	}
	s.directTicketMu.Unlock()
	if replayed {
		http.Error(w, "handoff ticket already used", http.StatusUnauthorized)
		return
	}
	code := s.display.IssueHandoff(ticket.BrowserID, "center-handoff", time.Minute)
	handoff, err := s.display.ExchangeHandoff(code)
	if err != nil {
		http.Error(w, "handoff exchange failed", http.StatusUnauthorized)
		return
	}
	if origin := normalizeHTTPOrigin(ticket.CenterOrigin); origin != "" {
		if current, err := s.store.GetSetting("center_origin"); err != nil || current != origin {
			_ = s.store.SetSetting("center_origin", origin)
		}
	}
	if ticket.CredToken != "" && ticket.CenterOrigin != "" {
		s.directTicketMu.Lock()
		now := time.Now().Unix()
		for sid, entry := range s.directCredMeta {
			if entry.ExpiresAt <= now {
				delete(s.directCredMeta, sid)
			}
		}
		s.directCredMeta[handoff.SessionID] = directViewerCred{
			CenterOrigin: ticket.CenterOrigin,
			CredToken:    ticket.CredToken,
			ExpiresAt:    time.Now().Add(12 * time.Hour).Unix(),
		}
		s.directTicketMu.Unlock()
	}
	http.SetCookie(w, handoff.Cookie)
	http.Redirect(w, r, "/view/"+ticket.BrowserID+"/", http.StatusSeeOther)
}
