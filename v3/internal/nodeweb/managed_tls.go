package nodeweb

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"browser-platform/v3/internal/nodetls"
)

type ManagedTLSConfig struct {
	Host         string `json:"host,omitempty"`
	DirectoryURL string `json:"directory_url,omitempty"`
	Email        string `json:"email,omitempty"`
}

type centerDNS01Client struct {
	server *Server
}

func (c centerDNS01Client) Present(ctx context.Context, fqdn, value string) error {
	return c.update(ctx, "present", fqdn, value)
}

func (c centerDNS01Client) CleanUp(ctx context.Context, fqdn, value string) error {
	return c.update(ctx, "cleanup", fqdn, value)
}

func (c centerDNS01Client) update(ctx context.Context, action, fqdn, value string) error {
	enrollment, enrolled := c.server.loadValidEnrollment()
	if !enrolled {
		return fmt.Errorf("center enrollment is unavailable for DNS-01 %s", action)
	}
	client, err := c.server.centerHTTPClient(enrollment)
	if err != nil {
		return err
	}
	body, err := json.Marshal(struct {
		Action string `json:"action"`
		FQDN   string `json:"fqdn"`
		Value  string `json:"value"`
	}{Action: action, FQDN: fqdn, Value: value})
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(enrollment.MTLSURL, "/") + "/api/v3/nodes/" + url.PathEscape(enrollment.NodeID) + "/acme-dns01"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices {
		return nil
	}
	snippet, _ := io.ReadAll(io.LimitReader(response.Body, 512))
	return fmt.Errorf("center DNS-01 returned HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(snippet)))
}

func normalizeManagedTLSConfig(cfg ManagedTLSConfig) ManagedTLSConfig {
	cfg.Host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cfg.Host)), ".")
	cfg.DirectoryURL = strings.TrimSpace(cfg.DirectoryURL)
	cfg.Email = strings.TrimSpace(cfg.Email)
	return cfg
}

func (s *Server) applyManagedTLS(cfg ManagedTLSConfig) error {
	s.directOriginMu.Lock()
	defer s.directOriginMu.Unlock()
	cfg = normalizeManagedTLSConfig(cfg)
	encoded := ""
	if cfg.Host != "" {
		data, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		encoded = string(data)
	}
	if err := s.store.SetSetting("managed_tls_json", encoded); err != nil {
		return err
	}
	if s.tlsManager != nil {
		s.tlsManager.SetTarget(nodetls.Target{Host: cfg.Host, DirectoryURL: cfg.DirectoryURL, Email: cfg.Email})
	}
	return nil
}

func (s *Server) TLSConfig() *tls.Config {
	if s.tlsManager == nil {
		return nil
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}, GetCertificate: s.tlsManager.GetCertificate}
}

func (s *Server) TLSStatus() nodetls.Status {
	if s.tlsManager == nil {
		return nodetls.Status{State: nodetls.StateIdle}
	}
	return s.tlsManager.Status()
}
