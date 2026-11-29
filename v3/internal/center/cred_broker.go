package center

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type CredBrokerConfig struct {
	URL   string
	Token string
}

type CredBrokerItem struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Folder      string   `json:"folder"`
	URIs        []string `json:"uris"`
	Username    string   `json:"username"`
	HasPassword bool     `json:"has_password"`
	HasTOTP     bool     `json:"has_totp"`
	UpdatedAt   string   `json:"updated_at"`
}

func (item CredBrokerItem) SiteLabel() string {
	for _, raw := range item.URIs {
		parsed, err := url.Parse(strings.TrimSpace(raw))
		if err == nil && parsed.Hostname() != "" {
			return parsed.Hostname()
		}
	}
	if item.Name != "" {
		return item.Name
	}
	return item.ID
}

type CredBrokerStatus struct {
	Status         string   `json:"status"`
	Locked         bool     `json:"locked"`
	Provider       string   `json:"provider"`
	VaultURL       string   `json:"vault_url"`
	AllowedFolders []string `json:"allowed_folders"`
	ItemCount      int      `json:"item_count"`
	LastSyncAt     string   `json:"last_sync_at"`
	LastSyncError  string   `json:"last_sync_error"`
	Configured     bool     `json:"configured"`
	Reachable      bool     `json:"reachable"`
	Error          string   `json:"error"`
}

type CredBrokerAudit struct {
	Timestamp  string `json:"ts"`
	Client     string `json:"client"`
	Action     string `json:"action"`
	ItemID     string `json:"item_id"`
	Folder     string `json:"folder"`
	Field      string `json:"field"`
	Target     string `json:"target"`
	Reason     string `json:"reason"`
	OK         bool   `json:"ok"`
	ErrorCode  string `json:"error_code"`
	DurationMs int64  `json:"duration_ms"`
}

type CredBrokerResolvedSecret struct {
	ItemID           string `json:"item_id"`
	Field            string `json:"field"`
	Value            string `json:"value"`
	ExpiresInSeconds int    `json:"expires_in_seconds"`
}

type CredBrokerClient struct {
	baseURL string
	token   string
	client  *http.Client
}

type credTokenClaims struct {
	BrowserID string `json:"browser_id"`
	ExpiresAt int64  `json:"exp"`
}

func NewCredBrokerClient(config CredBrokerConfig) *CredBrokerClient {
	token := strings.TrimSpace(config.Token)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("BP_CRED_BROKER_TOKEN"))
	}
	tokenPath := strings.TrimSpace(os.Getenv("BP_CRED_BROKER_TOKEN_FILE"))
	if token == "" && tokenPath == "" {
		if _, err := os.Stat("/etc/cred-broker/browser-platform.token"); err == nil {
			tokenPath = "/etc/cred-broker/browser-platform.token"
		}
	}
	if token == "" && tokenPath != "" {
		if data, err := os.ReadFile(filepath.Clean(tokenPath)); err == nil {
			token = strings.TrimSpace(string(data))
		}
	}
	endpoint := strings.TrimSpace(config.URL)
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("BP_CRED_BROKER_URL"))
	}
	if endpoint == "" && token != "" {
		endpoint = "unix:///run/cred-broker/broker.sock"
	}
	if endpoint == "" {
		return &CredBrokerClient{}
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	if parsed, err := url.Parse(endpoint); err == nil && parsed.Scheme == "unix" {
		socketPath := parsed.Path
		client.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		}}
		endpoint = "http://cred-broker"
	}
	return &CredBrokerClient{baseURL: strings.TrimRight(endpoint, "/"), token: token, client: client}
}

func (c *CredBrokerClient) Configured() bool {
	return c != nil && c.baseURL != "" && c.token != "" && c.client != nil
}

func (c *CredBrokerClient) Status(ctx context.Context) CredBrokerStatus {
	status := CredBrokerStatus{Configured: c.Configured(), Status: "unconfigured"}
	if !status.Configured {
		return status
	}
	var payload CredBrokerStatus
	if err := c.request(ctx, http.MethodGet, "/v1/status", nil, &payload); err != nil {
		status.Status, status.Error = "unavailable", err.Error()
		return status
	}
	payload.Configured, payload.Reachable = true, true
	return payload
}

func (c *CredBrokerClient) Sync(ctx context.Context) (CredBrokerStatus, error) {
	var payload CredBrokerStatus
	err := c.request(ctx, http.MethodPost, "/v1/sync", struct{}{}, &payload)
	if err != nil {
		return payload, err
	}
	payload.Configured, payload.Reachable = true, true
	return payload, nil
}

func (c *CredBrokerClient) Lock(ctx context.Context) (CredBrokerStatus, error) {
	var payload CredBrokerStatus
	err := c.request(ctx, http.MethodPost, "/v1/lock", struct{}{}, &payload)
	if err != nil {
		return payload, err
	}
	payload.Configured, payload.Reachable = true, true
	return payload, nil
}

func (c *CredBrokerClient) Audit(ctx context.Context, limit int) ([]CredBrokerAudit, error) {
	if limit <= 0 || limit > 200 {
		limit = 60
	}
	var raw json.RawMessage
	if err := c.request(ctx, http.MethodGet, "/v1/audit?limit="+strconv.Itoa(limit), nil, &raw); err != nil {
		return nil, err
	}
	var envelope struct {
		Entries []CredBrokerAudit `json:"entries"`
	}
	if json.Unmarshal(raw, &envelope) == nil && envelope.Entries != nil {
		return envelope.Entries, nil
	}
	var entries []CredBrokerAudit
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func (c *CredBrokerClient) Items(ctx context.Context, folder, site, query string) ([]CredBrokerItem, error) {
	values := url.Values{}
	values.Set("folder", folder)
	values.Set("site", site)
	values.Set("q", query)
	var raw json.RawMessage
	if err := c.request(ctx, http.MethodGet, "/v1/items?"+values.Encode(), nil, &raw); err != nil {
		return nil, err
	}
	var envelope struct {
		Items []CredBrokerItem `json:"items"`
	}
	if json.Unmarshal(raw, &envelope) == nil && envelope.Items != nil {
		return envelope.Items, nil
	}
	var items []CredBrokerItem
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	return items, nil
}

func (c *CredBrokerClient) Item(ctx context.Context, id string) (CredBrokerItem, error) {
	var result CredBrokerItem
	err := c.request(ctx, http.MethodGet, "/v1/items/"+url.PathEscape(id), nil, &result)
	return result, err
}

func (c *CredBrokerClient) Resolve(ctx context.Context, itemID, field, target, reason string) (CredBrokerResolvedSecret, error) {
	var result CredBrokerResolvedSecret
	err := c.request(ctx, http.MethodPost, "/v1/resolve", struct {
		ItemID string `json:"item_id"`
		Field  string `json:"field"`
		Target string `json:"target"`
		Reason string `json:"reason"`
	}{ItemID: itemID, Field: field, Target: target, Reason: reason}, &result)
	return result, err
}

func (c *CredBrokerClient) request(ctx context.Context, method, path string, body, result interface{}) error {
	if !c.Configured() {
		return errors.New("credential broker is not configured")
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return errors.New("credential broker returned HTTP " + strconv.Itoa(response.StatusCode))
	}
	if result == nil {
		_, err := io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
		return err
	}
	return json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(result)
}

func (s *Server) IssueCredToken(browserID string, ttl time.Duration) (string, error) {
	if browserID == "" {
		return "", errors.New("browser ID is required")
	}
	if ttl <= 0 {
		return "", errors.New("credential token lifetime is invalid")
	}
	encoded, err := json.Marshal(credTokenClaims{BrowserID: browserID, ExpiresAt: s.now().Add(ttl).Unix()})
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(encoded)
	mac := hmac.New(sha256.New, s.oauthSigningKey[:])
	_, _ = mac.Write([]byte(payload))
	return "bpcred1." + payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (s *Server) ValidateCredToken(token, browserID string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "bpcred1" {
		return false
	}
	provided, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, s.oauthSigningKey[:])
	_, _ = mac.Write([]byte(parts[1]))
	if !hmac.Equal(provided, mac.Sum(nil)) {
		return false
	}
	encoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims credTokenClaims
	if json.Unmarshal(encoded, &claims) != nil {
		return false
	}
	return claims.BrowserID == browserID && s.now().Unix() < claims.ExpiresAt
}
