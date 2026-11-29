package credbroker

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"browser-platform/v3/internal/mcpserver"
)

type TicketStore interface {
	ConsumeCredTicket(string, string, string, string, int64) error
}

type Config struct {
	Endpoint string
	Client   *http.Client
	Tickets  TicketStore
	Targets  mcpserver.TargetResolver
	Now      func() time.Time
}

type Client struct {
	config Config
}

type credentialRequest struct {
	Ticket       string `json:"ticket"`
	SessionID    string `json:"session_id"`
	BrowserID    string `json:"browser_id"`
	OriginDomain string `json:"origin_domain"`
}

type credentialResponse struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTPSeed string `json:"totp_seed"`
}

func New(config Config) (*Client, error) {
	endpoint, err := url.Parse(config.Endpoint)
	if err != nil || endpoint.Scheme != "https" && endpoint.Scheme != "http" || endpoint.Host == "" || endpoint.User != nil || endpoint.Fragment != "" {
		return nil, errors.New("invalid credential broker endpoint")
	}
	if config.Tickets == nil || config.Targets == nil {
		return nil, errors.New("credential broker requires ticket storage and automation targets")
	}
	if config.Client == nil {
		config.Client = &http.Client{Timeout: 10 * time.Second}
	}
	client := *config.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	config.Client = &client
	if config.Now == nil {
		config.Now = time.Now
	}
	return &Client{config: config}, nil
}

func (c *Client) Fill(ctx context.Context, ticket, sessionID, browserID, originDomain string) error {
	domain, err := normalizeDomain(originDomain)
	if err != nil {
		return errors.New("credential ticket rejected")
	}
	if err := c.config.Tickets.ConsumeCredTicket(ticket, sessionID, browserID, domain, c.config.Now().Unix()); err != nil {
		return errors.New("credential ticket rejected")
	}
	body, err := json.Marshal(credentialRequest{Ticket: ticket, SessionID: sessionID, BrowserID: browserID, OriginDomain: domain})
	if err != nil {
		return errors.New("credential broker unavailable")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.config.Endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("credential broker unavailable")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := c.config.Client.Do(request)
	if err != nil {
		return errors.New("credential broker unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("credential broker unavailable")
	}
	var credential credentialResponse
	decoder := json.NewDecoder(io.LimitReader(response.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&credential); err != nil || credential.Username == "" && credential.Password == "" && credential.TOTPSeed == "" {
		return errors.New("credential broker unavailable")
	}
	target, err := c.config.Targets.Target(browserID)
	if err != nil {
		return errors.New("credential fill unavailable")
	}
	if credential.Username != "" {
		if err := target.TypeText(ctx, credential.Username); err != nil {
			return errors.New("credential fill unavailable")
		}
		if credential.Password != "" || credential.TOTPSeed != "" {
			if err := target.PressKey(ctx, "TAB"); err != nil {
				return errors.New("credential fill unavailable")
			}
		}
	}
	if credential.Password != "" {
		if err := target.TypeText(ctx, credential.Password); err != nil {
			return errors.New("credential fill unavailable")
		}
		if credential.TOTPSeed != "" {
			if err := target.PressKey(ctx, "TAB"); err != nil {
				return errors.New("credential fill unavailable")
			}
		}
	}
	if credential.TOTPSeed != "" {
		code, err := GenerateTOTP(credential.TOTPSeed, c.config.Now())
		if err != nil {
			return errors.New("credential fill unavailable")
		}
		if err := target.TypeText(ctx, code); err != nil {
			return errors.New("credential fill unavailable")
		}
	}
	return nil
}

func GenerateTOTP(seed string, now time.Time) (string, error) {
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(seed)))
	if err != nil || len(secret) == 0 {
		return "", errors.New("invalid TOTP seed")
	}
	counter := uint64(now.Unix() / 30)
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	hash := hmac.New(sha1.New, secret)
	_, _ = hash.Write(message[:])
	digest := hash.Sum(nil)
	offset := digest[len(digest)-1] & 0x0f
	value := binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1000000), nil
}

func normalizeDomain(value string) (string, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	parsed, err := url.Parse("//" + value)
	if err != nil || parsed.Host == "" || parsed.Host != value || parsed.User != nil || parsed.Port() != "" || strings.Contains(value, "/") {
		return "", errors.New("invalid origin domain")
	}
	return strings.TrimSuffix(value, "."), nil
}
