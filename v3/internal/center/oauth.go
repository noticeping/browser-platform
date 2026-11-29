package center

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"browser-platform/v3/internal/sqlstore"
)

type oauthAuthorizationCode struct {
	ClientID    string
	RedirectURI string
	Challenge   string
	ScopesJSON  string
	AllowCred   bool
	ExpiresAt   int64
}

type oauthAccessClaims struct {
	GrantID  string `json:"grant_id"`
	ClientID string `json:"client_id"`
	Scopes   string `json:"scopes"`
	Expires  int64  `json:"exp"`
}

type oauthAuthorizeRequest struct {
	ClientID            string
	ResponseType        string
	RedirectURI         string
	State               string
	Challenge           string
	ChallengeMethod     string
	Scope               string
	Resource            string
	AllowCredentialFill bool
}

func (s *Server) loadOAuthSigningKey() error {
	encoded, err := s.store.GetSetting("oauth_signing_key")
	if err == nil {
		sealed, decodeErr := base64.StdEncoding.DecodeString(encoded)
		if decodeErr != nil {
			return decodeErr
		}
		plain, openErr := s.store.OpenSecret(sealed)
		if openErr != nil {
			return openErr
		}
		if len(plain) != len(s.oauthSigningKey) {
			return errors.New("invalid OAuth signing key length")
		}
		copy(s.oauthSigningKey[:], plain)
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := rand.Read(s.oauthSigningKey[:]); err != nil {
		return err
	}
	sealed, err := s.store.SealSecret(string(s.oauthSigningKey[:]))
	if err != nil {
		return err
	}
	return s.store.SetSetting("oauth_signing_key", base64.StdEncoding.EncodeToString(sealed))
}

func (s *Server) handleOAuth(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeOAuthJSON(w, http.StatusOK, map[string]interface{}{"resource": s.cfg.PanelOrigin + "/mcp",
			"authorization_servers": []string{s.cfg.PanelOrigin}, "scopes_supported": []string{"all", "browsers", "tags"}})
	case "/.well-known/oauth-authorization-server":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeOAuthJSON(w, http.StatusOK, map[string]interface{}{"issuer": s.cfg.PanelOrigin,
			"authorization_endpoint": s.cfg.PanelOrigin + "/oauth/authorize", "token_endpoint": s.cfg.PanelOrigin + "/oauth/token",
			"registration_endpoint": s.cfg.PanelOrigin + "/oauth/register", "revocation_endpoint": s.cfg.PanelOrigin + "/oauth/revoke",
			"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post"}})
	case "/oauth/register":
		s.oauthRegister(w, r)
	case "/oauth/authorize":
		s.oauthAuthorize(w, r)
	case "/oauth/token":
		s.oauthToken(w, r)
	case "/oauth/revoke":
		s.oauthRevoke(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) oauthRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
		AuthMethod   string   `json:"token_endpoint_auth_method"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil || request.ClientName == "" || len(request.RedirectURIs) == 0 {
		http.Error(w, "invalid client registration", http.StatusBadRequest)
		return
	}
	if request.AuthMethod == "" {
		request.AuthMethod = "none"
	}
	if request.AuthMethod != "none" && request.AuthMethod != "client_secret_post" {
		http.Error(w, "unsupported client authentication method", http.StatusBadRequest)
		return
	}
	for _, redirectURI := range request.RedirectURIs {
		if !validOAuthRedirectURI(redirectURI) {
			http.Error(w, "invalid redirect URI", http.StatusBadRequest)
			return
		}
	}
	clientID, err := randomToken(16)
	if err != nil {
		http.Error(w, "client registration failed", http.StatusInternalServerError)
		return
	}
	secret := ""
	if request.AuthMethod == "client_secret_post" {
		secret, err = randomToken(32)
		if err != nil {
			http.Error(w, "client registration failed", http.StatusInternalServerError)
			return
		}
	}
	redirectJSON, err := json.Marshal(request.RedirectURIs)
	if err != nil {
		http.Error(w, "client registration failed", http.StatusInternalServerError)
		return
	}
	if err := s.store.SaveOAuthClient(sqlstore.OAuthClientRecord{ClientID: clientID, ClientName: request.ClientName,
		RedirectURIsJSON: string(redirectJSON), AuthMethod: request.AuthMethod, SecretPlain: secret, CreatedAt: s.now().Unix()}); err != nil {
		http.Error(w, "client registration failed", http.StatusInternalServerError)
		return
	}
	response := map[string]interface{}{"client_id": clientID, "client_name": request.ClientName,
		"redirect_uris": request.RedirectURIs, "token_endpoint_auth_method": request.AuthMethod}
	if secret != "" {
		response["client_secret"] = secret
	}
	writeOAuthJSON(w, http.StatusCreated, response)
}

func validOAuthRedirectURI(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	if parsed.Scheme != "http" {
		return false
	}
	address := net.ParseIP(parsed.Hostname())
	return strings.EqualFold(parsed.Hostname(), "localhost") || address != nil && address.IsLoopback()
}

func (s *Server) oauthAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	_, session, ok := s.session(r)
	if !ok {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid authorization request", http.StatusBadRequest)
			return
		}
		s.oauthAuthorizePost(w, r, session)
		return
	}
	request := oauthAuthorizeRequest{ClientID: r.URL.Query().Get("client_id"), RedirectURI: r.URL.Query().Get("redirect_uri"),
		ResponseType: r.URL.Query().Get("response_type"),
		State:        r.URL.Query().Get("state"), Challenge: r.URL.Query().Get("code_challenge"),
		ChallengeMethod: r.URL.Query().Get("code_challenge_method"), Scope: r.URL.Query().Get("scope"), Resource: r.URL.Query().Get("resource")}
	client, err := s.validateOAuthAuthorizeRequest(request)
	if err != nil {
		http.Error(w, "invalid authorization request", http.StatusBadRequest)
		return
	}
	browsers, allTags := s.browserChoicesAndTags()
	view := OAuthAuthorizePageView{
		CSRF: session.CSRF, ClientName: client.ClientName, ClientID: request.ClientID,
		RedirectURI: request.RedirectURI, State: request.State, Challenge: request.Challenge,
		Resource: request.Resource, ScopeJSON: normalizeOAuthScopes(request.Scope),
		Browsers: browsers, AllTags: allTags,
	}
	meta := s.pageMeta(session.CSRF, "tokens", "授权外部 MCP 客户端", "请核对外部客户端身份并指定其允许操作的浏览器范围。", "/tokens", centerSession{}, nil)
	if err := RenderOAuthAuthorizePage(w, http.StatusOK, meta, view); err != nil {
		http.Error(w, "page render failed", http.StatusInternalServerError)
	}
}

func (s *Server) oauthAuthorizePost(w http.ResponseWriter, r *http.Request, session centerSession) {
	scopeValue := strings.TrimSpace(r.FormValue("scope"))
	if mode := strings.TrimSpace(r.FormValue("scope_mode")); mode != "" {
		if encoded, err := buildTokenScopeJSON(mode, r.FormValue("scope_browser_id"), r.Form["scope_browser_ids"], r.FormValue("scope_tags")); err == nil {
			scopeValue = encoded
		}
	}
	allowCred := r.FormValue("allow_credential_fill") == "true" || r.FormValue("allow_credential_fill") == "1"
	request := oauthAuthorizeRequest{ClientID: r.FormValue("client_id"), RedirectURI: r.FormValue("redirect_uri"),
		ResponseType: r.FormValue("response_type"),
		State:        r.FormValue("state"), Challenge: r.FormValue("code_challenge"),
		ChallengeMethod: r.FormValue("code_challenge_method"), Scope: scopeValue, Resource: r.FormValue("resource"),
		AllowCredentialFill: allowCred}
	if r.FormValue("csrf") != session.CSRF {
		http.Error(w, "CSRF validation failed", http.StatusForbidden)
		return
	}
	client, err := s.validateOAuthAuthorizeRequest(request)
	if err != nil {
		http.Error(w, "invalid authorization request", http.StatusBadRequest)
		return
	}
	redirect, _ := url.Parse(request.RedirectURI)
	query := redirect.Query()
	if r.FormValue("decision") != "allow" {
		query.Set("error", "access_denied")
		if request.State != "" {
			query.Set("state", request.State)
		}
		redirect.RawQuery = query.Encode()
		http.Redirect(w, r, redirect.String(), http.StatusSeeOther)
		return
	}
	code, err := randomToken(32)
	if err != nil {
		http.Error(w, "authorization failed", http.StatusInternalServerError)
		return
	}
	s.oauthMu.Lock()
	s.oauthCodes[code] = oauthAuthorizationCode{ClientID: client.ClientID, RedirectURI: request.RedirectURI,
		Challenge: request.Challenge, ScopesJSON: normalizeOAuthScopes(request.Scope), AllowCred: request.AllowCredentialFill,
		ExpiresAt: s.now().Add(5 * time.Minute).Unix()}
	s.oauthMu.Unlock()
	query.Set("code", code)
	if request.State != "" {
		query.Set("state", request.State)
	}
	redirect.RawQuery = query.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusSeeOther)
}

func (s *Server) validateOAuthAuthorizeRequest(request oauthAuthorizeRequest) (sqlstore.OAuthClientRecord, error) {
	if request.ResponseType != "code" || request.ChallengeMethod != "S256" || len(request.Challenge) < 43 || len(request.Challenge) > 128 {
		return sqlstore.OAuthClientRecord{}, errors.New("invalid PKCE challenge")
	}
	client, err := s.store.GetOAuthClient(request.ClientID)
	if err != nil {
		return sqlstore.OAuthClientRecord{}, err
	}
	var redirects []string
	if err := json.Unmarshal([]byte(client.RedirectURIsJSON), &redirects); err != nil {
		return sqlstore.OAuthClientRecord{}, err
	}
	allowed := false
	for _, candidate := range redirects {
		if candidate == request.RedirectURI {
			allowed = true
			break
		}
	}
	if !allowed || !validOAuthRedirectURI(request.RedirectURI) {
		return sqlstore.OAuthClientRecord{}, errors.New("redirect URI not registered")
	}
	if request.Resource != "" && request.Resource != s.cfg.PanelOrigin+"/mcp" {
		return sqlstore.OAuthClientRecord{}, errors.New("resource mismatch")
	}
	if !json.Valid([]byte(normalizeOAuthScopes(request.Scope))) {
		return sqlstore.OAuthClientRecord{}, errors.New("invalid scopes")
	}
	return client, nil
}

func normalizeOAuthScopes(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return `{"mode":"all"}`
	}
	if json.Valid([]byte(trimmed)) {
		return trimmed
	}
	values := strings.Fields(trimmed)
	scope := tokenScope{Mode: "browsers"}
	for _, value := range values {
		if value == "all" {
			return `{"mode":"all"}`
		}
		if strings.HasPrefix(value, "tag:") {
			scope.Mode = "tags"
			scope.Tags = append(scope.Tags, strings.TrimPrefix(value, "tag:"))
			continue
		}
		scope.BrowserIDs = append(scope.BrowserIDs, value)
	}
	encoded, _ := json.Marshal(scope)
	return string(encoded)
}

func (s *Server) oauthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthError(w, "invalid_request", http.StatusBadRequest)
		return
	}
	if r.FormValue("grant_type") == "authorization_code" {
		s.oauthExchangeCode(w, r)
		return
	}
	if r.FormValue("grant_type") == "refresh_token" {
		s.oauthRefreshToken(w, r)
		return
	}
	oauthError(w, "unsupported_grant_type", http.StatusBadRequest)
}

func (s *Server) oauthExchangeCode(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("resource") != s.cfg.PanelOrigin+"/mcp" {
		oauthError(w, "invalid_target", http.StatusBadRequest)
		return
	}
	code := r.FormValue("code")
	s.oauthMu.Lock()
	grant, ok := s.oauthCodes[code]
	valid := ok && s.now().Unix() < grant.ExpiresAt && grant.ClientID == r.FormValue("client_id") &&
		grant.RedirectURI == r.FormValue("redirect_uri") && validPKCE(r.FormValue("code_verifier"), grant.Challenge)
	if valid {
		delete(s.oauthCodes, code)
	}
	s.oauthMu.Unlock()
	if !valid {
		oauthError(w, "invalid_grant", http.StatusBadRequest)
		return
	}
	client, err := s.store.GetOAuthClient(grant.ClientID)
	if err != nil || !validOAuthClientSecret(client, r.FormValue("client_secret")) {
		oauthError(w, "invalid_client", http.StatusUnauthorized)
		return
	}
	grantID, err := randomToken(16)
	if err != nil {
		oauthError(w, "server_error", http.StatusInternalServerError)
		return
	}
	refresh, err := s.newRefreshToken(grantID)
	if err != nil {
		oauthError(w, "server_error", http.StatusInternalServerError)
		return
	}
	now := s.now().Unix()
	if err := s.store.CreateOAuthGrant(sqlstore.OAuthGrantRecord{GrantID: grantID, ClientID: client.ClientID,
		ClientName: client.ClientName, ScopesJSON: grant.ScopesJSON, AllowCredentialFill: grant.AllowCred,
		RefreshHash: hashOAuthToken(refresh), ExpiresAt: now + 30*24*60*60, CreatedAt: now, LastUsedAt: now}); err != nil {
		oauthError(w, "server_error", http.StatusInternalServerError)
		return
	}
	s.writeOAuthToken(w, grantID, client.ClientID, grant.ScopesJSON, refresh)
}

func (s *Server) oauthRefreshToken(w http.ResponseWriter, r *http.Request) {
	refresh := r.FormValue("refresh_token")
	parts := strings.Split(refresh, ".")
	if len(parts) != 3 || parts[0] != "bpor1" {
		oauthError(w, "invalid_grant", http.StatusBadRequest)
		return
	}
	grant, err := s.store.GetOAuthGrant(parts[1])
	if err != nil || grant.ClientID != r.FormValue("client_id") {
		oauthError(w, "invalid_grant", http.StatusBadRequest)
		return
	}
	client, err := s.store.GetOAuthClient(grant.ClientID)
	if err != nil || !validOAuthClientSecret(client, r.FormValue("client_secret")) {
		oauthError(w, "invalid_client", http.StatusUnauthorized)
		return
	}
	newRefresh, err := s.newRefreshToken(grant.GrantID)
	if err != nil {
		oauthError(w, "server_error", http.StatusInternalServerError)
		return
	}
	usedAt := s.now().Unix()
	rotated, err := s.store.RotateOAuthRefresh(grant.GrantID, hashOAuthToken(refresh), hashOAuthToken(newRefresh), usedAt)
	if err != nil {
		oauthError(w, "server_error", http.StatusInternalServerError)
		return
	}
	if !rotated {
		_ = s.store.RevokeOAuthGrant(grant.GrantID, usedAt)
		oauthError(w, "invalid_grant", http.StatusBadRequest)
		return
	}
	s.writeOAuthToken(w, grant.GrantID, grant.ClientID, grant.ScopesJSON, newRefresh)
}

func (s *Server) writeOAuthToken(w http.ResponseWriter, grantID, clientID, scopes, refresh string) {
	access, err := s.signOAuthAccessToken(oauthAccessClaims{GrantID: grantID, ClientID: clientID, Scopes: scopes,
		Expires: s.now().Add(time.Hour).Unix()})
	if err != nil {
		oauthError(w, "server_error", http.StatusInternalServerError)
		return
	}
	writeOAuthJSON(w, http.StatusOK, map[string]interface{}{"access_token": access, "token_type": "Bearer",
		"expires_in": 3600, "refresh_token": refresh, "scope": scopes})
}

func (s *Server) oauthRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthError(w, "invalid_request", http.StatusBadRequest)
		return
	}
	token := r.FormValue("token")
	grantID := ""
	if strings.HasPrefix(token, "bpor1.") {
		parts := strings.Split(token, ".")
		if len(parts) == 3 {
			grantID = parts[1]
		}
	}
	if strings.HasPrefix(token, "bpoa1.") {
		claims, err := s.parseOAuthAccessToken(token)
		if err == nil {
			grantID = claims.GrantID
		}
	}
	if grantID != "" {
		grant, err := s.store.GetOAuthGrant(grantID)
		if err == nil {
			client, clientErr := s.store.GetOAuthClient(grant.ClientID)
			if clientErr != nil || r.FormValue("client_id") != client.ClientID || !validOAuthClientSecret(client, r.FormValue("client_secret")) {
				oauthError(w, "invalid_client", http.StatusUnauthorized)
				return
			}
			_ = s.store.RevokeOAuthGrant(grantID, s.now().Unix())
		}
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) newRefreshToken(grantID string) (string, error) {
	secret, err := randomToken(32)
	if err != nil {
		return "", err
	}
	return "bpor1." + grantID + "." + secret, nil
}

func hashOAuthToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func validPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	hash := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(hash[:])), []byte(challenge)) == 1
}

func validOAuthClientSecret(client sqlstore.OAuthClientRecord, secret string) bool {
	if client.AuthMethod == "none" {
		return secret == ""
	}
	return subtle.ConstantTimeCompare([]byte(client.SecretPlain), []byte(secret)) == 1
}

func (s *Server) signOAuthAccessToken(claims oauthAccessClaims) (string, error) {
	encoded, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(encoded)
	mac := hmac.New(sha256.New, s.oauthSigningKey[:])
	_, _ = mac.Write([]byte(body))
	return "bpoa1." + body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (s *Server) parseOAuthAccessToken(token string) (oauthAccessClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "bpoa1" {
		return oauthAccessClaims{}, errors.New("invalid OAuth access token")
	}
	provided, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return oauthAccessClaims{}, err
	}
	mac := hmac.New(sha256.New, s.oauthSigningKey[:])
	_, _ = mac.Write([]byte(parts[1]))
	if !hmac.Equal(provided, mac.Sum(nil)) {
		return oauthAccessClaims{}, errors.New("invalid OAuth access token signature")
	}
	encoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return oauthAccessClaims{}, err
	}
	var claims oauthAccessClaims
	if err := json.Unmarshal(encoded, &claims); err != nil || s.now().Unix() >= claims.Expires {
		return oauthAccessClaims{}, errors.New("expired OAuth access token")
	}
	return claims, nil
}

func (s *Server) validateOAuthAccessToken(token string) (sqlstore.LocalToken, error) {
	claims, err := s.parseOAuthAccessToken(token)
	if err != nil {
		return sqlstore.LocalToken{}, err
	}
	grant, err := s.store.GetOAuthGrant(claims.GrantID)
	if err != nil || grant.RevokedAt != 0 || grant.ExpiresAt > 0 && s.now().Unix() >= grant.ExpiresAt {
		return sqlstore.LocalToken{}, errors.New("OAuth grant unavailable")
	}
	_ = s.store.TouchOAuthGrantUsed(claims.GrantID, s.now().Unix())
	return sqlstore.LocalToken{ID: claims.GrantID, Scopes: claims.Scopes}, nil
}

func writeOAuthJSON(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func oauthError(w http.ResponseWriter, code string, status int) {
	writeOAuthJSON(w, status, map[string]string{"error": code})
}
