package mcpserver

import (
	"encoding/json"
	"errors"
	"strings"

	"browser-platform/v3/internal/sqlstore"
)

type NodeTokenValidator struct {
	Store *sqlstore.NodeStore
}

type tokenScopePayload struct {
	BrowserIDs []string `json:"browser_ids"`
}

func (validator NodeTokenValidator) ValidateBearer(token string) (TokenClaims, error) {
	if validator.Store == nil || !strings.HasPrefix(token, "bpnode1.") {
		return TokenClaims{}, errors.New("node token rejected")
	}
	stored, err := validator.Store.ValidateLocalToken(token)
	if err != nil {
		return TokenClaims{}, errors.New("node token rejected")
	}
	var scopes []string
	if err := json.Unmarshal([]byte(stored.Scopes), &scopes); err == nil {
		return TokenClaims{ID: stored.ID, Scopes: scopes}, nil
	}
	var payload tokenScopePayload
	if err := json.Unmarshal([]byte(stored.Scopes), &payload); err != nil {
		return TokenClaims{}, errors.New("node token scopes are invalid")
	}
	return TokenClaims{ID: stored.ID, Scopes: payload.BrowserIDs}, nil
}

type TokenValidatorSet []TokenValidator

func (validators TokenValidatorSet) ValidateBearer(token string) (TokenClaims, error) {
	for _, validator := range validators {
		claims, err := validator.ValidateBearer(token)
		if err == nil {
			return claims, nil
		}
	}
	return TokenClaims{}, errors.New("bearer token rejected")
}
