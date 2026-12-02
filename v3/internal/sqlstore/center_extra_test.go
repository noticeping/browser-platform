package sqlstore

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
)

func TestRichMCPTokensAuditAndOAuthStorage(t *testing.T) {
	store, err := OpenCenterStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.SaveMCPTokenRich("bpai1.rich-token", "review token", `{"mode":"tags","tags":["team-a"]}`, 0, true, true); err != nil {
		t.Fatal(err)
	}
	claims, err := store.ValidateMCPToken("bpai1.rich-token")
	if err != nil {
		t.Fatal(err)
	}
	record, err := store.GetMCPToken(claims.ID[:12])
	if err != nil || record.SecretPlain != "bpai1.rich-token" || record.Label != "review token" || !record.AllowCredentialFill ||
		!record.AllowAutomationSessions || record.CreatedAt == 0 {
		t.Fatalf("rich MCP token = %#v, %v", record, err)
	}
	if err := store.UpdateMCPToken(claims.ID, "updated token", `{"mode":"all"}`, 0, false, false); err != nil {
		t.Fatal(err)
	}
	listed, err := store.ListMCPTokensRich()
	if err != nil || len(listed) != 1 || listed[0].Label != "updated token" || listed[0].AllowCredentialFill || listed[0].AllowAutomationSessions {
		t.Fatalf("rich token list = %#v, %v", listed, err)
	}
	if err := store.SaveMCPToken("bpai1.legacy-token", `{"mode":"all"}`); err != nil {
		t.Fatal(err)
	}
	legacyHash := sha256.Sum256([]byte("bpai1.legacy-token"))
	legacy, err := store.GetMCPToken(hex.EncodeToString(legacyHash[:]))
	if err != nil || legacy.AllowAutomationSessions {
		t.Fatalf("legacy token automation permission = %#v, %v", legacy, err)
	}
	if err := store.SaveMCPTokenRich("bpai1.expired-token", "expired", `[]`, 1, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateMCPToken("bpai1.expired-token"); err == nil {
		t.Fatal("expired MCP token was accepted")
	}
	if err := store.DeleteMCPToken(claims.ID[:12]); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetMCPToken(claims.ID); err == nil {
		t.Fatal("deleted MCP token remained")
	}
	if err := store.AppendMCPAudit(MCPAuditRecord{CreatedAt: 100, SessionID: "session", TokenID: "token", TokenLabel: "label",
		BrowserID: "browser", Tool: "browser_status", ArgsSummary: `{"browser_id":"browser"}`, DurationMs: 25,
		RemoteIP: "127.0.0.1", OK: false, ErrorCode: "-32003", Summary: "scope denied"}); err != nil {
		t.Fatal(err)
	}
	audits, err := store.ListMCPAudits(MCPAuditFilter{Tool: "browser_status", Result: "err", Query: "scope", Limit: 10})
	if err != nil || len(audits) != 1 || audits[0].TokenLabel != "label" || audits[0].DurationMs != 25 || audits[0].OK {
		t.Fatalf("MCP audit listing = %#v, %v", audits, err)
	}
	if err := store.SaveOAuthClient(OAuthClientRecord{ClientID: "client", ClientName: "client name",
		RedirectURIsJSON: `["https://client.example/callback"]`, AuthMethod: "client_secret_post", SecretPlain: "secret", CreatedAt: 100}); err != nil {
		t.Fatal(err)
	}
	client, err := store.GetOAuthClient("client")
	if err != nil || client.SecretPlain != "secret" || client.ClientName != "client name" {
		t.Fatalf("OAuth client = %#v, %v", client, err)
	}
	refreshHash := tokenHash("refresh-old")
	grant := OAuthGrantRecord{GrantID: "grant", ClientID: "client", ClientName: "client name", ScopesJSON: `{"mode":"all"}`,
		AllowCredentialFill: true, RefreshHash: refreshHash, ExpiresAt: nowUnix() + 3600, CreatedAt: 100, LastUsedAt: 100}
	if err := store.CreateOAuthGrant(grant); err != nil {
		t.Fatal(err)
	}
	if rotated, err := store.RotateOAuthRefresh("grant", refreshHash, tokenHash("refresh-new"), nowUnix()); err != nil || !rotated {
		t.Fatalf("OAuth refresh rotation = %v, %v", rotated, err)
	}
	if replayed, err := store.RotateOAuthRefresh("grant", refreshHash, tokenHash("refresh-again"), nowUnix()); err != nil || replayed {
		t.Fatalf("OAuth refresh replay rotation = %v, %v", replayed, err)
	}
	stored, err := store.GetOAuthGrant("grant")
	if err != nil || stored.RefreshHash != tokenHash("refresh-new") || !stored.AllowCredentialFill {
		t.Fatalf("OAuth grant = %#v, %v", stored, err)
	}
	if err := store.RevokeOAuthGrant("grant", nowUnix()); err != nil {
		t.Fatal(err)
	}
	grants, err := store.ListOAuthGrants()
	if err != nil || len(grants) != 1 || grants[0].RevokedAt == 0 {
		t.Fatalf("OAuth grant listing = %#v, %v", grants, err)
	}
}

func TestMCPAuditFilteringAndPagination(t *testing.T) {
	store, err := OpenCenterStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	for i := 1; i <= 5; i++ {
		if err := store.AppendMCPAudit(MCPAuditRecord{
			CreatedAt: int64(i), TokenID: "token-a", BrowserID: "browser-a", Tool: "click",
			ArgsSummary: "marker", OK: true, Summary: fmt.Sprintf("marker-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, record := range []MCPAuditRecord{
		{CreatedAt: 6, TokenID: "token-a", BrowserID: "browser-a", Tool: "click", ArgsSummary: "marker", Summary: "failed", OK: false},
		{CreatedAt: 7, TokenID: "token-a", BrowserID: "browser-a", Tool: "scroll", ArgsSummary: "marker", Summary: "other tool", OK: true},
		{CreatedAt: 8, TokenID: "token-b", BrowserID: "browser-a", Tool: "click", ArgsSummary: "marker", Summary: "other token", OK: true},
		{CreatedAt: 9, TokenID: "token-a", BrowserID: "browser-b", Tool: "click", ArgsSummary: "marker", Summary: "other browser", OK: true},
	} {
		if err := store.AppendMCPAudit(record); err != nil {
			t.Fatal(err)
		}
	}

	filter := MCPAuditFilter{BrowserID: "browser-a", TokenID: "token-a", Tool: "click", Result: "ok", Query: "marker", Limit: 2, Offset: 2}
	total, err := store.CountMCPAudits(filter)
	if err != nil || total != 5 {
		t.Fatalf("MCP audit count = %d, %v, want 5", total, err)
	}
	records, err := store.ListMCPAudits(filter)
	if err != nil || len(records) != 2 || records[0].Summary != "marker-3" || records[1].Summary != "marker-2" {
		t.Fatalf("MCP audit page = %#v, %v", records, err)
	}

	unpaged, err := store.ListMCPAudits(MCPAuditFilter{BrowserID: filter.BrowserID, TokenID: filter.TokenID,
		Tool: filter.Tool, Result: filter.Result, Query: filter.Query, Offset: 4})
	if err != nil || len(unpaged) != 5 {
		t.Fatalf("MCP audit list without limit = %d records, %v, want 5", len(unpaged), err)
	}
}

func tokenHash(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}
