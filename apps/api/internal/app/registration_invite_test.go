package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestInvitationRegistrationLifecycle(t *testing.T) {
	a := newTestApp(t)
	a.cfg.InviteRegistrationEnabled = true
	a.cfg.ReservedMailboxPrefixes = "admin,root"
	ts := httptest.NewServer(a.Router())
	defer ts.Close()
	admin := &testClient{t: t, server: ts}
	if code := admin.do("POST", "/api/auth/login", map[string]string{"email": "admin@keaidang.local", "password": "ChangeMe123!"}, nil); code != http.StatusOK {
		t.Fatalf("admin login code=%d", code)
	}

	var created RegistrationInvite
	if code := admin.do("POST", "/api/admin/registration-invites", map[string]any{"code": "team-2026", "maxUses": 2}, &created); code != http.StatusCreated {
		t.Fatalf("create invite code=%d item=%+v", code, created)
	}
	if created.Code != "TEAM-2026" || created.MaxUses != 2 || created.RemainingUses != 2 {
		t.Fatalf("unexpected created invite: %+v", created)
	}
	var list struct {
		Items []RegistrationInvite `json:"items"`
	}
	if code := admin.do("GET", "/api/admin/registration-invites", nil, &list); code != http.StatusOK || len(list.Items) != 1 || list.Items[0].Code != created.Code {
		t.Fatalf("list invite code=%d items=%+v", code, list.Items)
	}

	register := func(client *testClient, email, invite string) (int, map[string]any) {
		var body map[string]any
		code := client.do("POST", "/api/auth/register", map[string]string{
			"email": email, "displayName": email, "password": "Password123!", "inviteCode": invite,
		}, &body)
		return code, body
	}
	if code, body := register(&testClient{t: t, server: ts}, "invalid@example.test", "WRONG-CODE"); code != http.StatusForbidden {
		t.Fatalf("invalid invite code=%d body=%v", code, body)
	}
	if code, body := register(&testClient{t: t, server: ts}, "admin@keaidang.local", "WRONG-CODE"); code != http.StatusForbidden {
		t.Fatalf("invalid invite must not reveal existing email code=%d body=%v", code, body)
	}
	var reservedBody map[string]any
	if code := (&testClient{t: t, server: ts}).do("POST", "/api/auth/register", map[string]any{
		"email": "reserved@example.test", "displayName": "Reserved", "password": "Password123!", "inviteCode": "TEAM-2026",
		"domainId": mustDefaultDomainID(t, a), "localPart": "root",
	}, &reservedBody); code != http.StatusForbidden {
		t.Fatalf("reserved prefix code=%d body=%v", code, reservedBody)
	}
	var reservedUserCount int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM users WHERE email=?`, "reserved@example.test").Scan(&reservedUserCount); err != nil || reservedUserCount != 0 {
		t.Fatalf("reserved prefix created user count=%d err=%v", reservedUserCount, err)
	}
	if code, body := register(&testClient{t: t, server: ts}, "first@example.test", "team-2026"); code != http.StatusCreated {
		t.Fatalf("first invite registration code=%d body=%v", code, body)
	}
	if code, body := register(&testClient{t: t, server: ts}, "first@example.test", "TEAM-2026"); code != http.StatusConflict {
		t.Fatalf("duplicate registration code=%d body=%v", code, body)
	}
	if code := admin.do("GET", "/api/admin/registration-invites", nil, &list); code != http.StatusOK || list.Items[0].UsedCount != 1 {
		t.Fatalf("duplicate email consumed invite: code=%d item=%+v", code, list.Items[0])
	}
	if code, body := register(&testClient{t: t, server: ts}, "second@example.test", "TEAM-2026"); code != http.StatusCreated {
		t.Fatalf("second invite registration code=%d body=%v", code, body)
	}
	if code, body := register(&testClient{t: t, server: ts}, "third@example.test", "TEAM-2026"); code != http.StatusForbidden {
		t.Fatalf("exhausted invite code=%d body=%v", code, body)
	}
	if code := admin.do("GET", "/api/admin/registration-invites", nil, &list); code != http.StatusOK || list.Items[0].UsedCount != 2 || list.Items[0].RemainingUses != 0 {
		t.Fatalf("exhausted invite counts code=%d item=%+v", code, list.Items[0])
	}

	a.cfg.OpenRegistration = true
	if code, body := register(&testClient{t: t, server: ts}, "open@example.test", ""); code != http.StatusCreated {
		t.Fatalf("open registration should not require invite code=%d body=%v", code, body)
	}
	if code := admin.do("GET", "/api/admin/registration-invites", nil, &list); code != http.StatusOK || list.Items[0].UsedCount != 2 {
		t.Fatalf("open registration consumed invite: code=%d item=%+v", code, list.Items[0])
	}
	if code := admin.do("DELETE", "/api/admin/registration-invites/"+created.ID, nil, nil); code != http.StatusOK {
		t.Fatalf("delete invite code=%d", code)
	}
}

func TestInvitationRegistrationPublicSettings(t *testing.T) {
	a := newTestApp(t)
	ts := httptest.NewServer(a.Router())
	defer ts.Close()
	client := &testClient{t: t, server: ts}
	if code := client.do("POST", "/api/auth/login", map[string]string{"email": "admin@keaidang.local", "password": "ChangeMe123!"}, nil); code != http.StatusOK {
		t.Fatalf("admin login code=%d", code)
	}
	var systemSettings SystemSettings
	if code := client.do("GET", "/api/admin/settings", nil, &systemSettings); code != http.StatusOK {
		t.Fatalf("get system settings code=%d", code)
	}
	payload := systemSettingsPayload(systemSettings)
	payload["inviteRegistrationEnabled"] = true
	if code := client.do("POST", "/api/admin/settings", payload, &systemSettings); code != http.StatusOK || !systemSettings.InviteRegistrationEnabled {
		t.Fatalf("enable invitation registration code=%d settings=%+v", code, systemSettings)
	}
	var settings PublicSettings
	if code := client.do("GET", "/api/public/settings", nil, &settings); code != http.StatusOK {
		t.Fatalf("public settings code=%d", code)
	}
	if !settings.InviteRegistrationEnabled || settings.OpenRegistration || len(settings.MailboxDomains) == 0 {
		t.Fatalf("unexpected public settings: %+v", settings)
	}
}

func TestInternalRegistrationFlow(t *testing.T) {
	a := newTestApp(t)
	a.cfg.InviteRegistrationEnabled = true
	a.cfg.OpenRegistration = true
	a.cfg.ReservedMailboxPrefixes = "admin,root"
	a.cfg.GatewaySecret = "test-gateway-secret-123456"

	domID := mustDefaultDomainID(t, a)
	var domName string
	if err := a.db.QueryRow(`SELECT name FROM domains WHERE id=?`, domID).Scan(&domName); err != nil {
		t.Fatalf("load default domain: %v", err)
	}

	ts := httptest.NewServer(a.Router())
	defer ts.Close()
	admin := &testClient{t: t, server: ts}
	if code := admin.do("POST", "/api/auth/login", map[string]string{"email": "admin@keaidang.local", "password": "ChangeMe123!"}, nil); code != http.StatusOK {
		t.Fatalf("admin login code=%d", code)
	}
	var created RegistrationInvite
	if code := admin.do("POST", "/api/admin/registration-invites", map[string]any{"code": "CROSS-2026", "maxUses": 1}, &created); code != http.StatusCreated {
		t.Fatalf("create invite code=%d", code)
	}

	// Verify always checks registration_invites even when OpenRegistration is true.
	callInternal := func(method, path string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(context.WithValue(req.Context(), gatewayVerifiedContextKey, true))
		rec := httptest.NewRecorder()
		a.Router().ServeHTTP(rec, req)
		return rec
	}

	if rec := callInternal("POST", "/api/internal/registration-invites/verify", map[string]string{"inviteCode": "BAD-CODE"}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for invalid invite, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := callInternal("POST", "/api/internal/registration-invites/verify", map[string]string{"inviteCode": "cross-2026"}); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid invite, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Verify did not consume the invite.
	var list struct {
		Items []RegistrationInvite `json:"items"`
	}
	if code := admin.do("GET", "/api/admin/registration-invites", nil, &list); code != http.StatusOK || list.Items[0].UsedCount != 0 {
		t.Fatalf("verify consumed invite: code=%d item=%+v", code, list.Items)
	}

	// Domains endpoint returns active domains.
	domRec := callInternal("POST", "/api/internal/registration/domains", map[string]any{})
	if domRec.Code != http.StatusOK {
		t.Fatalf("domains code=%d body=%s", domRec.Code, domRec.Body.String())
	}
	var domResp struct {
		Domains []PublicDomain `json:"domains"`
	}
	if err := json.Unmarshal(domRec.Body.Bytes(), &domResp); err != nil || len(domResp.Domains) == 0 {
		t.Fatalf("unexpected domains response: err=%v body=%s", err, domRec.Body.String())
	}

	// Check availability blocks reserved prefix, existing user, and aliases.
	if rec := callInternal("POST", "/api/internal/registration/check-availability", map[string]string{
		"email": "root@" + domName, "domainId": domID, "localPart": "root",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("reserved prefix check code=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := a.db.Exec(`INSERT INTO aliases(id,domain_id,source,destination,enabled,created_at,updated_at) VALUES(?,?,?,?,1,?,?)`,
		newID("als"), domID, "takenalias@"+domName, "admin@keaidang.local", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatalf("insert alias: %v", err)
	}
	if rec := callInternal("POST", "/api/internal/registration/check-availability", map[string]string{
		"email": "takenalias@" + domName, "domainId": domID, "localPart": "takenalias",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("alias conflict check code=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := callInternal("POST", "/api/internal/registration/check-availability", map[string]string{
		"email": "mismatch@" + domName, "domainId": domID, "localPart": "other",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatch email check code=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := callInternal("POST", "/api/internal/registration/check-availability", map[string]string{
		"email": "fresh@" + domName, "domainId": domID, "localPart": "fresh",
	}); rec.Code != http.StatusOK {
		t.Fatalf("fresh check code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Provision mailbox succeeds for fresh address and refuses duplicate/overwrite.
	provPayload := map[string]any{
		"email": "fresh@" + domName, "displayName": "Fresh User", "domainId": domID, "localPart": "fresh", "password": "Password123!", "quotaMb": 1024,
	}
	if rec := callInternal("POST", "/api/internal/registration/provision-mailbox", provPayload); rec.Code != http.StatusCreated {
		t.Fatalf("provision fresh code=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := callInternal("POST", "/api/internal/registration/provision-mailbox", provPayload); rec.Code != http.StatusConflict {
		t.Fatalf("provision duplicate code=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := callInternal("POST", "/api/internal/registration/provision-mailbox", map[string]any{
		"email": "admin@keaidang.local", "displayName": "Hijack", "domainId": domID, "localPart": "admin", "password": "Password123!", "quotaMb": 1024,
	}); rec.Code != http.StatusForbidden && rec.Code != http.StatusConflict {
		t.Fatalf("provision reserved/admin code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Gateway-verified skipMailbox creates user without creating a local mailbox
	// and consumes the invite when open registration is disabled.
	a.cfg.OpenRegistration = false
	skipRec := callInternal("POST", "/api/auth/register", map[string]any{
		"email": "external@other.test", "displayName": "External", "password": "Password123!", "inviteCode": "CROSS-2026", "skipMailbox": true,
	})
	if skipRec.Code != http.StatusCreated {
		t.Fatalf("skipMailbox register code=%d body=%s", skipRec.Code, skipRec.Body.String())
	}
	var mbxCount int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM mailboxes m JOIN users u ON u.id=m.user_id WHERE u.email=?`, "external@other.test").Scan(&mbxCount); err != nil || mbxCount != 0 {
		t.Fatalf("skipMailbox created %d mailboxes err=%v", mbxCount, err)
	}
	if rec := callInternal("POST", "/api/internal/registration-invites/verify", map[string]string{"inviteCode": "CROSS-2026"}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected consumed invite to return 403, got %d body=%s", rec.Code, rec.Body.String())
	}
}
