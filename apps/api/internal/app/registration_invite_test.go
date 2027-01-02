package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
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

	// Verify respects InviteRegistrationEnabled before checking invites.
	cfgOff := a.config()
	cfgOff.InviteRegistrationEnabled = false
	a.setConfig(cfgOff)
	if rec := callInternal("POST", "/api/internal/registration-invites/verify", map[string]string{"inviteCode": "cross-2026"}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when invite registration disabled, got %d body=%s", rec.Code, rec.Body.String())
	}
	cfgOn := a.config()
	cfgOn.InviteRegistrationEnabled = true
	a.setConfig(cfgOn)

	// handleRegister rejects client-controllable skipMailbox even when gateway-verified.
	skipRec := callInternal("POST", "/api/auth/register", map[string]any{
		"email": "external@other.test", "displayName": "External", "password": "Password123!", "inviteCode": "CROSS-2026", "skipMailbox": true,
	})
	if skipRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting skipMailbox field, got %d body=%s", skipRec.Code, skipRec.Body.String())
	}
	var skippedUserCount int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM users WHERE email=?`, "external@other.test").Scan(&skippedUserCount); err != nil || skippedUserCount != 0 {
		t.Fatalf("rejected skipMailbox created %d users err=%v", skippedUserCount, err)
	}

	// create-primary-user ALWAYS consumes the invite even when OpenRegistration is true.
	createRec := callInternal("POST", "/api/internal/registration/create-primary-user", map[string]any{
		"email": "external@other.test", "displayName": "External", "password": "Password123!", "inviteCode": "CROSS-2026",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create-primary-user code=%d body=%s", createRec.Code, createRec.Body.String())
	}
	if createRec.Header().Get("X-Keaidang-Session-Issued-At") == "" {
		t.Fatal("create-primary-user missing X-Keaidang-Session-Issued-At header")
	}
	var createResp struct {
		User    User `json:"user"`
		QuotaMB int  `json:"quotaMb"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &createResp); err != nil || createResp.User.ID == "" || createResp.QuotaMB != 1024 {
		t.Fatalf("unexpected create-primary-user response: err=%v body=%s", err, createRec.Body.String())
	}
	var mbxCount int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM mailboxes WHERE user_id=?`, createResp.User.ID).Scan(&mbxCount); err != nil || mbxCount != 0 {
		t.Fatalf("create-primary-user created %d mailboxes err=%v", mbxCount, err)
	}
	if rec := callInternal("POST", "/api/internal/registration-invites/verify", map[string]string{"inviteCode": "CROSS-2026"}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected consumed invite to return 403, got %d body=%s", rec.Code, rec.Body.String())
	}

	// rollback-primary-user deletes newly created mailbox-less user and refunds invite count.
	rbRec := callInternal("POST", "/api/internal/registration/rollback-primary-user", map[string]string{
		"userId": createResp.User.ID, "email": "external@other.test", "inviteCode": "CROSS-2026",
	})
	if rbRec.Code != http.StatusOK {
		t.Fatalf("rollback-primary-user code=%d body=%s", rbRec.Code, rbRec.Body.String())
	}
	var rbResp struct {
		OK         bool `json:"ok"`
		RolledBack bool `json:"rolledBack"`
	}
	if err := json.Unmarshal(rbRec.Body.Bytes(), &rbResp); err != nil || !rbResp.OK || !rbResp.RolledBack {
		t.Fatalf("unexpected rollback response: err=%v body=%s", err, rbRec.Body.String())
	}
	if rec := callInternal("POST", "/api/internal/registration-invites/verify", map[string]string{"inviteCode": "CROSS-2026"}); rec.Code != http.StatusOK {
		t.Fatalf("expected refunded invite to verify 200, got %d body=%s", rec.Code, rec.Body.String())
	}

	// rollback-primary-user refuses to delete a user who owns a mailbox.
	var freshUserID string
	if err := a.db.QueryRow(`SELECT id FROM users WHERE email=?`, "fresh@"+domName).Scan(&freshUserID); err != nil {
		t.Fatalf("load fresh user: %v", err)
	}
	rbKeep := callInternal("POST", "/api/internal/registration/rollback-primary-user", map[string]string{
		"userId": freshUserID, "email": "fresh@" + domName, "inviteCode": "CROSS-2026",
	})
	var rbKeepResp struct {
		OK         bool `json:"ok"`
		RolledBack bool `json:"rolledBack"`
	}
	if err := json.Unmarshal(rbKeep.Body.Bytes(), &rbKeepResp); err != nil || !rbKeepResp.OK || rbKeepResp.RolledBack {
		t.Fatalf("expected rollback refused for user with mailbox, got err=%v body=%s", err, rbKeep.Body.String())
	}

	// sync-password returns found:false for unknown users and rotates password + revokes tokens/sessions for existing users.
	syncMissing := callInternal("POST", "/api/internal/users/sync-password", map[string]string{
		"email": "nobody@other.test", "password": "NewPassword123!",
	})
	if syncMissing.Code != http.StatusOK {
		t.Fatalf("sync-password missing code=%d body=%s", syncMissing.Code, syncMissing.Body.String())
	}
	var syncMissingResp struct {
		OK    bool `json:"ok"`
		Found bool `json:"found"`
	}
	if err := json.Unmarshal(syncMissing.Body.Bytes(), &syncMissingResp); err != nil || !syncMissingResp.OK || syncMissingResp.Found {
		t.Fatalf("unexpected missing sync-password response: err=%v body=%s", err, syncMissing.Body.String())
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	expStr := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	if _, err := a.db.Exec(`INSERT INTO api_tokens(id,user_id,name,token_hash,expires_at,disabled,scopes_json,created_at,updated_at) VALUES(?,?,?,?,?,0,'["*"]',?,?)`,
		newID("tok"), freshUserID, "t1", hashToken("tok-secret-1"), expStr, nowStr, nowStr); err != nil {
		t.Fatalf("insert api token: %v", err)
	}
	if _, err := a.db.Exec(`INSERT INTO sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)`,
		newID("ses"), freshUserID, hashToken("ses-secret-1"), expStr, nowStr); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	const requestedRevokedAt int64 = 1700000005000
	syncOK := callInternal("POST", "/api/internal/users/sync-password", map[string]any{
		"email": "fresh@" + domName, "password": "RotatedPassword123!", "revokedAfterMs": requestedRevokedAt,
	})
	if syncOK.Code != http.StatusOK {
		t.Fatalf("sync-password existing code=%d body=%s", syncOK.Code, syncOK.Body.String())
	}
	var syncOKResp struct {
		OK             bool  `json:"ok"`
		Found          bool  `json:"found"`
		RevokedAfterMs int64 `json:"revokedAfterMs"`
	}
	if err := json.Unmarshal(syncOK.Body.Bytes(), &syncOKResp); err != nil || !syncOKResp.OK || !syncOKResp.Found || syncOKResp.RevokedAfterMs != requestedRevokedAt {
		t.Fatalf("unexpected sync-password response: err=%v resp=%+v", err, syncOKResp)
	}
	var newUserHash, newMbxHash string
	if err := a.db.QueryRow(`SELECT password_hash FROM users WHERE id=?`, freshUserID).Scan(&newUserHash); err != nil {
		t.Fatalf("load user hash: %v", err)
	}
	if err := a.db.QueryRow(`SELECT password_hash FROM mailboxes WHERE user_id=? LIMIT 1`, freshUserID).Scan(&newMbxHash); err != nil {
		t.Fatalf("load mailbox hash: %v", err)
	}
	if bcrypt.CompareHashAndPassword([]byte(newUserHash), []byte("RotatedPassword123!")) != nil || bcrypt.CompareHashAndPassword([]byte(newMbxHash), []byte("RotatedPassword123!")) != nil {
		t.Fatal("sync-password did not update user and mailbox password hashes")
	}
	var sesCount, activeTokCount int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE user_id=?`, freshUserID).Scan(&sesCount); err != nil || sesCount != 0 {
		t.Fatalf("expected 0 sessions after sync-password, got %d err=%v", sesCount, err)
	}
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE user_id=? AND disabled=0`, freshUserID).Scan(&activeTokCount); err != nil || activeTokCount != 0 {
		t.Fatalf("expected 0 active api_tokens after sync-password, got %d err=%v", activeTokCount, err)
	}

	// relay-map returns enabled aliases and skips disabled aliases.
	if _, err := a.db.Exec(`INSERT INTO aliases(id,domain_id,source,destination,enabled,created_at,updated_at) VALUES(?,?,?,?,0,?,?)`,
		newID("als"), domID, "disabledalias@"+domName, "admin@keaidang.local", nowStr, nowStr); err != nil {
		t.Fatalf("insert disabled alias: %v", err)
	}
	relayRec := callInternal("GET", "/api/internal/relay-map", nil)
	if relayRec.Code != http.StatusOK {
		t.Fatalf("relay-map code=%d body=%s", relayRec.Code, relayRec.Body.String())
	}
	var relayResp struct {
		Recipients []string `json:"recipients"`
	}
	if err := json.Unmarshal(relayRec.Body.Bytes(), &relayResp); err != nil {
		t.Fatalf("unmarshal relay-map: %v", err)
	}
	foundEnabled, foundDisabled := false, false
	for _, rcpt := range relayResp.Recipients {
		if rcpt == "takenalias@"+domName {
			foundEnabled = true
		}
		if rcpt == "disabledalias@"+domName {
			foundDisabled = true
		}
	}
	if !foundEnabled || foundDisabled {
		t.Fatalf("unexpected relay-map aliases: foundEnabled=%v foundDisabled=%v recipients=%v", foundEnabled, foundDisabled, relayResp.Recipients)
	}
}
