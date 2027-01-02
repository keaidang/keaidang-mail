package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func signGatewayTestReq(t *testing.T, req *http.Request, secret, actAs, actAsRole string, body []byte) {
	t.Helper()
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	nonce := newID("nonce")
	sum := sha256.Sum256(body)
	sig := computeGatewaySignature(secret, req.Method, req.URL.Path, req.URL.RawQuery, hex.EncodeToString(sum[:]), ts, nonce, actAs, actAsRole)
	req.Header.Set("X-Keaidang-Gateway-Version", "1")
	req.Header.Set("X-Keaidang-Timestamp", ts)
	req.Header.Set("X-Keaidang-Nonce", nonce)
	if actAs != "" {
		req.Header.Set("X-Keaidang-Act-As", actAs)
	}
	if actAsRole != "" {
		req.Header.Set("X-Keaidang-Act-As-Role", actAsRole)
	}
	req.Header.Set("X-Keaidang-Gateway-Signature", sig)
}

func signGatewayTestReqV2(t *testing.T, req *http.Request, secret, actAs, actAsRole, actAsName, ensureUser, clientIP, sessionIat, version string, body []byte) {
	t.Helper()
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	nonce := newID("nonce")
	sum := sha256.Sum256(body)
	sig := computeGatewaySignatureV2(secret, req.Method, req.URL.Path, req.URL.RawQuery, hex.EncodeToString(sum[:]), ts, nonce, actAs, actAsRole, actAsName, ensureUser, clientIP, sessionIat, version)
	req.Header.Set("X-Keaidang-Gateway-Version", version)
	req.Header.Set("X-Keaidang-Timestamp", ts)
	req.Header.Set("X-Keaidang-Nonce", nonce)
	if actAs != "" {
		req.Header.Set("X-Keaidang-Act-As", actAs)
	}
	if actAsRole != "" {
		req.Header.Set("X-Keaidang-Act-As-Role", actAsRole)
	}
	if actAsName != "" {
		req.Header.Set("X-Keaidang-Act-As-Name", actAsName)
	}
	if ensureUser != "" {
		req.Header.Set("X-Keaidang-Ensure-User", ensureUser)
	}
	if clientIP != "" {
		req.Header.Set("X-Keaidang-Client-IP", clientIP)
	}
	if sessionIat != "" {
		req.Header.Set("X-Keaidang-Session-Iat", sessionIat)
	}
	req.Header.Set("X-Keaidang-Gateway-Signature-V2", sig)
}

func TestGatewayHMACAuthShadowUserAndOnlyMode(t *testing.T) {
	const secret = "test-gateway-secret-32bytes-minimum!"
	const presignSecret = "test-presign-secret-32bytes-minimum!"
	const relaySecret = "test-relay-sync-secret-32bytes-min!!"
	dir := newTestDir(t)
	a := newTestAppWithConfig(t, Config{
		Addr:                 ":0",
		DBPath:               filepath.Join(dir, "keaidang.db"),
		DataDir:              filepath.Join(dir, "data"),
		CookieName:           "keaidang_test",
		SessionTTLHours:      24,
		AdminEmail:           "admin@keaidang.local",
		AdminPassword:        "ChangeMe123!",
		PublicHostname:       "mail.example.test",
		PublicBaseURL:        "http://localhost:5173",
		AllowInsecureHTTP:    true,
		NodeID:               "us",
		NodeName:             "Node B",
		NodeRegion:           "us-east",
		GatewaySecret:        secret,
		GatewayPresignSecret: presignSecret,
		RelaySyncSecret:      relaySecret,
		GatewayOnlyMode:      true,
	})
	router := a.Router()

	// 1. Direct non-loopback request blocked when GatewayOnlyMode=true
	reqDirect := httptest.NewRequest(http.MethodGet, "/api/public/settings", nil)
	reqDirect.RemoteAddr = "203.0.113.10:54321"
	recDirect := httptest.NewRecorder()
	router.ServeHTTP(recDirect, reqDirect)
	if recDirect.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for direct non-loopback in gateway-only mode, got %d: %s", recDirect.Code, recDirect.Body.String())
	}

	// 2. Signed request with Ensure-User provisions shadow user and authenticates /api/me
	reqShadow := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	reqShadow.RemoteAddr = "203.0.113.11:54321"
	reqShadow.Header.Set("X-Keaidang-Ensure-User", "true")
	reqShadow.Header.Set("X-Keaidang-Act-As-Name", "Alice Shadow")
	signGatewayTestReq(t, reqShadow, secret, "alice@example.com", "user", nil)
	recShadow := httptest.NewRecorder()
	router.ServeHTTP(recShadow, reqShadow)
	if recShadow.Code != http.StatusOK {
		t.Fatalf("expected 200 for signed shadow user /api/me, got %d: %s", recShadow.Code, recShadow.Body.String())
	}
	var meResp struct {
		User User `json:"user"`
	}
	if err := json.Unmarshal(recShadow.Body.Bytes(), &meResp); err != nil {
		t.Fatalf("unmarshal /api/me: %v", err)
	}
	if meResp.User.Email != "alice@example.com" || meResp.User.Role != "user" {
		t.Fatalf("unexpected shadow user: %+v", meResp.User)
	}

	// 3. Replaying the exact same nonce must fail with 401
	reqReplay := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	reqReplay.Header = reqShadow.Header.Clone()
	recReplay := httptest.NewRecorder()
	router.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed nonce, got %d", recReplay.Code)
	}

	// 4. Internal cluster endpoints work with gateway signature
	reqNode := httptest.NewRequest(http.MethodGet, "/api/internal/node-info", nil)
	signGatewayTestReq(t, reqNode, secret, "", "", nil)
	recNode := httptest.NewRecorder()
	router.ServeHTTP(recNode, reqNode)
	if recNode.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/internal/node-info, got %d: %s", recNode.Code, recNode.Body.String())
	}

	// 5. Internal user sync disables shadow user
	syncBody := []byte(`{"email":"alice@example.com","displayName":"Alice Shadow","role":"user","disabled":true}`)
	reqSync := httptest.NewRequest(http.MethodPost, "/api/internal/users/sync", bytes.NewReader(syncBody))
	reqSync.Header.Set("Content-Type", "application/json")
	signGatewayTestReq(t, reqSync, secret, "", "", syncBody)
	recSync := httptest.NewRecorder()
	router.ServeHTTP(recSync, reqSync)
	if recSync.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/internal/users/sync, got %d: %s", recSync.Code, recSync.Body.String())
	}

	reqDisabled := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	signGatewayTestReq(t, reqDisabled, secret, "alice@example.com", "user", nil)
	recDisabled := httptest.NewRecorder()
	router.ServeHTTP(recDisabled, reqDisabled)
	if recDisabled.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for disabled shadow user, got %d", recDisabled.Code)
	}

	// 6. Reserved SQLite snapshot hook works and does not leak server path
	reqSnap := httptest.NewRequest(http.MethodPost, "/api/internal/backup/snapshot", nil)
	signGatewayTestReq(t, reqSnap, secret, "", "", nil)
	recSnap := httptest.NewRecorder()
	router.ServeHTTP(recSnap, reqSnap)
	if recSnap.Code != http.StatusCreated {
		t.Fatalf("expected 201 for /api/internal/backup/snapshot, got %d: %s", recSnap.Code, recSnap.Body.String())
	}
	var snapResp map[string]any
	if err := json.Unmarshal(recSnap.Body.Bytes(), &snapResp); err != nil {
		t.Fatalf("unmarshal snapshot response: %v", err)
	}
	if _, leaked := snapResp["path"]; leaked {
		t.Fatalf("snapshot response leaked absolute path: %v", snapResp)
	}

	// 7. Presigned attachment link rejects expired/invalid sig
	badExp := strconv.FormatInt(time.Now().UTC().Add(-time.Minute).Unix(), 10)
	badSig := computePresignedAttachmentSig(presignSecret, "att_123", badExp, "admin@keaidang.local", "0")
	reqPresign := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/internal/presigned/attachments/att_123?exp=%s&uid=admin@keaidang.local&admin=0&sig=%s", badExp, badSig), nil)
	recPresign := httptest.NewRecorder()
	router.ServeHTTP(recPresign, reqPresign)
	if recPresign.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired presigned link, got %d", recPresign.Code)
	}

	// 8. Presigned send rejects unknown kind (never falls through to sending immediately)
	goodExp := strconv.FormatInt(time.Now().UTC().Add(time.Minute).Unix(), 10)
	unknownSig := computePresignedSendSig(presignSecret, "", "bogus_kind", "", goodExp, "admin@keaidang.local")
	reqUnknownKind := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/internal/presigned/send?exp=%s&uid=admin@keaidang.local&mbx=&kind=bogus_kind&draftId=&sig=%s", goodExp, unknownSig), bytes.NewBufferString(`{}`))
	recUnknownKind := httptest.NewRecorder()
	router.ServeHTTP(recUnknownKind, reqUnknownKind)
	if recUnknownKind.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported presigned kind, got %d: %s", recUnknownKind.Code, recUnknownKind.Body.String())
	}

	// 9. Presigned schedule-send route validates signature and reaches schedule-send handler
	schedSig := computePresignedSendSig(presignSecret, "", "schedule_send", "", goodExp, "admin@keaidang.local")
	reqSched := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/internal/presigned/schedule-send?exp=%s&uid=admin@keaidang.local&mbx=&kind=schedule_send&draftId=&sig=%s", goodExp, schedSig), bytes.NewBufferString(`{}`))
	recSched := httptest.NewRecorder()
	router.ServeHTTP(recSched, reqSched)
	if recSched.Code == http.StatusUnauthorized || recSched.Code == http.StatusNotFound {
		t.Fatalf("expected schedule-send handler validation response, got %d: %s", recSched.Code, recSched.Body.String())
	}

	// 10. Machine-only internal endpoints reject requests carrying X-Keaidang-Act-As
	userSyncBody := []byte(`{"email":"attacker@example.com","role":"admin","disabled":false}`)
	reqEsc := httptest.NewRequest(http.MethodPost, "/api/internal/users/sync", bytes.NewReader(userSyncBody))
	signGatewayTestReq(t, reqEsc, secret, "admin@keaidang.local", "admin", userSyncBody)
	recEsc := httptest.NewRecorder()
	router.ServeHTTP(recEsc, reqEsc)
	if recEsc.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for user-impersonated /api/internal/users/sync, got %d: %s", recEsc.Code, recEsc.Body.String())
	}

	// 11. Presigned send rejects mailboxId mismatch between signed query and JSON body
	boundSig := computePresignedSendSig(presignSecret, "mbx_allowed", "send", "", goodExp, "admin@keaidang.local")
	reqMismatch := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/internal/presigned/send?exp=%s&uid=admin@keaidang.local&mbx=mbx_allowed&kind=send&draftId=&sig=%s", goodExp, boundSig), bytes.NewBufferString(`{"mailboxId":"mbx_other"}`))
	recMismatch := httptest.NewRecorder()
	router.ServeHTTP(recMismatch, reqMismatch)
	if recMismatch.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for presigned mailbox mismatch, got %d: %s", recMismatch.Code, recMismatch.Body.String())
	}

	// 12. Non-admin or empty gateway role header cannot impersonate an existing admin user
	reqRoleMismatch := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	signGatewayTestReq(t, reqRoleMismatch, secret, "admin@keaidang.local", "user", nil)
	recRoleMismatch := httptest.NewRecorder()
	router.ServeHTTP(recRoleMismatch, reqRoleMismatch)
	if recRoleMismatch.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin role impersonating admin, got %d: %s", recRoleMismatch.Code, recRoleMismatch.Body.String())
	}
	reqEmptyRole := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	signGatewayTestReq(t, reqEmptyRole, secret, "admin@keaidang.local", "", nil)
	recEmptyRole := httptest.NewRecorder()
	router.ServeHTTP(recEmptyRole, reqEmptyRole)
	if recEmptyRole.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for empty role impersonating admin, got %d: %s", recEmptyRole.Code, recEmptyRole.Body.String())
	}

	// 13. Presigned attachment enforces mail.attachments.download permission
	// Re-enable alice as a regular user with a permission group lacking mail.attachments.download.
	enableBody := []byte(`{"email":"alice@example.com","displayName":"Alice Shadow","role":"user","disabled":false}`)
	reqEnable := httptest.NewRequest(http.MethodPost, "/api/internal/users/sync", bytes.NewReader(enableBody))
	reqEnable.Header.Set("Content-Type", "application/json")
	signGatewayTestReq(t, reqEnable, secret, "", "", enableBody)
	recEnable := httptest.NewRecorder()
	router.ServeHTTP(recEnable, reqEnable)
	if recEnable.Code != http.StatusOK {
		t.Fatalf("re-enable alice: %d %s", recEnable.Code, recEnable.Body.String())
	}
	var aliceID string
	if err := a.db.QueryRow(`SELECT id FROM users WHERE email=?`, "alice@example.com").Scan(&aliceID); err != nil {
		t.Fatalf("lookup alice id: %v", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := a.db.Exec(`INSERT INTO permission_groups(id,name,description,permissions_json,limits_json,system,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`,
		"grp_no_att", "No Attachments", "", `["mail.access","mail.messages.read"]`, `{"maxAttachmentMb":25}`, 0, now, now); err != nil {
		t.Fatalf("insert permission group: %v", err)
	}
	if _, err := a.db.Exec(`DELETE FROM user_permission_groups WHERE user_id=?`, aliceID); err != nil {
		t.Fatalf("clear alice groups: %v", err)
	}
	if _, err := a.db.Exec(`INSERT INTO user_permission_groups(user_id,group_id,created_at) VALUES(?,?,?)`, aliceID, "grp_no_att", now); err != nil {
		t.Fatalf("assign alice group: %v", err)
	}
	attSig := computePresignedAttachmentSig(presignSecret, "att_forbidden", goodExp, "alice@example.com", "0")
	reqAttDenied := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/internal/presigned/attachments/att_forbidden?exp=%s&uid=alice@example.com&admin=0&sig=%s", goodExp, attSig), nil)
	recAttDenied := httptest.NewRecorder()
	router.ServeHTTP(recAttDenied, reqAttDenied)
	if recAttDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for presigned attachment without permission, got %d: %s", recAttDenied.Code, recAttDenied.Body.String())
	}

	// 14. Native mailboxId=all endpoints return aggregated 200 responses
	for _, ep := range []string{
		"/api/mail/folders?mailboxId=all",
		"/api/mail/labels?mailboxId=all",
		"/api/mail/messages?mailboxId=all",
		"/api/mail/starred?mailboxId=all",
		"/api/mail/scheduled-sends?mailboxId=all",
		"/api/mail/send-queue?mailboxId=all",
		"/api/me/stats?mailboxId=all",
	} {
		reqAll := httptest.NewRequest(http.MethodGet, ep, nil)
		signGatewayTestReq(t, reqAll, secret, "admin@keaidang.local", "admin", nil)
		recAll := httptest.NewRecorder()
		router.ServeHTTP(recAll, reqAll)
		if recAll.Code != http.StatusOK {
			t.Fatalf("expected 200 for native %s, got %d: %s", ep, recAll.Code, recAll.Body.String())
		}
	}

	// 15. RelaySyncSecret is strictly restricted to machine-only GET /api/internal/relay-map
	reqRelayOK := httptest.NewRequest(http.MethodGet, "/api/internal/relay-map", nil)
	signGatewayTestReq(t, reqRelayOK, relaySecret, "", "", nil)
	recRelayOK := httptest.NewRecorder()
	router.ServeHTTP(recRelayOK, reqRelayOK)
	if recRelayOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for relay secret on GET /api/internal/relay-map, got %d: %s", recRelayOK.Code, recRelayOK.Body.String())
	}
	reqRelayActAs := httptest.NewRequest(http.MethodGet, "/api/internal/relay-map", nil)
	signGatewayTestReq(t, reqRelayActAs, relaySecret, "admin@keaidang.local", "admin", nil)
	recRelayActAs := httptest.NewRecorder()
	router.ServeHTTP(recRelayActAs, reqRelayActAs)
	if recRelayActAs.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for relay secret with Act-As, got %d", recRelayActAs.Code)
	}
	reqRelayNode := httptest.NewRequest(http.MethodGet, "/api/internal/node-info", nil)
	signGatewayTestReq(t, reqRelayNode, relaySecret, "", "", nil)
	recRelayNode := httptest.NewRecorder()
	router.ServeHTTP(recRelayNode, reqRelayNode)
	if recRelayNode.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for relay secret on /api/internal/node-info, got %d", recRelayNode.Code)
	}
	reqRelayMe := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	signGatewayTestReq(t, reqRelayMe, relaySecret, "admin@keaidang.local", "admin", nil)
	recRelayMe := httptest.NewRecorder()
	router.ServeHTTP(recRelayMe, reqRelayMe)
	if recRelayMe.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for relay secret on /api/me, got %d", recRelayMe.Code)
	}

	// 16. GatewayOnlyMode rejects loopback requests carrying proxy forwarding headers when TrustedProxyCount==0
	reqSpoofLoopback := httptest.NewRequest(http.MethodGet, "/api/public/settings", nil)
	reqSpoofLoopback.RemoteAddr = "127.0.0.1:43210"
	reqSpoofLoopback.Header.Set("X-Forwarded-For", "203.0.113.99")
	recSpoofLoopback := httptest.NewRecorder()
	router.ServeHTTP(recSpoofLoopback, reqSpoofLoopback)
	if recSpoofLoopback.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for proxied loopback with TrustedProxyCount=0, got %d", recSpoofLoopback.Code)
	}
	reqBareLoopback := httptest.NewRequest(http.MethodGet, "/api/public/settings", nil)
	reqBareLoopback.RemoteAddr = "127.0.0.1:43210"
	recBareLoopback := httptest.NewRecorder()
	router.ServeHTTP(recBareLoopback, reqBareLoopback)
	if recBareLoopback.Code != http.StatusOK {
		t.Fatalf("expected 200 for bare loopback SSH tunnel access, got %d", recBareLoopback.Code)
	}

	// 17. Presigned send rejects omitted mailboxId when signed query binds mbx
	reqOmittedMbx := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/internal/presigned/send?exp=%s&uid=admin@keaidang.local&mbx=mbx_allowed&kind=send&draftId=&sig=%s", goodExp, boundSig), bytes.NewBufferString(`{}`))
	recOmittedMbx := httptest.NewRecorder()
	router.ServeHTTP(recOmittedMbx, reqOmittedMbx)
	if recOmittedMbx.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for omitted mailboxId on presigned send, got %d: %s", recOmittedMbx.Code, recOmittedMbx.Body.String())
	}

	// 18. Zero-KV gateway session revocation rejects stale/missing X-Keaidang-Session-Iat
	revokedMs := time.Now().UTC().UnixMilli()
	revokeBody := []byte(fmt.Sprintf(`{"email":"alice@example.com","revokedAfterMs":%d}`, revokedMs))
	reqRevoke := httptest.NewRequest(http.MethodPost, "/api/internal/users/revoke-sessions", bytes.NewReader(revokeBody))
	reqRevoke.Header.Set("Content-Type", "application/json")
	signGatewayTestReq(t, reqRevoke, secret, "", "", revokeBody)
	recRevoke := httptest.NewRecorder()
	router.ServeHTTP(recRevoke, reqRevoke)
	if recRevoke.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/internal/users/revoke-sessions, got %d: %s", recRevoke.Code, recRevoke.Body.String())
	}
	reqStale := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	reqStale.Header.Set("X-Keaidang-Session-Iat", strconv.FormatInt(revokedMs-1000, 10))
	signGatewayTestReq(t, reqStale, secret, "alice@example.com", "user", nil)
	recStale := httptest.NewRecorder()
	router.ServeHTTP(recStale, reqStale)
	if recStale.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for stale gateway session iat, got %d", recStale.Code)
	}
	reqNoIat := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	signGatewayTestReq(t, reqNoIat, secret, "alice@example.com", "user", nil)
	recNoIat := httptest.NewRecorder()
	router.ServeHTTP(recNoIat, reqNoIat)
	if recNoIat.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing gateway session iat after revocation, got %d", recNoIat.Code)
	}
	reqSameMs := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	reqSameMs.Header.Set("X-Keaidang-Session-Iat", strconv.FormatInt(revokedMs, 10))
	signGatewayTestReq(t, reqSameMs, secret, "alice@example.com", "user", nil)
	recSameMs := httptest.NewRecorder()
	router.ServeHTTP(recSameMs, reqSameMs)
	if recSameMs.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for same-millisecond gateway session iat, got %d: %s", recSameMs.Code, recSameMs.Body.String())
	}
	reqFresh := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	reqFresh.Header.Set("X-Keaidang-Session-Iat", strconv.FormatInt(revokedMs+1, 10))
	signGatewayTestReq(t, reqFresh, secret, "alice@example.com", "user", nil)
	recFresh := httptest.NewRecorder()
	router.ServeHTTP(recFresh, reqFresh)
	if recFresh.Code != http.StatusOK {
		t.Fatalf("expected 200 for fresh gateway session iat, got %d: %s", recFresh.Code, recFresh.Body.String())
	}

	// 19. Dual-version HMAC V2 verification (no downgrade when V2 header is present)
	reqV2 := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	signGatewayTestReqV2(t, reqV2, secret, "alice@example.com", "user", "Alice Shadow", "", "198.51.100.7", strconv.FormatInt(revokedMs+5, 10), "2", nil)
	recV2 := httptest.NewRecorder()
	router.ServeHTTP(recV2, reqV2)
	if recV2.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid V2 signature, got %d: %s", recV2.Code, recV2.Body.String())
	}
	reqV2Tampered := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	signGatewayTestReq(t, reqV2Tampered, secret, "alice@example.com", "user", nil)
	reqV2Tampered.Header.Set("X-Keaidang-Session-Iat", strconv.FormatInt(revokedMs+5, 10))
	reqV2Tampered.Header.Set("X-Keaidang-Gateway-Signature-V2", "0000000000000000000000000000000000000000000000000000000000000000")
	recV2Tampered := httptest.NewRecorder()
	router.ServeHTTP(recV2Tampered, reqV2Tampered)
	if recV2Tampered.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when V2 signature is invalid even if V1 is valid, got %d", recV2Tampered.Code)
	}

	// 20. Shadow sync blocks user->admin promotion and default admin demotion/disable
	promoteBody := []byte(`{"email":"alice@example.com","displayName":"Alice Shadow","role":"admin","disabled":false}`)
	reqPromote := httptest.NewRequest(http.MethodPost, "/api/internal/users/sync", bytes.NewReader(promoteBody))
	reqPromote.Header.Set("Content-Type", "application/json")
	signGatewayTestReqV2(t, reqPromote, secret, "", "", "", "", "", "", "2", promoteBody)
	recPromote := httptest.NewRecorder()
	router.ServeHTTP(recPromote, reqPromote)
	if recPromote.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for shadow user promotion to admin, got %d: %s", recPromote.Code, recPromote.Body.String())
	}
	demoteAdminBody := []byte(`{"email":"admin@keaidang.local","displayName":"Admin","role":"user","disabled":true}`)
	reqDemoteAdmin := httptest.NewRequest(http.MethodPost, "/api/internal/users/sync", bytes.NewReader(demoteAdminBody))
	reqDemoteAdmin.Header.Set("Content-Type", "application/json")
	signGatewayTestReqV2(t, reqDemoteAdmin, secret, "", "", "", "", "", "", "2", demoteAdminBody)
	recDemoteAdmin := httptest.NewRecorder()
	router.ServeHTTP(recDemoteAdmin, reqDemoteAdmin)
	if recDemoteAdmin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for default admin demote/disable sync, got %d: %s", recDemoteAdmin.Code, recDemoteAdmin.Body.String())
	}

	// 21. Sync-cursor rejects unscoped machine-only calls
	reqCursorNoUser := httptest.NewRequest(http.MethodGet, "/api/internal/sync-cursor", nil)
	signGatewayTestReqV2(t, reqCursorNoUser, secret, "", "", "", "", "", "", "2", nil)
	recCursorNoUser := httptest.NewRecorder()
	router.ServeHTTP(recCursorNoUser, reqCursorNoUser)
	if recCursorNoUser.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for sync-cursor without gateway user, got %d: %s", recCursorNoUser.Code, recCursorNoUser.Body.String())
	}
	reqCursorUser := httptest.NewRequest(http.MethodGet, "/api/internal/sync-cursor", nil)
	signGatewayTestReqV2(t, reqCursorUser, secret, "alice@example.com", "user", "Alice Shadow", "", "", strconv.FormatInt(revokedMs+5, 10), "2", nil)
	recCursorUser := httptest.NewRecorder()
	router.ServeHTTP(recCursorUser, reqCursorUser)
	if recCursorUser.Code != http.StatusOK {
		t.Fatalf("expected 200 for scoped sync-cursor, got %d: %s", recCursorUser.Code, recCursorUser.Body.String())
	}

	// 22. GatewayOnlyMode checks original TCP peer and rejects proxied loopback even when TrustedProxyCount > 0
	prevCfg := a.config()
	proxyCfg := prevCfg
	proxyCfg.TrustedProxyCount = 1
	proxyCfg.GatewayRequireV2 = true
	a.setConfig(proxyCfg)
	defer a.setConfig(prevCfg)
	proxyRouter := a.Router()
	reqSpoofedXFF := httptest.NewRequest(http.MethodGet, "/api/public/settings", nil)
	reqSpoofedXFF.RemoteAddr = "203.0.113.50:43210"
	reqSpoofedXFF.Header.Set("X-Forwarded-For", "127.0.0.1")
	recSpoofedXFF := httptest.NewRecorder()
	proxyRouter.ServeHTTP(recSpoofedXFF, reqSpoofedXFF)
	if recSpoofedXFF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for spoofed X-Forwarded-For loopback bypass, got %d", recSpoofedXFF.Code)
	}
	for _, hdr := range []string{"X-Forwarded-For", "True-Client-IP", "EO-Connecting-IP"} {
		reqProxiedLoop := httptest.NewRequest(http.MethodGet, "/api/public/settings", nil)
		reqProxiedLoop.RemoteAddr = "127.0.0.1:43210"
		reqProxiedLoop.Header.Set(hdr, "203.0.113.99")
		recProxiedLoop := httptest.NewRecorder()
		proxyRouter.ServeHTTP(recProxiedLoop, reqProxiedLoop)
		if recProxiedLoop.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for loopback with %s and TrustedProxyCount=1, got %d", hdr, recProxiedLoop.Code)
		}
	}
	reqV1Blocked := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	signGatewayTestReq(t, reqV1Blocked, secret, "alice@example.com", "user", nil)
	recV1Blocked := httptest.NewRecorder()
	proxyRouter.ServeHTTP(recV1Blocked, reqV1Blocked)
	if recV1Blocked.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for V1 signature when GatewayRequireV2=true, got %d", recV1Blocked.Code)
	}
	// 23. V2 HMAC uses raw lower-trimmed actAs (parity with signer.ts); DB lookup still uses normalizeEmail
	reqV2RawActAs := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	signGatewayTestReqV2(t, reqV2RawActAs, secret, "alice@example.com.", "user", "Alice Shadow", "", "198.51.100.7", strconv.FormatInt(revokedMs+5, 10), "2", nil)
	recV2RawActAs := httptest.NewRecorder()
	proxyRouter.ServeHTTP(recV2RawActAs, reqV2RawActAs)
	if recV2RawActAs.Code != http.StatusOK {
		t.Fatalf("expected 200 for V2 signature using raw lower-trimmed actAs, got %d: %s", recV2RawActAs.Code, recV2RawActAs.Body.String())
	}
	// 24. Backup body cap lowered to 1 MiB
	if got := gatewayMaxBodyBytesForPath("/api/admin/backups/snapshots"); got != 1<<20 {
		t.Fatalf("expected 1 MiB backup body cap, got %d", got)
	}

	// 25. Presigned links enforce iat revocation window and fail closed without GatewayPresignSecret in GatewayOnlyMode
	freshIatStr := strconv.FormatInt(revokedMs+10, 10)
	staleIatStr := strconv.FormatInt(revokedMs-10, 10)
	futureIatStr := strconv.FormatInt(time.Now().UTC().Add(2*time.Minute).UnixMilli(), 10)
	presignExp := strconv.FormatInt(time.Now().UTC().Add(time.Minute).Unix(), 10)

	staleAttSig := computePresignedAttachmentSigWithIat(presignSecret, "att_stale", presignExp, staleIatStr, "alice@example.com", "0")
	reqStaleAtt := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/internal/presigned/attachments/att_stale?exp=%s&iat=%s&uid=alice@example.com&admin=0&sig=%s", presignExp, staleIatStr, staleAttSig), nil)
	recStaleAtt := httptest.NewRecorder()
	proxyRouter.ServeHTTP(recStaleAtt, reqStaleAtt)
	if recStaleAtt.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked iat presigned attachment, got %d: %s", recStaleAtt.Code, recStaleAtt.Body.String())
	}

	freshAttSig := computePresignedAttachmentSigWithIat(presignSecret, "att_fresh", presignExp, freshIatStr, "alice@example.com", "0")
	reqFreshAtt := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/internal/presigned/attachments/att_fresh?exp=%s&iat=%s&uid=alice@example.com&admin=0&sig=%s", presignExp, freshIatStr, freshAttSig), nil)
	recFreshAtt := httptest.NewRecorder()
	proxyRouter.ServeHTTP(recFreshAtt, reqFreshAtt)
	// alice lacks mail.attachments.download, so passing revocation yields 403 rather than 401.
	if recFreshAtt.Code != http.StatusForbidden {
		t.Fatalf("expected 403 after passing iat revocation check on presigned attachment, got %d: %s", recFreshAtt.Code, recFreshAtt.Body.String())
	}

	futureAttSig := computePresignedAttachmentSigWithIat(presignSecret, "att_future", presignExp, futureIatStr, "alice@example.com", "0")
	reqFutureAtt := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/internal/presigned/attachments/att_future?exp=%s&iat=%s&uid=alice@example.com&admin=0&sig=%s", presignExp, futureIatStr, futureAttSig), nil)
	recFutureAtt := httptest.NewRecorder()
	proxyRouter.ServeHTTP(recFutureAtt, reqFutureAtt)
	if recFutureAtt.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for future iat presigned attachment, got %d: %s", recFutureAtt.Code, recFutureAtt.Body.String())
	}

	legacyAttSig := computePresignedAttachmentSig(presignSecret, "att_legacy", presignExp, "alice@example.com", "0")
	reqLegacyAtt := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/internal/presigned/attachments/att_legacy?exp=%s&uid=alice@example.com&admin=0&sig=%s", presignExp, legacyAttSig), nil)
	recLegacyAtt := httptest.NewRecorder()
	proxyRouter.ServeHTTP(recLegacyAtt, reqLegacyAtt)
	if recLegacyAtt.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for legacy presigned attachment within revocation window, got %d: %s", recLegacyAtt.Code, recLegacyAtt.Body.String())
	}

	staleSendSig := computePresignedSendSigWithIat(presignSecret, "", "bogus_kind", "", presignExp, staleIatStr, "alice@example.com")
	reqStaleSend := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/internal/presigned/send?exp=%s&iat=%s&uid=alice@example.com&mbx=&kind=bogus_kind&draftId=&sig=%s", presignExp, staleIatStr, staleSendSig), bytes.NewBufferString(`{}`))
	recStaleSend := httptest.NewRecorder()
	proxyRouter.ServeHTTP(recStaleSend, reqStaleSend)
	if recStaleSend.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked iat presigned send, got %d: %s", recStaleSend.Code, recStaleSend.Body.String())
	}

	freshSendSig := computePresignedSendSigWithIat(presignSecret, "", "bogus_kind", "", presignExp, freshIatStr, "alice@example.com")
	reqFreshSend := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/internal/presigned/send?exp=%s&iat=%s&uid=alice@example.com&mbx=&kind=bogus_kind&draftId=&sig=%s", presignExp, freshIatStr, freshSendSig), bytes.NewBufferString(`{}`))
	recFreshSend := httptest.NewRecorder()
	proxyRouter.ServeHTTP(recFreshSend, reqFreshSend)
	if recFreshSend.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 after passing iat revocation check on presigned send, got %d: %s", recFreshSend.Code, recFreshSend.Body.String())
	}

	noPresignCfg := a.config()
	noPresignCfg.GatewayPresignSecret = ""
	a.setConfig(noPresignCfg)
	reqNoPresign := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/internal/presigned/attachments/att_fresh?exp=%s&iat=%s&uid=alice@example.com&admin=0&sig=%s", presignExp, freshIatStr, freshAttSig), nil)
	recNoPresign := httptest.NewRecorder()
	proxyRouter.ServeHTTP(recNoPresign, reqNoPresign)
	if recNoPresign.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when GatewayPresignSecret missing in GatewayOnlyMode, got %d: %s", recNoPresign.Code, recNoPresign.Body.String())
	}
}
