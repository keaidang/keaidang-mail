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

func TestGatewayHMACAuthShadowUserAndOnlyMode(t *testing.T) {
	const secret = "test-gateway-secret-32bytes-minimum!"
	dir := newTestDir(t)
	a := newTestAppWithConfig(t, Config{
		Addr:              ":0",
		DBPath:            filepath.Join(dir, "keaidang.db"),
		DataDir:           filepath.Join(dir, "data"),
		CookieName:        "keaidang_test",
		SessionTTLHours:   24,
		AdminEmail:        "admin@keaidang.local",
		AdminPassword:     "ChangeMe123!",
		PublicHostname:    "mail.example.test",
		PublicBaseURL:     "http://localhost:5173",
		AllowInsecureHTTP: true,
		NodeID:            "us",
		NodeName:          "US Buffalo",
		NodeRegion:        "us-east",
		GatewaySecret:     secret,
		GatewayOnlyMode:   true,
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

	// 6. Reserved SQLite snapshot hook works
	reqSnap := httptest.NewRequest(http.MethodPost, "/api/internal/backup/snapshot", nil)
	signGatewayTestReq(t, reqSnap, secret, "", "", nil)
	recSnap := httptest.NewRecorder()
	router.ServeHTTP(recSnap, reqSnap)
	if recSnap.Code != http.StatusCreated {
		t.Fatalf("expected 201 for /api/internal/backup/snapshot, got %d: %s", recSnap.Code, recSnap.Body.String())
	}

	// 7. Presigned attachment link rejects expired/invalid sig
	badExp := strconv.FormatInt(time.Now().UTC().Add(-time.Minute).Unix(), 10)
	badSig := computePresignedAttachmentSig(secret, "att_123", badExp, "admin@keaidang.local", "0")
	reqPresign := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/internal/presigned/attachments/att_123?exp=%s&uid=admin@keaidang.local&admin=0&sig=%s", badExp, badSig), nil)
	recPresign := httptest.NewRecorder()
	router.ServeHTTP(recPresign, reqPresign)
	if recPresign.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired presigned link, got %d", recPresign.Code)
	}

	// 8. Presigned send rejects unknown kind (never falls through to sending immediately)
	goodExp := strconv.FormatInt(time.Now().UTC().Add(time.Minute).Unix(), 10)
	unknownSig := computePresignedSendSig(secret, "", "bogus_kind", "", goodExp, "admin@keaidang.local")
	reqUnknownKind := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/internal/presigned/send?exp=%s&uid=admin@keaidang.local&mbx=&kind=bogus_kind&draftId=&sig=%s", goodExp, unknownSig), bytes.NewBufferString(`{}`))
	recUnknownKind := httptest.NewRecorder()
	router.ServeHTTP(recUnknownKind, reqUnknownKind)
	if recUnknownKind.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported presigned kind, got %d: %s", recUnknownKind.Code, recUnknownKind.Body.String())
	}

	// 9. Presigned schedule-send route validates signature and reaches schedule-send handler
	schedSig := computePresignedSendSig(secret, "", "schedule_send", "", goodExp, "admin@keaidang.local")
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
	boundSig := computePresignedSendSig(secret, "mbx_allowed", "send", "", goodExp, "admin@keaidang.local")
	reqMismatch := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/internal/presigned/send?exp=%s&uid=admin@keaidang.local&mbx=mbx_allowed&kind=send&draftId=&sig=%s", goodExp, boundSig), bytes.NewBufferString(`{"mailboxId":"mbx_other"}`))
	recMismatch := httptest.NewRecorder()
	router.ServeHTTP(recMismatch, reqMismatch)
	if recMismatch.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for presigned mailbox mismatch, got %d: %s", recMismatch.Code, recMismatch.Body.String())
	}

	// 12. Non-admin gateway role header cannot impersonate an existing admin user
	reqRoleMismatch := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	signGatewayTestReq(t, reqRoleMismatch, secret, "admin@keaidang.local", "user", nil)
	recRoleMismatch := httptest.NewRecorder()
	router.ServeHTTP(recRoleMismatch, reqRoleMismatch)
	if recRoleMismatch.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin role impersonating admin, got %d: %s", recRoleMismatch.Code, recRoleMismatch.Body.String())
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
	attSig := computePresignedAttachmentSig(secret, "att_forbidden", goodExp, "alice@example.com", "0")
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
}
