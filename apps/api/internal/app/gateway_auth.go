package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	gatewayUserContextKey     contextKey = "gateway_user"
	gatewayVerifiedContextKey contextKey = "gateway_verified"
)

var errGatewayRoleMismatch = errors.New("gateway role mismatch")

const (
	gatewaySignatureWindow    = 120 * time.Second
	gatewayNonceTTL           = 5 * time.Minute
	gatewayMaxSignedBodyBytes = 64 << 20
)

func computeGatewaySignature(secret, method, path, rawQuery, bodySHA256, ts, nonce, actAs, actAsRole string) string {
	canonical := strings.Join([]string{
		strings.ToUpper(strings.TrimSpace(method)),
		path,
		rawQuery,
		bodySHA256,
		ts,
		nonce,
		actAs,
		actAsRole,
	}, "\n")
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

func (a *App) recordGatewayNonce(nonce string, now time.Time) bool {
	a.gatewayNoncesMu.Lock()
	defer a.gatewayNoncesMu.Unlock()
	if a.gatewayNonces == nil {
		a.gatewayNonces = make(map[string]time.Time)
	}
	cutoff := now.Add(-gatewayNonceTTL)
	if len(a.gatewayNonces) > 1024 {
		for k, seen := range a.gatewayNonces {
			if seen.Before(cutoff) {
				delete(a.gatewayNonces, k)
			}
		}
	}
	if seen, exists := a.gatewayNonces[nonce]; exists && !seen.Before(cutoff) {
		return false
	}
	a.gatewayNonces[nonce] = now
	return true
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func isGatewayOnlyExemptPath(path string) bool {
	if path == "/livez" || path == "/readyz" || path == "/healthz" || path == "/auth-policy" || path == "/api/favicon.ico" {
		return true
	}
	if strings.HasPrefix(path, "/api/open/") || strings.HasPrefix(path, "/api/internal/presigned/") {
		return true
	}
	return !strings.HasPrefix(path, "/api/")
}

func hasProxyForwardingHeaders(r *http.Request) bool {
	for _, h := range []string{"X-Forwarded-For", "X-Real-IP", "Forwarded", "EO-Client-IP", "CF-Connecting-IP"} {
		if strings.TrimSpace(r.Header.Get(h)) != "" {
			return true
		}
	}
	return false
}

const gatewaySessionRevokedPrefix = "gateway.session_revoked_after."

func gatewaySessionRevokedKey(userID string) string {
	return gatewaySessionRevokedPrefix + strings.TrimSpace(userID)
}

func (a *App) gatewaySessionRevokedAfter(ctx context.Context, userID string) (int64, error) {
	col := keyColumnSQL(a.cfg.DBDriver)
	var raw string
	err := a.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE `+col+`=?`, gatewaySessionRevokedKey(userID)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	ms, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || ms < 0 {
		return 0, nil
	}
	return ms, nil
}

type sqlExecQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (a *App) recordGatewaySessionRevokedAfter(ctx context.Context, q sqlExecQueryer, userID string, revokedAfterMs int64) (int64, error) {
	if revokedAfterMs <= 0 {
		revokedAfterMs = a.now().UTC().UnixMilli()
	}
	col := keyColumnSQL(a.cfg.DBDriver)
	key := gatewaySessionRevokedKey(userID)
	var existingRaw string
	if err := q.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE `+col+`=?`, key).Scan(&existingRaw); err == nil {
		if existingMs, parseErr := strconv.ParseInt(strings.TrimSpace(existingRaw), 10, 64); parseErr == nil && existingMs > revokedAfterMs {
			revokedAfterMs = existingMs
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	now := a.now().UTC().Format(time.RFC3339Nano)
	query := upsertSQL(
		a.cfg.DBDriver,
		`INSERT INTO system_settings(`+col+`,value,updated_at) VALUES(?,?,?)`,
		`(`+col+`)`,
		`value=excluded.value, updated_at=excluded.updated_at`,
		`value=VALUES(value), updated_at=VALUES(updated_at)`,
	)
	if _, err := q.ExecContext(ctx, query, key, strconv.FormatInt(revokedAfterMs, 10), now); err != nil {
		return 0, err
	}
	return revokedAfterMs, nil
}

func (a *App) verifyGatewaySignature(r *http.Request, secrets ...string) (bool, error) {
	sig := strings.TrimSpace(r.Header.Get("X-Keaidang-Gateway-Signature"))
	if sig == "" {
		return false, nil
	}
	version := strings.TrimSpace(r.Header.Get("X-Keaidang-Gateway-Version"))
	if version != "1" {
		return false, errors.New("unsupported gateway version")
	}
	tsStr := strings.TrimSpace(r.Header.Get("X-Keaidang-Timestamp"))
	nonce := strings.TrimSpace(r.Header.Get("X-Keaidang-Nonce"))
	if tsStr == "" || nonce == "" {
		return false, errors.New("missing gateway timestamp or nonce")
	}
	tsUnix, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return false, errors.New("invalid gateway timestamp")
	}
	now := a.now().UTC()
	diff := now.Sub(time.Unix(tsUnix, 0).UTC())
	if diff < -gatewaySignatureWindow || diff > gatewaySignatureWindow {
		return false, errors.New("gateway timestamp expired")
	}

	var bodyBytes []byte
	if r.Body != nil {
		limited := io.LimitReader(r.Body, gatewayMaxSignedBodyBytes+1)
		bodyBytes, err = io.ReadAll(limited)
		if err != nil {
			return false, errors.New("failed to read request body")
		}
		if int64(len(bodyBytes)) > gatewayMaxSignedBodyBytes {
			return false, errors.New("request body too large")
		}
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	}
	bodySum := sha256.Sum256(bodyBytes)
	bodyHex := hex.EncodeToString(bodySum[:])

	actAs := normalizeEmail(r.Header.Get("X-Keaidang-Act-As"))
	actAsRole := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Keaidang-Act-As-Role")))

	matched := false
	for _, secret := range secrets {
		if strings.TrimSpace(secret) == "" {
			continue
		}
		expected := computeGatewaySignature(secret, r.Method, r.URL.Path, r.URL.RawQuery, bodyHex, tsStr, nonce, actAs, actAsRole)
		if hmac.Equal([]byte(strings.ToLower(sig)), []byte(expected)) {
			matched = true
			break
		}
	}
	if !matched {
		return false, errors.New("invalid gateway signature")
	}
	if !a.recordGatewayNonce(nonce, now) {
		return false, errors.New("replayed gateway nonce")
	}
	return true, nil
}

func (a *App) gatewayAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hasSigHeader := strings.TrimSpace(r.Header.Get("X-Keaidang-Gateway-Signature")) != ""
		if hasSigHeader {
			verified, err := a.verifyGatewaySignature(r, a.cfg.GatewaySecret)
			if err != nil || !verified {
				// RelaySyncSecret is strictly scoped to machine-only GET /api/internal/relay-map.
				if strings.TrimSpace(a.cfg.RelaySyncSecret) != "" &&
					r.Method == http.MethodGet &&
					r.URL.Path == "/api/internal/relay-map" &&
					strings.TrimSpace(r.Header.Get("X-Keaidang-Act-As")) == "" {
					verified, err = a.verifyGatewaySignature(r, a.cfg.RelaySyncSecret)
				}
			}
			if err != nil || !verified {
				respondError(w, http.StatusUnauthorized, "invalid gateway authentication")
				return
			}
			ctx := context.WithValue(r.Context(), gatewayVerifiedContextKey, true)
			if clientIP := strings.TrimSpace(r.Header.Get("X-Keaidang-Client-IP")); clientIP != "" {
				r.RemoteAddr = clientIP
			}
			if actAs := normalizeEmail(r.Header.Get("X-Keaidang-Act-As")); actAs != "" {
				ensure := strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Keaidang-Ensure-User")), "true")
				actAsRole := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Keaidang-Act-As-Role")))
				actAsName := strings.TrimSpace(r.Header.Get("X-Keaidang-Act-As-Name"))
				user, err := a.resolveGatewayUser(ctx, actAs, actAsName, actAsRole, ensure)
				if err != nil {
					if errors.Is(err, errGatewayRoleMismatch) {
						respondError(w, http.StatusForbidden, err.Error())
						return
					}
					if errors.Is(err, errNotFound) {
						respondError(w, http.StatusUnauthorized, "gateway user not found")
						return
					}
					respondError(w, http.StatusUnauthorized, err.Error())
					return
				}
				revokedAfter, err := a.gatewaySessionRevokedAfter(ctx, user.ID)
				if err != nil {
					respondError(w, http.StatusInternalServerError, "failed to verify session state")
					return
				}
				iatStr := strings.TrimSpace(r.Header.Get("X-Keaidang-Session-Iat"))
				if iatStr != "" {
					iatMs, parseErr := strconv.ParseInt(iatStr, 10, 64)
					if parseErr != nil || iatMs <= 0 {
						respondError(w, http.StatusUnauthorized, "invalid gateway session timestamp")
						return
					}
					if revokedAfter > 0 && iatMs < revokedAfter {
						respondError(w, http.StatusUnauthorized, "session revoked")
						return
					}
				} else if revokedAfter > 0 {
					respondError(w, http.StatusUnauthorized, "session revoked")
					return
				}
				ctx = context.WithValue(ctx, gatewayUserContextKey, user)
			}
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		if a.cfg.GatewayOnlyMode && !isGatewayOnlyExemptPath(r.URL.Path) &&
			(!isLoopbackRemoteAddr(r.RemoteAddr) || (a.cfg.TrustedProxyCount == 0 && hasProxyForwardingHeaders(r))) {
			respondError(w, http.StatusForbidden, "direct access disabled; use the Keaidang Mail gateway")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) requireGatewaySigned(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verified, _ := r.Context().Value(gatewayVerifiedContextKey).(bool)
		if !verified {
			respondError(w, http.StatusUnauthorized, "gateway signature required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireGatewayMachineOnly enforces that internal cluster endpoints are invoked
// strictly by a gateway machine-to-machine call (never carrying a user impersonation
// header). This provides defense-in-depth against any gateway routing bug forwarding
// end-user requests to /api/internal/*.
func (a *App) requireGatewayMachineOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verified, _ := r.Context().Value(gatewayVerifiedContextKey).(bool)
		if !verified {
			respondError(w, http.StatusUnauthorized, "gateway signature required")
			return
		}
		if strings.TrimSpace(r.Header.Get("X-Keaidang-Act-As")) != "" {
			respondError(w, http.StatusForbidden, "machine-only gateway endpoint")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) resolveGatewayUser(ctx context.Context, email, displayName, role string, ensure bool) (*User, error) {
	u, _, err := a.userByEmail(ctx, email)
	if err == nil {
		if u.Disabled {
			return nil, errors.New("account disabled")
		}
		if role != "" && role != "admin" && u.Role == "admin" {
			return nil, errGatewayRoleMismatch
		}
		return u, nil
	}
	if !errors.Is(err, errNotFound) || !ensure {
		return nil, err
	}
	return a.ensureShadowUser(ctx, email, displayName, role, false)
}

func (a *App) ensureShadowUser(ctx context.Context, email, displayName, role string, disabled bool) (*User, error) {
	email = normalizeEmail(email)
	if email == "" || !strings.Contains(email, "@") {
		return nil, errors.New("invalid user email")
	}
	if role != "admin" {
		role = "user"
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = strings.Split(email, "@")[0]
	}
	now := a.now().UTC().Format(time.RFC3339Nano)
	existing, _, err := a.userByEmail(ctx, email)
	if err == nil {
		if _, err := a.db.ExecContext(ctx,
			`UPDATE users SET display_name=?, role=?, disabled=?, updated_at=? WHERE id=?`,
			displayName, role, boolInt(disabled), now, existing.ID); err != nil {
			return nil, err
		}
		return a.userByID(ctx, existing.ID)
	}
	if !errors.Is(err, errNotFound) {
		return nil, err
	}
	lockedHash, err := bcrypt.GenerateFromPassword([]byte(randomToken()), bcrypt.MinCost)
	if err != nil {
		return nil, err
	}
	userID := newID("usr")
	if _, err := a.db.ExecContext(ctx,
		`INSERT INTO users(id,email,display_name,role,password_hash,disabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`,
		userID, email, displayName, role, string(lockedHash), boolInt(disabled), now, now); err != nil {
		// Handle concurrent insert gracefully
		if retryUser, _, retryErr := a.userByEmail(ctx, email); retryErr == nil {
			return retryUser, nil
		}
		return nil, err
	}
	return a.userByID(ctx, userID)
}
