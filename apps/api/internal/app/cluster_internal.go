package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func (a *App) handleInternalNodeInfo(w http.ResponseWriter, r *http.Request) {
	cfg := a.config()
	var domainCount, mailboxCount, userCount int
	_ = a.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM domains WHERE status='active'`).Scan(&domainCount)
	_ = a.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM mailboxes WHERE status='active'`).Scan(&mailboxCount)
	_ = a.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM users WHERE disabled=0`).Scan(&userCount)

	nodeName := strings.TrimSpace(cfg.NodeName)
	if nodeName == "" {
		nodeName = cfg.NodeID
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"nodeId":       cfg.NodeID,
		"nodeName":     nodeName,
		"nodeRegion":   cfg.NodeRegion,
		"hostname":     cfg.PublicHostname,
		"domainCount":  domainCount,
		"mailboxCount": mailboxCount,
		"userCount":    userCount,
		"backup": map[string]any{
			"lastSnapshotAt": nil,
			"status":         "unconfigured",
		},
	})
}

func (a *App) handleInternalSyncCursor(w http.ResponseWriter, r *http.Request) {
	user, _ := r.Context().Value(gatewayUserContextKey).(*User)
	if user == nil {
		user = currentUser(r)
	}
	if user == nil {
		respondError(w, http.StatusUnauthorized, "authenticated gateway user required")
		return
	}
	var latestAt string
	var totalCount int64
	var unreadCount int64
	_ = a.db.QueryRowContext(r.Context(), `
		SELECT COALESCE(MAX(m.created_at), ''), COUNT(*), COALESCE(SUM(CASE WHEN m.is_read=0 THEN 1 ELSE 0 END), 0)
		FROM messages m
		JOIN mailboxes mb ON mb.id = m.mailbox_id
		WHERE mb.user_id = ?`, user.ID).Scan(&latestAt, &totalCount, &unreadCount)
	version := fmt.Sprintf("%s:%d:%d", latestAt, totalCount, unreadCount)
	respondJSON(w, http.StatusOK, map[string]any{
		"nodeId":          a.config().NodeID,
		"version":         version,
		"latestMessageAt": latestAt,
		"totalCount":      totalCount,
		"unreadCount":     unreadCount,
	})
}

func (a *App) handleInternalUserSync(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email       string `json:"email"`
		DisplayName string `json:"displayName"`
		Role        string `json:"role"`
		Disabled    bool   `json:"disabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, err)
		return
	}
	user, err := a.ensureShadowUser(r.Context(), req.Email, req.DisplayName, req.Role, req.Disabled)
	if err != nil {
		if errors.Is(err, errGatewayRoleMismatch) || errors.Is(err, errProtectedDefaultAdminSync) {
			respondError(w, http.StatusForbidden, err.Error())
			return
		}
		badRequest(w, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"user": user})
}

func (a *App) handleInternalRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email          string `json:"email"`
		RevokedAfterMs int64  `json:"revokedAfterMs"`
	}
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, err)
		return
	}
	email := normalizeEmail(req.Email)
	if email == "" || !strings.Contains(email, "@") {
		badRequest(w, fmt.Errorf("invalid email"))
		return
	}
	user, _, err := a.userByEmail(r.Context(), email)
	if err != nil {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "found": false})
		return
	}
	revokedAfterMs, err := a.recordGatewaySessionRevokedAfter(r.Context(), a.db, user.ID, req.RevokedAfterMs)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to revoke sessions")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"found":          true,
		"revokedAfterMs": revokedAfterMs,
	})
}

func (a *App) handleInternalRelayMap(w http.ResponseWriter, r *http.Request) {
	cfg := a.config()
	rows, err := a.db.QueryContext(r.Context(), `SELECT name FROM domains WHERE status='active' ORDER BY name ASC`)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to load domains")
		return
	}
	defer rows.Close()
	domains := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil && strings.TrimSpace(name) != "" {
			domains = append(domains, strings.ToLower(strings.TrimSpace(name)))
		}
	}

	var catchAllVal string
	keyCol := keyColumnSQL(cfg.DBDriver)
	_ = a.db.QueryRowContext(r.Context(), `SELECT value FROM system_settings WHERE `+keyCol+`='catchAllEnabled'`).Scan(&catchAllVal)
	catchAllEnabled := strings.EqualFold(strings.TrimSpace(catchAllVal), "true") || (catchAllVal == "" && cfg.CatchAllEnabled)

	recipients := []string{}
	if !catchAllEnabled {
		mRows, err := a.db.QueryContext(r.Context(), `SELECT address FROM mailboxes WHERE status='active' ORDER BY address ASC`)
		if err == nil {
			defer mRows.Close()
			for mRows.Next() {
				var addr string
				if err := mRows.Scan(&addr); err == nil && addr != "" {
					recipients = append(recipients, strings.ToLower(addr))
				}
			}
		}
		aRows, err := a.db.QueryContext(r.Context(), `SELECT source_address FROM aliases WHERE active=1 ORDER BY source_address ASC`)
		if err == nil {
			defer aRows.Close()
			for aRows.Next() {
				var addr string
				if err := aRows.Scan(&addr); err == nil && addr != "" {
					recipients = append(recipients, strings.ToLower(addr))
				}
			}
		}
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"nodeId":          cfg.NodeID,
		"hostname":        cfg.PublicHostname,
		"domains":         domains,
		"catchAllEnabled": catchAllEnabled,
		"recipients":      recipients,
	})
}

// handleInternalBackupSnapshot is the reserved hot-snapshot hook for a future
// external backup node. It creates a transactionally consistent SQLite snapshot
// via VACUUM INTO without implementing a backup scheduler here.
func (a *App) handleInternalBackupSnapshot(w http.ResponseWriter, r *http.Request) {
	cfg := a.config()
	if cfg.DBDriver != databaseDriverSQLite {
		respondError(w, http.StatusNotImplemented, "hot sqlite snapshot only supported on sqlite driver")
		return
	}
	a.backupSnapshotMu.Lock()
	defer a.backupSnapshotMu.Unlock()

	snapDir := filepath.Join(cfg.DataDir, "snapshots")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to create snapshot dir")
		return
	}
	suffixBuf := make([]byte, 4)
	if _, err := rand.Read(suffixBuf); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to generate snapshot id")
		return
	}
	nodeID := safeMaildirName(cfg.NodeID)
	if nodeID == "" {
		nodeID = "local"
	}
	now := a.now().UTC()
	filename := fmt.Sprintf("keaidang-%s-%s-%s.db", nodeID, now.Format("20060102T150405Z"), hex.EncodeToString(suffixBuf))
	targetPath := filepath.Join(snapDir, filename)
	if _, err := a.db.ExecContext(r.Context(), `VACUUM INTO ?`, targetPath); err != nil {
		_ = os.Remove(targetPath)
		respondError(w, http.StatusInternalServerError, "sqlite vacuum snapshot failed")
		return
	}
	if err := os.Chmod(targetPath, 0o600); err != nil {
		_ = os.Remove(targetPath)
		respondError(w, http.StatusInternalServerError, "failed to secure snapshot permissions")
		return
	}
	f, err := os.Open(targetPath)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to inspect snapshot")
		return
	}
	defer f.Close()
	hasher := sha256.New()
	sizeBytes, err := io.Copy(hasher, f)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to hash snapshot")
		return
	}
	respondJSON(w, http.StatusCreated, map[string]any{
		"nodeId":    cfg.NodeID,
		"filename":  filename,
		"sizeBytes": sizeBytes,
		"sha256":    hex.EncodeToString(hasher.Sum(nil)),
		"createdAt": now.Format(time.RFC3339),
	})
}

type registrationAvailabilityResult struct {
	DomainID  string
	LocalPart string
	Address   string
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (a *App) validateExternalMailboxAvailability(ctx context.Context, q queryRower, domainID, localPart, email string) (*registrationAvailabilityResult, int, string) {
	cfg := a.config()
	domainID = strings.TrimSpace(domainID)
	if domainID == "" {
		return nil, http.StatusBadRequest, "所选域名不可用，请选择其他域名"
	}
	var domainName, domainStatus string
	if err := q.QueryRowContext(ctx, `SELECT name, status FROM domains WHERE id=?`, domainID).Scan(&domainName, &domainStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, http.StatusBadRequest, "所选域名不可用，请选择其他域名"
		}
		return nil, http.StatusInternalServerError, "无法校验域名状态"
	}
	if domainStatus != "active" {
		return nil, http.StatusBadRequest, "所选域名不可用，请选择其他域名"
	}
	cleaned, err := requireCleanLocalPart(localPart)
	if err != nil {
		return nil, http.StatusBadRequest, err.Error()
	}
	for _, reserved := range parseReservedPrefixes(cfg.ReservedMailboxPrefixes) {
		if cleaned == reserved {
			return nil, http.StatusForbidden, "该前缀已被保留，请使用其他前缀"
		}
	}
	address := cleaned + "@" + strings.ToLower(strings.TrimSpace(domainName))
	if normalized := normalizeEmail(email); normalized != "" && normalized != address {
		return nil, http.StatusBadRequest, "邮箱地址与所选域名或前缀不匹配"
	}
	var exists int
	if err := q.QueryRowContext(ctx, `SELECT 1 FROM users WHERE email=?`, address).Scan(&exists); err == nil {
		return nil, http.StatusConflict, "该邮箱已被注册"
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, http.StatusInternalServerError, "无法校验邮箱可用性"
	}
	if err := q.QueryRowContext(ctx, `SELECT 1 FROM mailboxes WHERE address=?`, address).Scan(&exists); err == nil {
		return nil, http.StatusConflict, "该邮箱前缀已被使用，请换一个前缀"
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, http.StatusInternalServerError, "无法校验邮箱可用性"
	}
	if err := q.QueryRowContext(ctx, `SELECT 1 FROM aliases WHERE source=?`, address).Scan(&exists); err == nil {
		return nil, http.StatusConflict, "该邮箱前缀已被别名占用，请换一个前缀"
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, http.StatusInternalServerError, "无法校验邮箱可用性"
	}
	return &registrationAvailabilityResult{
		DomainID:  domainID,
		LocalPart: cleaned,
		Address:   address,
	}, http.StatusOK, ""
}

func (a *App) handleInternalRegistrationInviteVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		InviteCode string `json:"inviteCode"`
	}
	if err := decodeJSONWithLimit(r, &req, 4<<10); err != nil {
		badRequest(w, err)
		return
	}
	// Always validate against registration_invites directly so secondary domains
	// stay hidden unless a valid, unexhausted invite code is presented.
	if err := a.validateRegistrationInvite(r.Context(), req.InviteCode); err != nil {
		if errors.Is(err, errRegistrationInviteInvalid) {
			respondError(w, http.StatusForbidden, "邀请码无效或可用次数已耗尽")
		} else {
			respondError(w, http.StatusInternalServerError, "验证失败，请稍后重试")
		}
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"valid": true})
}

func (a *App) handleInternalRegistrationDomains(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), `SELECT id, name FROM domains WHERE status='active' ORDER BY name ASC`)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to load domains")
		return
	}
	defer rows.Close()
	domains := []PublicDomain{}
	for rows.Next() {
		var d PublicDomain
		if err := rows.Scan(&d.ID, &d.Name); err == nil && strings.TrimSpace(d.Name) != "" {
			domains = append(domains, d)
		}
	}
	if err := rows.Err(); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to load domains")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"domains": domains})
}

func (a *App) handleInternalRegistrationCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email     string `json:"email"`
		DomainID  string `json:"domainId"`
		LocalPart string `json:"localPart"`
	}
	if err := decodeJSONWithLimit(r, &req, 4<<10); err != nil {
		badRequest(w, err)
		return
	}
	checked, status, msg := a.validateExternalMailboxAvailability(r.Context(), a.db, req.DomainID, req.LocalPart, req.Email)
	if status != http.StatusOK {
		respondError(w, status, msg)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"domainId":  checked.DomainID,
		"localPart": checked.LocalPart,
		"address":   checked.Address,
	})
}

func (a *App) handleInternalRegistrationProvisionMailbox(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email       string `json:"email"`
		DisplayName string `json:"displayName"`
		DomainID    string `json:"domainId"`
		LocalPart   string `json:"localPart"`
		Password    string `json:"password"`
		QuotaMB     int    `json:"quotaMb"`
	}
	if err := decodeJSONWithLimit(r, &req, 8<<10); err != nil {
		badRequest(w, err)
		return
	}
	if err := validatePasswordLength(req.Password); err != nil {
		badRequest(w, err)
		return
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if len([]rune(displayName)) > 80 {
		badRequest(w, errors.New("显示名称不能超过 80 个字符"))
		return
	}
	quotaMB := req.QuotaMB
	if quotaMB <= 0 {
		quotaMB = 1024
	}
	if quotaMB > 10240 {
		quotaMB = 10240
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to start transaction")
		return
	}
	defer tx.Rollback()

	checked, status, msg := a.validateExternalMailboxAvailability(r.Context(), tx, req.DomainID, req.LocalPart, req.Email)
	if status != http.StatusOK {
		respondError(w, status, msg)
		return
	}
	if displayName == "" {
		displayName = checked.LocalPart
	}
	now := a.now().UTC().Format(time.RFC3339Nano)
	userID := newID("usr")
	if _, err := tx.ExecContext(r.Context(), `INSERT INTO users(id,email,display_name,role,password_hash,disabled,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?)`, userID, checked.Address, displayName, "user", string(passwordHash), 0, now, now); err != nil {
		if isUniqueViolation(err) {
			respondError(w, http.StatusConflict, "该邮箱已被注册")
			return
		}
		respondError(w, http.StatusInternalServerError, "failed to create user")
		return
	}
	mailboxID, err := a.createMailboxWithPasswordHashTx(r.Context(), tx, userID, checked.DomainID, checked.LocalPart, displayName, string(passwordHash), quotaMB, "active", nil)
	if err != nil {
		switch {
		case errors.Is(err, errInactiveDomain):
			respondError(w, http.StatusBadRequest, "所选域名不可用，请选择其他域名")
		case isUniqueViolation(err):
			respondError(w, http.StatusConflict, "该邮箱前缀已被使用，请换一个前缀")
		default:
			respondError(w, http.StatusInternalServerError, "failed to provision mailbox")
		}
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to commit provisioned mailbox")
		return
	}
	respondJSON(w, http.StatusCreated, map[string]any{
		"ok":        true,
		"userId":    userID,
		"mailboxId": mailboxID,
		"address":   checked.Address,
	})
}
