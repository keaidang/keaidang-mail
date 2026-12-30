package app

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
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
