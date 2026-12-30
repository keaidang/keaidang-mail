package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
)

func (a *App) presignSecret() string {
	if s := strings.TrimSpace(a.cfg.GatewayPresignSecret); s != "" {
		return s
	}
	return strings.TrimSpace(a.cfg.GatewaySecret)
}

func computePresignedAttachmentSig(secret, attachmentID, exp, uid, adminFlag string) string {
	canonical := strings.Join([]string{"GET", "att", attachmentID, exp, uid, adminFlag}, "\n")
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

func computePresignedSendSig(secret, mailboxID, kind, draftID, exp, uid string) string {
	canonical := strings.Join([]string{"POST", "send", mailboxID, kind, draftID, exp, uid}, "\n")
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

func (a *App) handlePresignedAttachment(w http.ResponseWriter, r *http.Request) {
	secret := a.presignSecret()
	if secret == "" {
		respondError(w, http.StatusServiceUnavailable, "presigned endpoint not configured")
		return
	}
	attID := chi.URLParam(r, "id")
	q := r.URL.Query()
	expStr := strings.TrimSpace(q.Get("exp"))
	uid := normalizeEmail(q.Get("uid"))
	adminFlag := strings.TrimSpace(q.Get("admin"))
	if adminFlag != "1" {
		adminFlag = "0"
	}
	sig := strings.ToLower(strings.TrimSpace(q.Get("sig")))
	if attID == "" || expStr == "" || uid == "" || sig == "" {
		respondError(w, http.StatusUnauthorized, "invalid presigned parameters")
		return
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || a.now().UTC().Unix() > expUnix {
		respondError(w, http.StatusUnauthorized, "presigned link expired")
		return
	}
	expected := computePresignedAttachmentSig(secret, attID, expStr, uid, adminFlag)
	if !hmac.Equal([]byte(sig), []byte(expected)) {
		respondError(w, http.StatusUnauthorized, "invalid presigned signature")
		return
	}
	user, _, err := a.userByEmail(r.Context(), uid)
	if err != nil || user.Disabled {
		respondError(w, http.StatusUnauthorized, "user unavailable")
		return
	}
	reqWithUser := r.WithContext(context.WithValue(r.Context(), userContextKey, user))
	if adminFlag == "1" {
		if user.Role != "admin" {
			respondError(w, http.StatusForbidden, "admin access required")
			return
		}
		if !userHasPermission(user, PermissionMessagesAttachment) {
			respondError(w, http.StatusForbidden, "permission denied")
			return
		}
		a.handleAdminAttachment(w, reqWithUser)
		return
	}
	if !userHasPermission(user, PermissionMailAttachments) {
		respondError(w, http.StatusForbidden, "permission denied")
		return
	}
	a.handleAttachment(w, reqWithUser)
}

func (a *App) handlePresignedSend(w http.ResponseWriter, r *http.Request) {
	secret := a.presignSecret()
	if secret == "" {
		respondError(w, http.StatusServiceUnavailable, "presigned endpoint not configured")
		return
	}
	q := r.URL.Query()
	expStr := strings.TrimSpace(q.Get("exp"))
	uid := normalizeEmail(q.Get("uid"))
	mbx := strings.TrimSpace(q.Get("mbx"))
	kind := strings.TrimSpace(q.Get("kind"))
	if kind == "" {
		kind = "send"
	}
	draftID := strings.TrimSpace(q.Get("draftId"))
	sig := strings.ToLower(strings.TrimSpace(q.Get("sig")))
	if expStr == "" || uid == "" || sig == "" {
		respondError(w, http.StatusUnauthorized, "invalid presigned parameters")
		return
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || a.now().UTC().Unix() > expUnix {
		respondError(w, http.StatusUnauthorized, "presigned upload ticket expired")
		return
	}
	expected := computePresignedSendSig(secret, mbx, kind, draftID, expStr, uid)
	if !hmac.Equal([]byte(sig), []byte(expected)) {
		respondError(w, http.StatusUnauthorized, "invalid presigned signature")
		return
	}
	user, _, err := a.userByEmail(r.Context(), uid)
	if err != nil || user.Disabled {
		respondError(w, http.StatusUnauthorized, "user unavailable")
		return
	}
	if mbx != "" || draftID != "" {
		if r.Body == nil {
			respondError(w, http.StatusForbidden, "presigned mailbox mismatch")
			return
		}
		rawBody, readErr := io.ReadAll(io.LimitReader(r.Body, gatewayMaxSignedBodyBytes+1))
		if readErr != nil {
			respondError(w, http.StatusBadRequest, "failed to read request body")
			return
		}
		if int64(len(rawBody)) > gatewayMaxSignedBodyBytes {
			respondError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(rawBody))
		var meta struct {
			MailboxID string `json:"mailboxId"`
			DraftID   string `json:"draftId"`
		}
		if err := json.Unmarshal(rawBody, &meta); err != nil {
			respondError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		if mbx != "" && strings.TrimSpace(meta.MailboxID) != mbx {
			respondError(w, http.StatusForbidden, "presigned mailbox mismatch")
			return
		}
		if kind == "schedule_send" && draftID != "" && strings.TrimSpace(meta.DraftID) != draftID {
			respondError(w, http.StatusForbidden, "presigned draft mismatch")
			return
		}
	}
	ctx := context.WithValue(r.Context(), userContextKey, user)
	if draftID != "" {
		if rctx := chi.RouteContext(ctx); rctx != nil {
			rctx.URLParams.Add("id", draftID)
		}
	}
	reqWithUser := r.WithContext(ctx)
	switch kind {
	case "send":
		if !userHasPermission(user, PermissionMailSend) {
			respondError(w, http.StatusForbidden, "permission denied")
			return
		}
		a.handleMailSend(w, reqWithUser)
	case "draft", "draft_update":
		if !userHasPermission(user, PermissionMailDrafts) {
			respondError(w, http.StatusForbidden, "permission denied")
			return
		}
		a.handleSaveDraft(w, reqWithUser)
	case "schedule_send":
		if !userHasPermission(user, PermissionMailSchedule) || !userHasPermission(user, PermissionMailSend) {
			respondError(w, http.StatusForbidden, "permission denied")
			return
		}
		a.handleScheduleSend(w, reqWithUser)
	default:
		respondError(w, http.StatusBadRequest, "unsupported presigned kind")
	}
}
