package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type SystemSettings struct {
	PublicHostname                     string   `json:"publicHostname"`
	PublicBaseURL                      string   `json:"publicBaseUrl"`
	SiteTitle                          string   `json:"siteTitle"`
	SMTPHost                           string   `json:"smtpHost"`
	SMTPPort                           string   `json:"smtpPort"`
	SMTPUsername                       string   `json:"smtpUsername"`
	SMTPPasswordSet                    bool     `json:"smtpPasswordSet"`
	SMTPRequireTLS                     bool     `json:"smtpRequireTls"`
	MaildirRoot                        string   `json:"maildirRoot"`
	MaildirScanSeconds                 int      `json:"maildirScanSeconds"`
	SessionTTLHours                    int      `json:"sessionTtlHours"`
	AllowInsecureHTTP                  bool     `json:"allowInsecureHttp"`
	OpenRegistration                   bool     `json:"openRegistration"`
	InviteRegistrationEnabled          bool     `json:"inviteRegistrationEnabled"`
	TwoFactorEnabled                   bool     `json:"twoFactorEnabled"`
	TurnstileEnabled                   bool     `json:"turnstileEnabled"`
	TurnstileSiteKey                   string   `json:"turnstileSiteKey"`
	TurnstileSecretSet                 bool     `json:"turnstileSecretSet"`
	LinuxDoSSOEnabled                  bool     `json:"linuxDoSSOEnabled"`
	LinuxDoRegistrationEnabled         bool     `json:"linuxDoRegistrationEnabled"`
	LinuxDoClientID                    string   `json:"linuxDoClientId"`
	LinuxDoClientSecretSet             bool     `json:"linuxDoClientSecretSet"`
	LinuxDoCallbackURL                 string   `json:"linuxDoCallbackUrl"`
	LinuxDoRegistrationGroupIDs        []string `json:"linuxDoRegistrationGroupIds"`
	CatchAllEnabled                    bool     `json:"catchAllEnabled"`
	MailAutoRefresh                    bool     `json:"mailAutoRefresh"`
	MailRefreshSeconds                 int      `json:"mailRefreshSeconds"`
	UserMailboxApplyEnabled            bool     `json:"userMailboxApplyEnabled"`
	UserMailboxDomainIDs               []string `json:"userMailboxDomainIds"`
	ReservedMailboxPrefixes            string   `json:"reservedMailboxPrefixes"`
	ExternalIMAPEnabled                bool     `json:"externalImapEnabled"`
	ExternalIMAPSecretSet              bool     `json:"externalImapSecretSet"`
	ExternalIMAPSyncSeconds            int      `json:"externalImapSyncSeconds"`
	ExternalIMAPAllowPrivateHosts      bool     `json:"externalImapAllowPrivateHosts"`
	ExternalIMAPGmailClientID          string   `json:"externalImapGmailClientId"`
	ExternalIMAPGmailClientSecretSet   bool     `json:"externalImapGmailClientSecretSet"`
	ExternalIMAPOutlookClientID        string   `json:"externalImapOutlookClientId"`
	ExternalIMAPOutlookClientSecretSet bool     `json:"externalImapOutlookClientSecretSet"`
}

type systemSettingsUpdate struct {
	PublicHostname                  string   `json:"publicHostname"`
	PublicBaseURL                   string   `json:"publicBaseUrl"`
	SiteTitle                       string   `json:"siteTitle"`
	SMTPHost                        string   `json:"smtpHost"`
	SMTPPort                        string   `json:"smtpPort"`
	SMTPUsername                    string   `json:"smtpUsername"`
	SMTPPassword                    string   `json:"smtpPassword"`
	SMTPRequireTLS                  bool     `json:"smtpRequireTls"`
	MaildirRoot                     string   `json:"maildirRoot"`
	MaildirScanSeconds              int      `json:"maildirScanSeconds"`
	SessionTTLHours                 int      `json:"sessionTtlHours"`
	AllowInsecureHTTP               bool     `json:"allowInsecureHttp"`
	OpenRegistration                bool     `json:"openRegistration"`
	InviteRegistrationEnabled       bool     `json:"inviteRegistrationEnabled"`
	TwoFactorEnabled                bool     `json:"twoFactorEnabled"`
	TurnstileEnabled                bool     `json:"turnstileEnabled"`
	TurnstileSiteKey                string   `json:"turnstileSiteKey"`
	TurnstileSecretKey              string   `json:"turnstileSecretKey"`
	LinuxDoSSOEnabled               bool     `json:"linuxDoSSOEnabled"`
	LinuxDoRegistrationEnabled      bool     `json:"linuxDoRegistrationEnabled"`
	LinuxDoClientID                 string   `json:"linuxDoClientId"`
	LinuxDoClientSecret             string   `json:"linuxDoClientSecret"`
	LinuxDoRegistrationGroupIDs     []string `json:"linuxDoRegistrationGroupIds"`
	CatchAllEnabled                 bool     `json:"catchAllEnabled"`
	MailAutoRefresh                 bool     `json:"mailAutoRefresh"`
	MailRefreshSeconds              int      `json:"mailRefreshSeconds"`
	UserMailboxApplyEnabled         bool     `json:"userMailboxApplyEnabled"`
	UserMailboxDomainIDs            []string `json:"userMailboxDomainIds"`
	ReservedMailboxPrefixes         string   `json:"reservedMailboxPrefixes"`
	ExternalIMAPEnabled             bool     `json:"externalImapEnabled"`
	ExternalIMAPSecretKey           string   `json:"externalImapSecretKey"`
	ExternalIMAPSyncSeconds         int      `json:"externalImapSyncSeconds"`
	ExternalIMAPAllowPrivateHosts   bool     `json:"externalImapAllowPrivateHosts"`
	ExternalIMAPGmailClientID       string   `json:"externalImapGmailClientId"`
	ExternalIMAPGmailClientSecret   string   `json:"externalImapGmailClientSecret"`
	ExternalIMAPOutlookClientID     string   `json:"externalImapOutlookClientId"`
	ExternalIMAPOutlookClientSecret string   `json:"externalImapOutlookClientSecret"`
}

type PublicSettings struct {
	OpenRegistration           bool           `json:"openRegistration"`
	InviteRegistrationEnabled  bool           `json:"inviteRegistrationEnabled"`
	TurnstileEnabled           bool           `json:"turnstileEnabled"`
	TurnstileSiteKey           string         `json:"turnstileSiteKey"`
	PublicHostname             string         `json:"publicHostname"`
	SiteTitle                  string         `json:"siteTitle"`
	MailAutoRefresh            bool           `json:"mailAutoRefresh"`
	MailRefreshMs              int            `json:"mailRefreshMs"`
	ExternalIMAPEnabled        bool           `json:"externalImapEnabled"`
	LinuxDoSSOEnabled          bool           `json:"linuxDoSSOEnabled"`
	LinuxDoRegistrationEnabled bool           `json:"linuxDoRegistrationEnabled"`
	MailboxDomains             []PublicDomain `json:"mailboxDomains,omitempty"`
}

type PublicDomain struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type smtpTestRequest struct {
	To string `json:"to"`
}

func (a *App) handleGetSystemSettings(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, a.systemSettingsSnapshot())
}

func (a *App) handlePublicSettings(w http.ResponseWriter, r *http.Request) {
	cfg := a.config()
	enabled := cfg.TurnstileEnabled && strings.TrimSpace(cfg.TurnstileSiteKey) != "" && strings.TrimSpace(cfg.TurnstileSecretKey) != ""
	refreshSeconds := cfg.MailRefreshSeconds
	if refreshSeconds <= 0 {
		refreshSeconds = 30
	}
	linuxDoEnabled := a.linuxDoEnabled()
	settings := PublicSettings{OpenRegistration: cfg.OpenRegistration, InviteRegistrationEnabled: cfg.InviteRegistrationEnabled, TurnstileEnabled: enabled, TurnstileSiteKey: cfg.TurnstileSiteKey, PublicHostname: cfg.PublicHostname, SiteTitle: cfg.SiteTitle, MailAutoRefresh: cfg.MailAutoRefresh, MailRefreshMs: refreshSeconds * 1000, ExternalIMAPEnabled: cfg.ExternalIMAPEnabled, LinuxDoSSOEnabled: linuxDoEnabled, LinuxDoRegistrationEnabled: linuxDoEnabled && cfg.LinuxDoRegistrationEnabled}

	// Include available domains for mailbox creation during registration
	if cfg.OpenRegistration || cfg.InviteRegistrationEnabled || (linuxDoEnabled && cfg.LinuxDoRegistrationEnabled) {
		rows, err := a.db.QueryContext(r.Context(), `SELECT id, name FROM domains WHERE status='active' ORDER BY name`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var d PublicDomain
				if err := rows.Scan(&d.ID, &d.Name); err != nil {
					continue
				}
				settings.MailboxDomains = append(settings.MailboxDomains, d)
			}
		}
	}

	respondJSON(w, http.StatusOK, settings)
}

func (a *App) handleUpdateSystemSettings(w http.ResponseWriter, r *http.Request) {
	var req systemSettingsUpdate
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, err)
		return
	}
	currentCfg := a.config()
	next := currentCfg
	next.PublicHostname = normalizeHostname(req.PublicHostname)
	if next.PublicHostname == "" {
		badRequest(w, errors.New("publicHostname is required"))
		return
	}
	next.PublicBaseURL = strings.TrimSpace(req.PublicBaseURL)
	next.SiteTitle = strings.TrimSpace(req.SiteTitle)
	if next.SiteTitle == "" {
		next.SiteTitle = "Keaidang Mail"
	}
	if len([]rune(next.SiteTitle)) > 80 {
		badRequest(w, errors.New("siteTitle must be 80 characters or fewer"))
		return
	}
	next.SMTPHost = strings.TrimSpace(req.SMTPHost)
	next.SMTPPort = strings.TrimSpace(req.SMTPPort)
	if next.SMTPPort == "" {
		next.SMTPPort = "25"
	}
	smtpPortNum, err := strconv.Atoi(next.SMTPPort)
	if err != nil || smtpPortNum < 1 || smtpPortNum > 65535 {
		badRequest(w, errors.New("smtpPort must be between 1 and 65535"))
		return
	}
	next.SMTPUsername = strings.TrimSpace(req.SMTPUsername)
	if strings.TrimSpace(req.SMTPPassword) != "" {
		next.SMTPPassword = req.SMTPPassword
	}
	next.SMTPRequireTLS = req.SMTPRequireTLS
	next.MaildirRoot = strings.TrimSpace(req.MaildirRoot)
	if req.MaildirScanSeconds <= 0 {
		req.MaildirScanSeconds = defaultMaildirScanSeconds
	}
	next.MaildirScanSeconds = req.MaildirScanSeconds
	if req.SessionTTLHours == 0 {
		req.SessionTTLHours = 24 * 7
	}
	if req.SessionTTLHours < 1 || req.SessionTTLHours > 720 {
		badRequest(w, errors.New("sessionTtlHours must be between 1 and 720"))
		return
	}
	next.SessionTTLHours = req.SessionTTLHours
	next.AllowInsecureHTTP = req.AllowInsecureHTTP
	next.OpenRegistration = req.OpenRegistration
	next.InviteRegistrationEnabled = req.InviteRegistrationEnabled
	next.TwoFactorEnabled = req.TwoFactorEnabled
	next.TurnstileEnabled = req.TurnstileEnabled
	next.TurnstileSiteKey = strings.TrimSpace(req.TurnstileSiteKey)
	if strings.TrimSpace(req.TurnstileSecretKey) != "" {
		next.TurnstileSecretKey = strings.TrimSpace(req.TurnstileSecretKey)
	}
	if next.TurnstileEnabled && (next.TurnstileSiteKey == "" || next.TurnstileSecretKey == "") {
		badRequest(w, errors.New("turnstile keys are required when enabled"))
		return
	}
	next.LinuxDoSSOEnabled = req.LinuxDoSSOEnabled
	next.LinuxDoRegistrationEnabled = req.LinuxDoRegistrationEnabled
	next.LinuxDoClientID = strings.TrimSpace(req.LinuxDoClientID)
	if strings.TrimSpace(req.LinuxDoClientSecret) != "" {
		next.LinuxDoClientSecret = strings.TrimSpace(req.LinuxDoClientSecret)
	}
	// Assigning a permission group is an authorization decision, not a settings
	// tweak: Linux.do sign-ups join this group through writeUserPermissionGroups,
	// which by design skips the actor-based grant checks. Left on
	// admin.settings.update, a settings operator could point it at a group holding
	// permissions they lack and then register a Linux.do account into it. The same
	// reasoning already restricts invite codes to super administrators.
	requestedLinuxDoGroups := strings.Join(cleanIDList(req.LinuxDoRegistrationGroupIDs), ",")
	if requestedLinuxDoGroups != next.LinuxDoRegistrationGroupIDs {
		actor := currentUser(r)
		if actor == nil || actor.Role != "admin" {
			respondError(w, http.StatusForbidden, "只有超级管理员可以修改 Linux.do 注册用户组")
			return
		}
		if err := a.validateAssignableGroupIDsTx(r.Context(), nil, cleanIDList(req.LinuxDoRegistrationGroupIDs)); err != nil {
			badRequest(w, err)
			return
		}
		next.LinuxDoRegistrationGroupIDs = requestedLinuxDoGroups
	}
	if err := validateLinuxDoSettings(next); err != nil {
		badRequest(w, err)
		return
	}
	next.CatchAllEnabled = req.CatchAllEnabled
	next.MailAutoRefresh = req.MailAutoRefresh
	if req.MailRefreshSeconds <= 0 {
		req.MailRefreshSeconds = 30
	}
	next.MailRefreshSeconds = req.MailRefreshSeconds
	next.UserMailboxApplyEnabled = req.UserMailboxApplyEnabled
	next.UserMailboxDomainIDs = strings.Join(cleanIDList(req.UserMailboxDomainIDs), ",")
	next.ReservedMailboxPrefixes = strings.Join(parseReservedPrefixes(req.ReservedMailboxPrefixes), ",")
	next.ExternalIMAPEnabled = req.ExternalIMAPEnabled
	if strings.TrimSpace(req.ExternalIMAPSecretKey) != "" {
		next.ExternalIMAPSecretKey = strings.TrimSpace(req.ExternalIMAPSecretKey)
	}
	if req.ExternalIMAPSyncSeconds <= 0 {
		req.ExternalIMAPSyncSeconds = 300
	}
	next.ExternalIMAPSyncSeconds = req.ExternalIMAPSyncSeconds
	next.ExternalIMAPAllowPrivateHosts = req.ExternalIMAPAllowPrivateHosts
	next.ExternalIMAPGmailClientID = strings.TrimSpace(req.ExternalIMAPGmailClientID)
	if strings.TrimSpace(req.ExternalIMAPGmailClientSecret) != "" {
		next.ExternalIMAPGmailClientSecret = strings.TrimSpace(req.ExternalIMAPGmailClientSecret)
	}
	next.ExternalIMAPOutlookClientID = strings.TrimSpace(req.ExternalIMAPOutlookClientID)
	if strings.TrimSpace(req.ExternalIMAPOutlookClientSecret) != "" {
		next.ExternalIMAPOutlookClientSecret = strings.TrimSpace(req.ExternalIMAPOutlookClientSecret)
	}
	if next.ExternalIMAPEnabled && strings.TrimSpace(next.ExternalIMAPSecretKey) == "" {
		badRequest(w, errors.New("外部 IMAP 加密密钥未设置"))
		return
	}
	currentSMTPPort := strings.TrimSpace(currentCfg.SMTPPort)
	if currentSMTPPort == "" {
		currentSMTPPort = "25"
	}
	currentSessionTTL := currentCfg.SessionTTLHours
	if currentSessionTTL == 0 {
		currentSessionTTL = 24 * 7
	}
	securityFieldChanged := next.ExternalIMAPAllowPrivateHosts != currentCfg.ExternalIMAPAllowPrivateHosts ||
		next.PublicBaseURL != strings.TrimSpace(currentCfg.PublicBaseURL) ||
		next.AllowInsecureHTTP != currentCfg.AllowInsecureHTTP ||
		next.MaildirRoot != strings.TrimSpace(currentCfg.MaildirRoot) ||
		next.SMTPHost != strings.TrimSpace(currentCfg.SMTPHost) ||
		next.SMTPPort != currentSMTPPort ||
		next.SMTPRequireTLS != currentCfg.SMTPRequireTLS ||
		next.SMTPUsername != strings.TrimSpace(currentCfg.SMTPUsername) ||
		strings.TrimSpace(req.SMTPPassword) != "" ||
		next.TwoFactorEnabled != currentCfg.TwoFactorEnabled ||
		next.SessionTTLHours != currentSessionTTL ||
		next.OpenRegistration != currentCfg.OpenRegistration ||
		next.InviteRegistrationEnabled != currentCfg.InviteRegistrationEnabled ||
		next.TurnstileEnabled != currentCfg.TurnstileEnabled ||
		next.TurnstileSiteKey != strings.TrimSpace(currentCfg.TurnstileSiteKey) ||
		strings.TrimSpace(req.TurnstileSecretKey) != "" ||
		next.LinuxDoSSOEnabled != currentCfg.LinuxDoSSOEnabled ||
		next.LinuxDoRegistrationEnabled != currentCfg.LinuxDoRegistrationEnabled ||
		next.LinuxDoClientID != strings.TrimSpace(currentCfg.LinuxDoClientID) ||
		strings.TrimSpace(req.LinuxDoClientSecret) != "" ||
		next.ExternalIMAPEnabled != currentCfg.ExternalIMAPEnabled ||
		strings.TrimSpace(req.ExternalIMAPSecretKey) != "" ||
		next.ExternalIMAPGmailClientID != strings.TrimSpace(currentCfg.ExternalIMAPGmailClientID) ||
		strings.TrimSpace(req.ExternalIMAPGmailClientSecret) != "" ||
		next.ExternalIMAPOutlookClientID != strings.TrimSpace(currentCfg.ExternalIMAPOutlookClientID) ||
		strings.TrimSpace(req.ExternalIMAPOutlookClientSecret) != ""
	if securityFieldChanged {
		actor := currentUser(r)
		if actor == nil || actor.Role != "admin" {
			respondError(w, http.StatusForbidden, "只有超级管理员可以修改安全相关系统设置")
			return
		}
	}
	if err := validatePublicBaseURLSetting(next.PublicBaseURL, next.AllowInsecureHTTP); err != nil {
		badRequest(w, err)
		return
	}
	if err := validateSMTPHostSetting(next.SMTPHost); err != nil {
		badRequest(w, err)
		return
	}
	if err := validateMaildirRootSetting(next.MaildirRoot); err != nil {
		badRequest(w, err)
		return
	}

	if err := a.saveSystemSettings(r.Context(), next); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to save settings")
		return
	}
	a.setConfig(next)
	respondJSON(w, http.StatusOK, a.systemSettingsSnapshot())
}

func validatePublicBaseURLSetting(raw string, allowInsecureHTTP bool) error {
	if raw == "" {
		return nil
	}
	if strings.ContainsAny(raw, " \t\r\n\\") {
		return errors.New("publicBaseUrl contains invalid characters")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return errors.New("publicBaseUrl must be a valid http or https URL without credentials")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return errors.New("publicBaseUrl must use http or https scheme")
	}
	if scheme != "https" && !allowInsecureHTTP {
		return errors.New("publicBaseUrl must use https unless allowInsecureHttp is enabled")
	}
	if hasDotDotSegment(u.Path) {
		return errors.New("publicBaseUrl path must not contain traversal segments")
	}
	return nil
}

func validateSMTPHostSetting(host string) error {
	if host == "" {
		return nil
	}
	if len(host) > 253 || strings.ContainsAny(host, " \t\r\n/:\\@") {
		return errors.New("smtpHost must be a valid hostname or IP address")
	}
	trimmed := strings.Trim(host, "[]")
	if net.ParseIP(trimmed) != nil {
		return nil
	}
	if strings.HasSuffix(host, ".") {
		host = strings.TrimSuffix(host, ".")
	}
	if host == "" {
		return errors.New("smtpHost must be a valid hostname or IP address")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("smtpHost must be a valid hostname or IP address")
		}
		for _, ch := range label {
			if ch != '-' && (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') {
				return errors.New("smtpHost must be a valid hostname or IP address")
			}
		}
	}
	return nil
}

func validateMaildirRootSetting(root string) error {
	if root == "" {
		return nil
	}
	if strings.ContainsRune(root, '\x00') || !filepath.IsAbs(root) || hasDotDotSegment(root) {
		return errors.New("maildirRoot must be an absolute path without traversal segments")
	}
	return nil
}

func hasDotDotSegment(p string) bool {
	normalized := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func (a *App) handleTestSMTP(w http.ResponseWriter, r *http.Request) {
	var req smtpTestRequest
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, err)
		return
	}
	cfg := a.config()
	if strings.TrimSpace(cfg.SMTPHost) == "" {
		badRequest(w, errors.New("SMTP 主机未设置"))
		return
	}
	if strings.TrimSpace(cfg.SMTPPort) == "" {
		cfg.SMTPPort = "25"
	}
	if _, err := strconv.Atoi(cfg.SMTPPort); err != nil {
		badRequest(w, errors.New("SMTP 端口无效"))
		return
	}
	to := normalizeEmail(req.To)
	if to == "" || !strings.Contains(to, "@") {
		badRequest(w, errors.New("收件邮箱无效"))
		return
	}
	from := cfg.AdminEmail
	if user := currentUser(r); user != nil && strings.Contains(user.Email, "@") {
		from = user.Email
	}
	if strings.TrimSpace(from) == "" || !strings.Contains(from, "@") {
		badRequest(w, errors.New("发件邮箱无效"))
		return
	}
	domain := cfg.PublicHostname
	if parts := strings.SplitN(from, "@", 2); len(parts) == 2 && parts[1] != "" {
		domain = parts[1]
	}
	if domain == "" {
		domain = "keaidang.local"
	}
	now := a.now().UTC()
	subject := "Keaidang Mail SMTP 测试"
	bodyText := "这是一封 SMTP 测试邮件。"
	bodyHTML := "<p>这是一封 SMTP 测试邮件。</p>"
	if tpl, err := a.mailTemplate(r.Context(), smtpTestTemplateKey); err == nil {
		rendered := renderMailTemplate(tpl, templateRenderData{
			To:             to,
			From:           from,
			PublicHostname: cfg.PublicHostname,
			PublicBaseURL:  cfg.PublicBaseURL,
			Time:           now,
		})
		subject, bodyText, bodyHTML = rendered.Subject, rendered.Text, rendered.HTML
	}
	mimeBytes, err := BuildMIME(MIMEMessage{
		From:      from,
		To:        []string{to},
		Subject:   subject,
		Text:      bodyText,
		HTML:      bodyHTML,
		MessageID: "<" + newID("msg") + "@" + domain + ">",
		Date:      now,
	})
	if err != nil {
		badRequest(w, err)
		return
	}
	if err := sendSMTPWithConfig(cfg, from, []string{to}, mimeBytes); err != nil {
		respondError(w, http.StatusBadGateway, err.Error())
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) systemSettingsSnapshot() SystemSettings {
	cfg := a.config()
	return SystemSettings{
		PublicHostname:                     cfg.PublicHostname,
		PublicBaseURL:                      cfg.PublicBaseURL,
		SiteTitle:                          cfg.SiteTitle,
		SMTPHost:                           cfg.SMTPHost,
		SMTPPort:                           cfg.SMTPPort,
		SMTPUsername:                       cfg.SMTPUsername,
		SMTPPasswordSet:                    strings.TrimSpace(cfg.SMTPPassword) != "",
		SMTPRequireTLS:                     cfg.SMTPRequireTLS,
		MaildirRoot:                        cfg.MaildirRoot,
		MaildirScanSeconds:                 cfg.MaildirScanSeconds,
		SessionTTLHours:                    cfg.SessionTTLHours,
		AllowInsecureHTTP:                  cfg.AllowInsecureHTTP,
		OpenRegistration:                   cfg.OpenRegistration,
		InviteRegistrationEnabled:          cfg.InviteRegistrationEnabled,
		TwoFactorEnabled:                   cfg.TwoFactorEnabled,
		TurnstileEnabled:                   cfg.TurnstileEnabled,
		TurnstileSiteKey:                   cfg.TurnstileSiteKey,
		TurnstileSecretSet:                 strings.TrimSpace(cfg.TurnstileSecretKey) != "",
		LinuxDoSSOEnabled:                  cfg.LinuxDoSSOEnabled,
		LinuxDoRegistrationEnabled:         cfg.LinuxDoRegistrationEnabled,
		LinuxDoClientID:                    cfg.LinuxDoClientID,
		LinuxDoClientSecretSet:             strings.TrimSpace(cfg.LinuxDoClientSecret) != "",
		LinuxDoCallbackURL:                 a.linuxDoCallbackURL(),
		LinuxDoRegistrationGroupIDs:        cleanIDList(strings.Split(cfg.LinuxDoRegistrationGroupIDs, ",")),
		CatchAllEnabled:                    cfg.CatchAllEnabled,
		MailAutoRefresh:                    cfg.MailAutoRefresh,
		MailRefreshSeconds:                 cfg.MailRefreshSeconds,
		UserMailboxApplyEnabled:            cfg.UserMailboxApplyEnabled,
		UserMailboxDomainIDs:               cleanIDList(strings.Split(cfg.UserMailboxDomainIDs, ",")),
		ReservedMailboxPrefixes:            strings.Join(parseReservedPrefixes(cfg.ReservedMailboxPrefixes), "\n"),
		ExternalIMAPEnabled:                cfg.ExternalIMAPEnabled,
		ExternalIMAPSecretSet:              strings.TrimSpace(cfg.ExternalIMAPSecretKey) != "",
		ExternalIMAPSyncSeconds:            cfg.ExternalIMAPSyncSeconds,
		ExternalIMAPAllowPrivateHosts:      cfg.ExternalIMAPAllowPrivateHosts,
		ExternalIMAPGmailClientID:          cfg.ExternalIMAPGmailClientID,
		ExternalIMAPGmailClientSecretSet:   strings.TrimSpace(cfg.ExternalIMAPGmailClientSecret) != "",
		ExternalIMAPOutlookClientID:        cfg.ExternalIMAPOutlookClientID,
		ExternalIMAPOutlookClientSecretSet: strings.TrimSpace(cfg.ExternalIMAPOutlookClientSecret) != "",
	}
}

func (a *App) loadPersistedSystemSettings(ctx context.Context) error {
	next := a.config()
	keyColumn := keyColumnSQL(next.DBDriver)
	rows, err := a.db.QueryContext(ctx, `SELECT `+keyColumn+`,value FROM system_settings`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return err
		}
		switch key {
		case "publicHostname":
			next.PublicHostname = value
		case "publicBaseUrl":
			next.PublicBaseURL = value
		case "siteTitle":
			next.SiteTitle = value
		case "smtpHost":
			next.SMTPHost = value
		case "smtpPort":
			next.SMTPPort = value
		case "smtpUsername":
			next.SMTPUsername = value
		case "smtpPassword":
			next.SMTPPassword = value
		case "smtpRequireTls":
			next.SMTPRequireTLS = value == "true"
		case "maildirRoot":
			next.MaildirRoot = value
		case "maildirScanSeconds":
			if n, err := strconv.Atoi(value); err == nil && n > 0 {
				next.MaildirScanSeconds = n
			}
		case "sessionTtlHours":
			if n, err := strconv.Atoi(value); err == nil && n > 0 {
				next.SessionTTLHours = n
			}
		case "allowInsecureHttp":
			next.AllowInsecureHTTP = value == "true"
		case "openRegistration":
			next.OpenRegistration = value == "true"
		case "inviteRegistrationEnabled":
			next.InviteRegistrationEnabled = value == "true"
		case "twoFactorEnabled":
			next.TwoFactorEnabled = value == "true"
		case "turnstileEnabled":
			next.TurnstileEnabled = value == "true"
		case "turnstileSiteKey":
			next.TurnstileSiteKey = value
		case "turnstileSecretKey":
			next.TurnstileSecretKey = value
		case "linuxDoSSOEnabled":
			next.LinuxDoSSOEnabled = value == "true"
		case "linuxDoRegistrationEnabled":
			next.LinuxDoRegistrationEnabled = value == "true"
		case "linuxDoRegistrationGroupIds":
			next.LinuxDoRegistrationGroupIDs = value
		case "linuxDoClientId":
			next.LinuxDoClientID = value
		case "linuxDoClientSecret":
			next.LinuxDoClientSecret = value
		case "catchAllEnabled":
			next.CatchAllEnabled = value == "true"
		case "mailAutoRefresh":
			next.MailAutoRefresh = value == "true"
		case "mailRefreshSeconds":
			if n, err := strconv.Atoi(value); err == nil && n > 0 {
				next.MailRefreshSeconds = n
			}
		case "userMailboxApplyEnabled":
			next.UserMailboxApplyEnabled = value == "true"
		case "userMailboxDomainIds":
			next.UserMailboxDomainIDs = value
		case "reservedMailboxPrefixes":
			next.ReservedMailboxPrefixes = value
		case "externalImapEnabled":
			next.ExternalIMAPEnabled = value == "true"
		case "externalImapSecretKey":
			next.ExternalIMAPSecretKey = value
		case "externalImapSyncSeconds":
			if n, err := strconv.Atoi(value); err == nil && n > 0 {
				next.ExternalIMAPSyncSeconds = n
			}
		case "externalImapAllowPrivateHosts":
			next.ExternalIMAPAllowPrivateHosts = value == "true"
		case "externalImapGmailClientId":
			next.ExternalIMAPGmailClientID = value
		case "externalImapGmailClientSecret":
			next.ExternalIMAPGmailClientSecret = value
		case "externalImapOutlookClientId":
			next.ExternalIMAPOutlookClientID = value
		case "externalImapOutlookClientSecret":
			next.ExternalIMAPOutlookClientSecret = value
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	a.setConfig(next)
	return nil
}

func (a *App) saveSystemSettings(ctx context.Context, cfg Config) error {
	values := map[string]string{
		"publicHostname":                  cfg.PublicHostname,
		"publicBaseUrl":                   cfg.PublicBaseURL,
		"siteTitle":                       cfg.SiteTitle,
		"smtpHost":                        cfg.SMTPHost,
		"smtpPort":                        cfg.SMTPPort,
		"smtpUsername":                    cfg.SMTPUsername,
		"smtpPassword":                    cfg.SMTPPassword,
		"smtpRequireTls":                  strconv.FormatBool(cfg.SMTPRequireTLS),
		"maildirRoot":                     cfg.MaildirRoot,
		"maildirScanSeconds":              strconv.Itoa(cfg.MaildirScanSeconds),
		"sessionTtlHours":                 strconv.Itoa(cfg.SessionTTLHours),
		"allowInsecureHttp":               strconv.FormatBool(cfg.AllowInsecureHTTP),
		"openRegistration":                strconv.FormatBool(cfg.OpenRegistration),
		"inviteRegistrationEnabled":       strconv.FormatBool(cfg.InviteRegistrationEnabled),
		"twoFactorEnabled":                strconv.FormatBool(cfg.TwoFactorEnabled),
		"turnstileEnabled":                strconv.FormatBool(cfg.TurnstileEnabled),
		"turnstileSiteKey":                cfg.TurnstileSiteKey,
		"turnstileSecretKey":              cfg.TurnstileSecretKey,
		"linuxDoSSOEnabled":               strconv.FormatBool(cfg.LinuxDoSSOEnabled),
		"linuxDoRegistrationEnabled":      strconv.FormatBool(cfg.LinuxDoRegistrationEnabled),
		"linuxDoRegistrationGroupIds":     strings.Join(cleanIDList(strings.Split(cfg.LinuxDoRegistrationGroupIDs, ",")), ","),
		"linuxDoClientId":                 cfg.LinuxDoClientID,
		"linuxDoClientSecret":             cfg.LinuxDoClientSecret,
		"catchAllEnabled":                 strconv.FormatBool(cfg.CatchAllEnabled),
		"mailAutoRefresh":                 strconv.FormatBool(cfg.MailAutoRefresh),
		"mailRefreshSeconds":              strconv.Itoa(cfg.MailRefreshSeconds),
		"userMailboxApplyEnabled":         strconv.FormatBool(cfg.UserMailboxApplyEnabled),
		"userMailboxDomainIds":            strings.Join(cleanIDList(strings.Split(cfg.UserMailboxDomainIDs, ",")), ","),
		"reservedMailboxPrefixes":         strings.Join(parseReservedPrefixes(cfg.ReservedMailboxPrefixes), ","),
		"externalImapEnabled":             strconv.FormatBool(cfg.ExternalIMAPEnabled),
		"externalImapSecretKey":           cfg.ExternalIMAPSecretKey,
		"externalImapSyncSeconds":         strconv.Itoa(cfg.ExternalIMAPSyncSeconds),
		"externalImapAllowPrivateHosts":   strconv.FormatBool(cfg.ExternalIMAPAllowPrivateHosts),
		"externalImapGmailClientId":       cfg.ExternalIMAPGmailClientID,
		"externalImapGmailClientSecret":   cfg.ExternalIMAPGmailClientSecret,
		"externalImapOutlookClientId":     cfg.ExternalIMAPOutlookClientID,
		"externalImapOutlookClientSecret": cfg.ExternalIMAPOutlookClientSecret,
	}
	now := a.now().UTC().Format(time.RFC3339Nano)
	keyColumn := keyColumnSQL(cfg.DBDriver)
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for key, value := range values {
		query := upsertSQL(cfg.DBDriver, `INSERT INTO system_settings(`+keyColumn+`,value,updated_at) VALUES(?,?,?)`, `(`+keyColumn+`)`,
			`value=excluded.value,updated_at=excluded.updated_at`,
			`value=VALUES(value),updated_at=VALUES(updated_at)`)
		if _, err := tx.ExecContext(ctx, query, key, value, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func cleanIDList(items []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

func parseReservedPrefixes(value string) []string {
	value = strings.NewReplacer("\r", "\n", ",", "\n", ";", "\n", "，", "\n", "；", "\n").Replace(value)
	seen := map[string]bool{}
	out := []string{}
	for _, item := range strings.Split(value, "\n") {
		item = normalizeLocalPart(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

func normalizeHostname(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimSuffix(value, ".")
	value = strings.TrimPrefix(value, "http://")
	value = strings.TrimPrefix(value, "https://")
	if i := strings.Index(value, "/"); i >= 0 {
		value = value[:i]
	}
	return value
}
