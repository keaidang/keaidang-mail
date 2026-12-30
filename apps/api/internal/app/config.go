package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const defaultMaildirScanSeconds = 5

type Config struct {
	Addr                            string
	DBDriver                        string
	DBDSN                           string
	DBPath                          string
	DBMaxOpenConns                  int
	DBMaxIdleConns                  int
	DBConnMaxLifetimeSeconds        int
	DBConnMaxIdleTimeSeconds        int
	DBConnectTimeoutSeconds         int
	DataDir                         string
	CookieName                      string
	SessionTTLHours                 int
	AdminEmail                      string
	AdminPassword                   string
	PublicHostname                  string
	PublicBaseURL                   string
	SiteTitle                       string
	SMTPHost                        string
	SMTPPort                        string
	SMTPUsername                    string
	SMTPPassword                    string
	SMTPRequireTLS                  bool
	SubmissionAddr                  string
	SubmissionTLSAddr               string
	SubmissionMaxMessageMB          int
	TLSCertFile                     string
	TLSKeyFile                      string
	MaildirRoot                     string
	MaildirScanSeconds              int
	AllowInsecureHTTP               bool
	TrustedProxyCount               int
	AuthPolicySecret                string
	OpenRegistration                bool
	InviteRegistrationEnabled       bool
	TwoFactorEnabled                bool
	TurnstileEnabled                bool
	TurnstileSiteKey                string
	TurnstileSecretKey              string
	LinuxDoSSOEnabled               bool
	LinuxDoRegistrationEnabled      bool
	LinuxDoClientID                 string
	LinuxDoClientSecret             string
	LinuxDoRegistrationGroupIDs     string
	CatchAllEnabled                 bool
	MailAutoRefresh                 bool
	MailRefreshSeconds              int
	UserMailboxApplyEnabled         bool
	UserMailboxDomainIDs            string
	ReservedMailboxPrefixes         string
	ExternalIMAPEnabled             bool
	ExternalIMAPSecretKey           string
	ExternalIMAPSyncSeconds         int
	ExternalIMAPAllowPrivateHosts   bool
	ExternalIMAPGmailClientID       string
	ExternalIMAPGmailClientSecret   string
	ExternalIMAPOutlookClientID     string
	ExternalIMAPOutlookClientSecret string
	MailTranslateEnabled            bool
	MailTranslateMaxChars           int
	NotificationSecretKey           string
	BackupSecretKey                 string
	BackupArtifactDir               string
	BackupWorkspace                 string
	BackupRestoreDir                string
	BackupRecipient                 string
	BackupDriveClientID             string
	BackupDriveClientSecret         string
	BackupNetworkAllowlistJSON      string
	BackupMaintenanceSocket         string
	DeliveryWebhookSecret           string
	StatusWebhookURL                string
	StatusWebhookSecret             string
	StatusWebhookAllowPrivateHosts  bool
	NodeID                          string
	NodeName                        string
	NodeRegion                      string
	GatewaySecret                   string
	GatewayOnlyMode                 bool
	GatewayRequireV2                bool
	GatewayPresignSecret            string
	GatewayAllowedOrigins           string
	RelaySyncSecret                 string
}

func LoadConfig() Config {
	dataDir := getenv("KEAIDANG_DATA_DIR", "./data")
	databaseDSN := getenv("KEAIDANG_DATABASE_URL", getenv("KEAIDANG_DB_DSN", ""))
	return Config{
		Addr:                            getenv("KEAIDANG_ADDR", ":8080"),
		DBDriver:                        strings.ToLower(getenv("KEAIDANG_DB_DRIVER", databaseDriverSQLite)),
		DBDSN:                           databaseDSN,
		DBPath:                          getenv("KEAIDANG_DB_PATH", filepath.Join(dataDir, "keaidang.db")),
		DBMaxOpenConns:                  getenvInt("KEAIDANG_DB_MAX_OPEN_CONNS", 20),
		DBMaxIdleConns:                  getenvInt("KEAIDANG_DB_MAX_IDLE_CONNS", 10),
		DBConnMaxLifetimeSeconds:        getenvInt("KEAIDANG_DB_CONN_MAX_LIFETIME_SECONDS", 1800),
		DBConnMaxIdleTimeSeconds:        getenvInt("KEAIDANG_DB_CONN_MAX_IDLE_TIME_SECONDS", 300),
		DBConnectTimeoutSeconds:         getenvInt("KEAIDANG_DB_CONNECT_TIMEOUT_SECONDS", 10),
		DataDir:                         dataDir,
		CookieName:                      getenv("KEAIDANG_COOKIE_NAME", "keaidang_session"),
		SessionTTLHours:                 getenvInt("KEAIDANG_SESSION_TTL_HOURS", 24*7),
		AdminEmail:                      strings.ToLower(getenv("KEAIDANG_ADMIN_EMAIL", "admin@keaidang.local")),
		AdminPassword:                   getenv("KEAIDANG_ADMIN_PASSWORD", ""),
		PublicHostname:                  getenv("KEAIDANG_PUBLIC_HOSTNAME", "mail.keaidang.local"),
		PublicBaseURL:                   getenv("KEAIDANG_PUBLIC_BASE_URL", "http://localhost:5173"),
		SiteTitle:                       getenv("KEAIDANG_SITE_TITLE", "Keaidang Mail"),
		SMTPHost:                        getenv("KEAIDANG_SMTP_HOST", ""),
		SMTPPort:                        getenv("KEAIDANG_SMTP_PORT", "25"),
		SMTPUsername:                    getenv("KEAIDANG_SMTP_USERNAME", ""),
		SMTPPassword:                    getenv("KEAIDANG_SMTP_PASSWORD", ""),
		SMTPRequireTLS:                  getenvBool("KEAIDANG_SMTP_REQUIRE_TLS", false),
		SubmissionAddr:                  getenv("KEAIDANG_SUBMISSION_ADDR", ""),
		SubmissionTLSAddr:               getenv("KEAIDANG_SUBMISSION_TLS_ADDR", ""),
		SubmissionMaxMessageMB:          getenvInt("KEAIDANG_SUBMISSION_MAX_MESSAGE_MB", 35),
		TLSCertFile:                     getenv("KEAIDANG_TLS_CERT_FILE", ""),
		TLSKeyFile:                      getenv("KEAIDANG_TLS_KEY_FILE", ""),
		MaildirRoot:                     getenv("KEAIDANG_MAILDIR_ROOT", ""),
		MaildirScanSeconds:              getenvInt("KEAIDANG_MAILDIR_SCAN_SECONDS", defaultMaildirScanSeconds),
		AllowInsecureHTTP:               getenvBool("KEAIDANG_ALLOW_INSECURE_HTTP", false),
		TrustedProxyCount:               getenvInt("KEAIDANG_TRUSTED_PROXY_COUNT", 0),
		AuthPolicySecret:                getenv("KEAIDANG_AUTH_POLICY_SECRET", ""),
		OpenRegistration:                getenvBool("KEAIDANG_OPEN_REGISTRATION", false),
		InviteRegistrationEnabled:       false,
		TwoFactorEnabled:                getenvBool("KEAIDANG_TWO_FACTOR_ENABLED", false),
		TurnstileEnabled:                getenvBool("KEAIDANG_TURNSTILE_ENABLED", false),
		TurnstileSiteKey:                getenv("KEAIDANG_TURNSTILE_SITE_KEY", ""),
		TurnstileSecretKey:              getenv("KEAIDANG_TURNSTILE_SECRET_KEY", ""),
		LinuxDoSSOEnabled:               false,
		LinuxDoRegistrationEnabled:      false,
		LinuxDoClientID:                 "",
		LinuxDoClientSecret:             "",
		LinuxDoRegistrationGroupIDs:     getenv("KEAIDANG_LINUXDO_REGISTRATION_GROUP_IDS", ""),
		CatchAllEnabled:                 getenvBool("KEAIDANG_CATCH_ALL_ENABLED", false),
		MailAutoRefresh:                 getenvBool("KEAIDANG_MAIL_AUTO_REFRESH", true),
		MailRefreshSeconds:              getenvInt("KEAIDANG_MAIL_REFRESH_SECONDS", 30),
		UserMailboxApplyEnabled:         getenvBool("KEAIDANG_USER_MAILBOX_APPLY_ENABLED", false),
		UserMailboxDomainIDs:            getenv("KEAIDANG_USER_MAILBOX_DOMAIN_IDS", ""),
		ReservedMailboxPrefixes:         getenv("KEAIDANG_RESERVED_MAILBOX_PREFIXES", "admin,postmaster,abuse,hostmaster,webmaster,root,security,noreply,no-reply,mailer-daemon"),
		ExternalIMAPEnabled:             getenvBool("KEAIDANG_EXTERNAL_IMAP_ENABLED", false),
		ExternalIMAPSecretKey:           getenv("KEAIDANG_EXTERNAL_IMAP_SECRET_KEY", ""),
		ExternalIMAPSyncSeconds:         getenvInt("KEAIDANG_EXTERNAL_IMAP_SYNC_SECONDS", 300),
		ExternalIMAPAllowPrivateHosts:   getenvBool("KEAIDANG_EXTERNAL_IMAP_ALLOW_PRIVATE_HOSTS", false),
		ExternalIMAPGmailClientID:       getenv("KEAIDANG_EXTERNAL_IMAP_GMAIL_CLIENT_ID", ""),
		ExternalIMAPGmailClientSecret:   getenv("KEAIDANG_EXTERNAL_IMAP_GMAIL_CLIENT_SECRET", ""),
		ExternalIMAPOutlookClientID:     getenv("KEAIDANG_EXTERNAL_IMAP_OUTLOOK_CLIENT_ID", ""),
		ExternalIMAPOutlookClientSecret: getenv("KEAIDANG_EXTERNAL_IMAP_OUTLOOK_CLIENT_SECRET", ""),
		MailTranslateEnabled:            getenvBool("KEAIDANG_MAIL_TRANSLATE_ENABLED", true),
		MailTranslateMaxChars:           getenvInt("KEAIDANG_MAIL_TRANSLATE_MAX_CHARS", 8000),
		NotificationSecretKey:           getenv("KEAIDANG_NOTIFICATION_SECRET_KEY", ""),
		BackupSecretKey:                 getenv("KEAIDANG_BACKUP_SECRET_KEY", ""),
		BackupArtifactDir:               getenv("KEAIDANG_BACKUP_ARTIFACT_DIR", ""),
		BackupWorkspace:                 getenv("KEAIDANG_BACKUP_WORKSPACE", ""),
		BackupRestoreDir:                getenv("KEAIDANG_BACKUP_RESTORE_DIR", ""),
		BackupRecipient:                 getenv("KEAIDANG_BACKUP_RECIPIENT", ""),
		BackupDriveClientID:             getenv("KEAIDANG_BACKUP_DRIVE_CLIENT_ID", ""),
		BackupDriveClientSecret:         getenv("KEAIDANG_BACKUP_DRIVE_CLIENT_SECRET", ""),
		BackupNetworkAllowlistJSON:      getenv("KEAIDANG_BACKUP_NETWORK_ALLOWLIST_JSON", ""),
		BackupMaintenanceSocket:         getenv("KEAIDANG_BACKUP_MAINTENANCE_SOCKET", ""),
		DeliveryWebhookSecret:           getenv("KEAIDANG_DELIVERY_WEBHOOK_SECRET", ""),
		StatusWebhookURL:                getenv("KEAIDANG_STATUS_WEBHOOK_URL", ""),
		StatusWebhookSecret:             getenv("KEAIDANG_STATUS_WEBHOOK_SECRET", ""),
		StatusWebhookAllowPrivateHosts:  getenvBool("KEAIDANG_STATUS_WEBHOOK_ALLOW_PRIVATE_HOSTS", false),
		NodeID:                          getenv("KEAIDANG_NODE_ID", "local"),
		NodeName:                        getenv("KEAIDANG_NODE_NAME", ""),
		NodeRegion:                      getenv("KEAIDANG_NODE_REGION", ""),
		GatewaySecret:                   getenv("KEAIDANG_GATEWAY_SECRET", ""),
		GatewayOnlyMode:                 getenvBool("KEAIDANG_GATEWAY_ONLY_MODE", false),
		GatewayRequireV2:                getenvBool("KEAIDANG_GATEWAY_REQUIRE_V2", false),
		GatewayPresignSecret:            getenv("KEAIDANG_GATEWAY_PRESIGN_SECRET", ""),
		GatewayAllowedOrigins:           getenv("KEAIDANG_GATEWAY_ALLOWED_ORIGINS", ""),
		RelaySyncSecret:                 getenv("KEAIDANG_RELAY_SYNC_SECRET", ""),
	}
}

func getenv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getenvBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func getenvInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	var n int
	_, err := fmt.Sscanf(v, "%d", &n)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}
