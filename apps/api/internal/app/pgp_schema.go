package app

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// Shared by SQLite, PostgreSQL, and MySQL schemas.
// Stores ONLY public keys and optional client-side passphrase-encrypted private key backups.
// Server never receives plaintext private keys, passphrases, or decrypted mail content.
func pgpSchema() []string {
	return []string{
		`CREATE TABLE pgp_user_keys (
			id VARCHAR(64) PRIMARY KEY,
			user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			mailbox_address VARCHAR(320) NOT NULL,
			fingerprint VARCHAR(64) NOT NULL,
			key_id VARCHAR(32) NOT NULL,
			algorithm VARCHAR(64) NOT NULL DEFAULT '',
			public_key_armored TEXT NOT NULL,
			encrypted_private_key_armored TEXT NOT NULL DEFAULT '',
			is_default INTEGER NOT NULL DEFAULT 0,
			expires_at VARCHAR(35),
			revoked_at VARCHAR(35),
			created_at VARCHAR(35) NOT NULL,
			updated_at VARCHAR(35) NOT NULL,
			UNIQUE(user_id,mailbox_address,fingerprint)
		)`,
		`CREATE INDEX idx_pgp_user_keys_user_mailbox ON pgp_user_keys(user_id,mailbox_address,is_default)`,
		`CREATE TABLE pgp_contact_keys (
			id VARCHAR(64) PRIMARY KEY,
			owner_user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			email VARCHAR(320) NOT NULL,
			display_name VARCHAR(255) NOT NULL DEFAULT '',
			fingerprint VARCHAR(64) NOT NULL,
			key_id VARCHAR(32) NOT NULL,
			algorithm VARCHAR(64) NOT NULL DEFAULT '',
			public_key_armored TEXT NOT NULL,
			trust_status VARCHAR(16) NOT NULL DEFAULT 'unverified' CHECK(trust_status IN ('unverified','verified','revoked')),
			source VARCHAR(16) NOT NULL DEFAULT 'manual' CHECK(source IN ('manual','attachment','autocrypt')),
			expires_at VARCHAR(35),
			created_at VARCHAR(35) NOT NULL,
			updated_at VARCHAR(35) NOT NULL,
			UNIQUE(owner_user_id,email,fingerprint)
		)`,
		`CREATE INDEX idx_pgp_contact_keys_owner_email ON pgp_contact_keys(owner_user_id,email)`,
	}
}

func (a *App) ensurePGPSchemaSQLite(ctx context.Context) error {
	for _, stmt := range pgpSchema() {
		sqliteStmt := stmt
		if strings.HasPrefix(sqliteStmt, "CREATE TABLE ") {
			sqliteStmt = strings.Replace(sqliteStmt, "CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1)
		} else if strings.HasPrefix(sqliteStmt, "CREATE INDEX ") {
			sqliteStmt = strings.Replace(sqliteStmt, "CREATE INDEX ", "CREATE INDEX IF NOT EXISTS ", 1)
		}
		if _, err := a.db.ExecContext(ctx, sqliteStmt); err != nil {
			return err
		}
	}
	rows, err := a.db.QueryContext(ctx, `PRAGMA table_info(messages)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	hasPGPType := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if name == "pgp_type" {
			hasPGPType = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !hasPGPType {
		if _, err := a.db.ExecContext(ctx, `ALTER TABLE messages ADD COLUMN pgp_type TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	return nil
}

func migrateExternalSchemaV13(ctx context.Context, conn *sql.Conn, driver string) error {
	var count, version int
	if err := conn.QueryRowContext(ctx, "SELECT COUNT(*),COALESCE(MAX(version),0) FROM schema_migrations").Scan(&count, &version); err != nil {
		return err
	}
	if count >= 13 && version >= 13 {
		return nil
	}
	if count != 12 || version != 12 {
		return fmt.Errorf("unexpected schema before v13: %d/%d", count, version)
	}
	var executor externalSchemaExecutor = conn
	var rowQueryer dbQueryer = conn
	var tx *sql.Tx
	if driver == databaseDriverPostgres {
		var err error
		tx, err = conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		executor = tx
		rowQueryer = tx
	}
	var hasPGPType int
	colCheck := `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='messages' AND column_name='pgp_type'`
	if driver == databaseDriverMySQL {
		colCheck = `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='messages' AND column_name='pgp_type'`
	}
	if err := rowQueryer.QueryRowContext(ctx, colCheck).Scan(&hasPGPType); err != nil {
		return err
	}
	if hasPGPType == 0 {
		if _, err := executor.ExecContext(ctx, `ALTER TABLE messages ADD COLUMN pgp_type VARCHAR(32) NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	schemaNameSQL := "current_schema()"
	if driver == databaseDriverMySQL {
		schemaNameSQL = "DATABASE()"
	}
	tableExists := func(table string) (bool, error) {
		var n int
		if err := rowQueryer.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=`+schemaNameSQL+` AND table_name=?`, table).Scan(&n); err != nil {
			return false, err
		}
		return n > 0, nil
	}
	for _, stmt := range pgpSchema() {
		fields := strings.Fields(stmt)
		if len(fields) >= 3 && fields[0] == "CREATE" && fields[1] == "TABLE" {
			exists, err := tableExists(fields[2])
			if err != nil {
				return err
			}
			if exists {
				continue
			}
			if driver == databaseDriverMySQL {
				stmt = postgresTableToMySQL(stmt)
			}
		} else if len(fields) >= 5 && fields[0] == "CREATE" && fields[1] == "INDEX" {
			idxName := fields[2]
			tblName := strings.Split(fields[4], "(")[0]
			if driver == databaseDriverPostgres {
				stmt = strings.Replace(stmt, "CREATE INDEX ", "CREATE INDEX IF NOT EXISTS ", 1)
			} else {
				var n int
				if err := rowQueryer.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name=? AND index_name=?`, tblName, idxName).Scan(&n); err != nil {
					return err
				}
				if n > 0 {
					continue
				}
			}
		}
		if _, err := executor.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	if _, err := executor.ExecContext(ctx, "INSERT INTO schema_migrations(version,name,applied_at) VALUES(13,'external_schema_v13_pgp_e2ee',CURRENT_TIMESTAMP)"); err != nil {
		return err
	}
	if tx != nil {
		return tx.Commit()
	}
	return nil
}
