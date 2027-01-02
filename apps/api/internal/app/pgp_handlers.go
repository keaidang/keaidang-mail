package app

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

const (
	maxPGPArmoredKeyBytes = 128 * 1024
	maxPGPRawMessageBytes = 30 * 1024 * 1024
	maxPGPComposeBytes    = 26 * 1024 * 1024
)

type PGPUserKey struct {
	ID                         string     `json:"id"`
	UserID                     string     `json:"userId"`
	MailboxAddress             string     `json:"mailboxAddress"`
	Fingerprint                string     `json:"fingerprint"`
	KeyID                      string     `json:"keyId"`
	Algorithm                  string     `json:"algorithm"`
	PublicKeyArmored           string     `json:"publicKeyArmored"`
	EncryptedPrivateKeyArmored string     `json:"encryptedPrivateKeyArmored,omitempty"`
	HasPrivateKeyBackup        bool       `json:"hasPrivateKeyBackup"`
	IsDefault                  bool       `json:"isDefault"`
	ExpiresAt                  *time.Time `json:"expiresAt,omitempty"`
	RevokedAt                  *time.Time `json:"revokedAt,omitempty"`
	CreatedAt                  time.Time  `json:"createdAt"`
	UpdatedAt                  time.Time  `json:"updatedAt"`
}

type PGPContactKey struct {
	ID               string     `json:"id"`
	OwnerUserID      string     `json:"ownerUserId"`
	Email            string     `json:"email"`
	DisplayName      string     `json:"displayName"`
	Fingerprint      string     `json:"fingerprint"`
	KeyID            string     `json:"keyId"`
	Algorithm        string     `json:"algorithm"`
	PublicKeyArmored string     `json:"publicKeyArmored"`
	TrustStatus      string     `json:"trustStatus"`
	Source           string     `json:"source"`
	ExpiresAt        *time.Time `json:"expiresAt,omitempty"`
	CreatedAt        time.Time  `json:"createdAt"`
	UpdatedAt        time.Time  `json:"updatedAt"`
}

type pgpLookupEntry struct {
	Email            string     `json:"email"`
	DisplayName      string     `json:"displayName,omitempty"`
	Fingerprint      string     `json:"fingerprint"`
	KeyID            string     `json:"keyId"`
	Algorithm        string     `json:"algorithm"`
	PublicKeyArmored string     `json:"publicKeyArmored"`
	TrustStatus      string     `json:"trustStatus"`
	Source           string     `json:"source"`
	ExpiresAt        *time.Time `json:"expiresAt,omitempty"`
	IsOwnKey         bool       `json:"isOwnKey,omitempty"`
}

func normalizePGPFingerprint(value string) (string, error) {
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(value), " ", ""))
	if len(cleaned) != 40 && len(cleaned) != 64 {
		return "", errors.New("invalid pgp fingerprint length")
	}
	for _, c := range cleaned {
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return "", errors.New("invalid pgp fingerprint characters")
		}
	}
	return cleaned, nil
}

func normalizePGPKeyID(value string) (string, error) {
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(value), " ", ""))
	if len(cleaned) != 16 {
		return "", errors.New("invalid pgp key id length")
	}
	for _, c := range cleaned {
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return "", errors.New("invalid pgp key id characters")
		}
	}
	return cleaned, nil
}

func openPGPCRC24(data []byte) uint32 {
	const (
		crc24Init = 0xB704CE
		crc24Poly = 0x1864CFB
	)
	crc := uint32(crc24Init)
	for _, b := range data {
		crc ^= uint32(b) << 16
		for range 8 {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= crc24Poly
			}
		}
	}
	return crc & 0xFFFFFF
}

func parsePGPArmorBlock(armored, expectedHeader, expectedFooter string) ([]byte, error) {
	normalized := strings.ReplaceAll(strings.TrimSpace(armored), "\r\n", "\n")
	if len(normalized) == 0 || len(normalized) > maxPGPArmoredKeyBytes {
		return nil, errors.New("invalid pgp armor size")
	}
	lines := strings.Split(normalized, "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != expectedHeader || strings.TrimSpace(lines[len(lines)-1]) != expectedFooter {
		return nil, errors.New("invalid pgp armor header or footer")
	}
	for _, rawLine := range lines[1 : len(lines)-1] {
		trimmed := strings.TrimSpace(rawLine)
		if strings.HasPrefix(trimmed, "-----BEGIN PGP ") || strings.HasPrefix(trimmed, "-----END PGP ") {
			return nil, errors.New("multiple pgp armor blocks are not allowed")
		}
	}
	i := 1
	for i < len(lines)-1 && strings.TrimSpace(lines[i]) != "" {
		i++
	}
	if i >= len(lines)-1 {
		return nil, errors.New("missing pgp armor body separator")
	}
	var b64 strings.Builder
	crcLine := ""
	for j := i + 1; j < len(lines)-1; j++ {
		line := strings.TrimSpace(lines[j])
		if line == "" {
			return nil, errors.New("unexpected blank line in pgp armor body")
		}
		if strings.HasPrefix(line, "=") {
			if j != len(lines)-2 {
				return nil, errors.New("unexpected content after pgp armor checksum")
			}
			crcLine = line
			break
		}
		b64.WriteString(line)
	}
	if b64.Len() == 0 {
		return nil, errors.New("empty pgp armor body")
	}
	raw, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		return nil, errors.New("invalid pgp armor base64")
	}
	if crcLine != "" {
		if len(crcLine) != 5 {
			return nil, errors.New("invalid pgp armor checksum")
		}
		crcBytes, err := base64.StdEncoding.DecodeString(crcLine[1:])
		if err != nil || len(crcBytes) != 3 {
			return nil, errors.New("invalid pgp armor checksum")
		}
		got := uint32(crcBytes[0])<<16 | uint32(crcBytes[1])<<8 | uint32(crcBytes[2])
		if got != openPGPCRC24(raw) {
			return nil, errors.New("invalid pgp armor checksum")
		}
	}
	return raw, nil
}

func validatePublicKeyPackets(raw []byte) ([]byte, error) {
	offset := 0
	var primaryBody []byte
	for offset < len(raw) {
		tag, body, next, err := readOpenPGPPacket(raw[offset:])
		if err != nil {
			return nil, errors.New("invalid pgp public key packet stream")
		}
		offset += next
		if tag == 5 || tag == 7 {
			return nil, errors.New("secret key packets are not allowed in public key blocks")
		}
		if tag == 6 {
			if primaryBody != nil {
				return nil, errors.New("multiple primary public key packets are not allowed")
			}
			primaryBody = body
		}
	}
	if primaryBody == nil {
		return nil, errors.New("missing pgp public key packet")
	}
	return primaryBody, nil
}

func extractPrimaryPublicKeyBody(armored string) ([]byte, error) {
	raw, err := parsePGPArmorBlock(armored, "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----")
	if err != nil {
		return nil, err
	}
	return validatePublicKeyPackets(raw)
}

func deriveOpenPGPFingerprintAndKeyID(primaryBody []byte) (string, string, error) {
	if len(primaryBody) < 6 {
		return "", "", errors.New("public key packet too short")
	}
	switch primaryBody[0] {
	case 4:
		if len(primaryBody) > 0xFFFF {
			return "", "", errors.New("v4 public key packet too large")
		}
		h := sha1.New()
		h.Write([]byte{0x99, byte(len(primaryBody) >> 8), byte(len(primaryBody))})
		h.Write(primaryBody)
		fp := strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
		return fp, fp[len(fp)-16:], nil
	case 6:
		h := sha256.New()
		var hdr [5]byte
		hdr[0] = 0x9B
		binary.BigEndian.PutUint32(hdr[1:5], uint32(len(primaryBody)))
		h.Write(hdr[:])
		h.Write(primaryBody)
		fp := strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
		return fp, fp[:16], nil
	default:
		return "", "", errors.New("unsupported public key packet version")
	}
}

func isValidArmoredPublicKey(armored string) error {
	_, err := extractPrimaryPublicKeyBody(armored)
	return err
}

// isEncryptedArmoredPrivateKey enforces Zero-Knowledge storage: any private key backup
// uploaded to the server MUST have every secret key packet (primary tag 5 and any secret
// subkey tag 7) encrypted with a valid encrypted S2K usage octet (253, 254, or 255).
// Unencrypted plaintext private keys (S2K usage == 0) and arbitrary unknown usage values
// are rejected outright.
func isEncryptedArmoredPrivateKey(armored string) error {
	raw, err := parsePGPArmorBlock(armored, "-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----")
	if err != nil {
		return err
	}
	offset := 0
	foundSecretPrimary := false
	for offset < len(raw) {
		tag, body, next, err := readOpenPGPPacket(raw[offset:])
		if err != nil {
			return errors.New("malformed pgp private key packet stream")
		}
		offset += next
		if tag == 5 || tag == 7 {
			if tag == 5 {
				foundSecretPrimary = true
			}
			s2kUsage, err := secretKeyPacketS2KUsage(body)
			if err != nil {
				return fmt.Errorf("invalid pgp secret key packet: %w", err)
			}
			switch s2kUsage {
			case 0:
				return errors.New("unencrypted private keys are rejected; encrypt with a passphrase before syncing")
			case 253, 254, 255:
				// Valid encrypted S2K usage octets (AEAD, SHA-1 integrity, legacy checksum).
			default:
				return errors.New("unsupported pgp secret key s2k usage")
			}
		}
	}
	if !foundSecretPrimary {
		return errors.New("missing pgp secret key packet")
	}
	return nil
}

func readOpenPGPPacket(data []byte) (tag byte, body []byte, consumed int, err error) {
	if len(data) < 2 || data[0]&0x80 == 0 {
		return 0, nil, 0, errors.New("invalid packet tag")
	}
	if data[0]&0x40 != 0 {
		// New format header (RFC 4880 §4.2.2)
		tag = data[0] & 0x3f
		l0 := data[1]
		switch {
		case l0 < 192:
			end := 2 + int(l0)
			if end > len(data) {
				return 0, nil, 0, errors.New("truncated packet")
			}
			return tag, data[2:end], end, nil
		case l0 < 224:
			if len(data) < 3 {
				return 0, nil, 0, errors.New("truncated packet length")
			}
			pLen := (int(l0-192) << 8) + int(data[2]) + 192
			end := 3 + pLen
			if end > len(data) {
				return 0, nil, 0, errors.New("truncated packet")
			}
			return tag, data[3:end], end, nil
		case l0 == 255:
			if len(data) < 6 {
				return 0, nil, 0, errors.New("truncated packet length")
			}
			pLen := binary.BigEndian.Uint32(data[2:6])
			if uint64(pLen) > uint64(len(data)-6) {
				return 0, nil, 0, errors.New("truncated packet")
			}
			end := 6 + int(pLen)
			return tag, data[6:end], end, nil
		default:
			return 0, nil, 0, errors.New("unsupported partial length packet")
		}
	}
	// Old format header (RFC 4880 §4.2.1)
	tag = (data[0] >> 2) & 0x0f
	lenType := data[0] & 0x03
	switch lenType {
	case 0:
		pLen := int(data[1])
		end := 2 + pLen
		if end > len(data) {
			return 0, nil, 0, errors.New("truncated packet")
		}
		return tag, data[2:end], end, nil
	case 1:
		if len(data) < 3 {
			return 0, nil, 0, errors.New("truncated packet length")
		}
		pLen := int(binary.BigEndian.Uint16(data[1:3]))
		end := 3 + pLen
		if end > len(data) {
			return 0, nil, 0, errors.New("truncated packet")
		}
		return tag, data[3:end], end, nil
	case 2:
		if len(data) < 5 {
			return 0, nil, 0, errors.New("truncated packet length")
		}
		pLen := binary.BigEndian.Uint32(data[1:5])
		if uint64(pLen) > uint64(len(data)-5) {
			return 0, nil, 0, errors.New("truncated packet")
		}
		end := 5 + int(pLen)
		return tag, data[5:end], end, nil
	default:
		return tag, data[1:], len(data), nil
	}
}

func skipMPI(data []byte, pos int) (int, error) {
	if pos+2 > len(data) {
		return 0, errors.New("truncated mpi header")
	}
	bits := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	octets := (bits + 7) / 8
	next := pos + 2 + octets
	if next > len(data) {
		return 0, errors.New("truncated mpi body")
	}
	return next, nil
}

func secretKeyPacketS2KUsage(body []byte) (byte, error) {
	if len(body) < 6 {
		return 0, errors.New("secret key packet too short")
	}
	version := body[0]
	pos := 1 + 4 // version + 4-byte creation timestamp
	algo := body[pos]
	pos++
	if version == 6 {
		// RFC 9580 v6 secret key carries an explicit 4-byte public key material length.
		if pos+4 > len(body) {
			return 0, errors.New("truncated v6 public material length")
		}
		pubLen := binary.BigEndian.Uint32(body[pos : pos+4])
		pos += 4
		if uint64(pubLen) > uint64(len(body)-pos) {
			return 0, errors.New("truncated v6 public material")
		}
		pos += int(pubLen)
	} else if version == 4 {
		var err error
		switch algo {
		case 1, 2, 3: // RSA
			pos, err = skipMPI(body, pos)
			if err != nil {
				return 0, err
			}
			pos, err = skipMPI(body, pos)
			if err != nil {
				return 0, err
			}
		case 16: // ElGamal
			for range 3 {
				pos, err = skipMPI(body, pos)
				if err != nil {
					return 0, err
				}
			}
		case 17: // DSA
			for range 4 {
				pos, err = skipMPI(body, pos)
				if err != nil {
					return 0, err
				}
			}
		case 19: // ECDSA
			if pos >= len(body) {
				return 0, errors.New("truncated ecdsa oid")
			}
			pos += 1 + int(body[pos])
			pos, err = skipMPI(body, pos)
			if err != nil {
				return 0, err
			}
		case 18: // ECDH
			if pos >= len(body) {
				return 0, errors.New("truncated ecdh oid")
			}
			pos += 1 + int(body[pos])
			pos, err = skipMPI(body, pos)
			if err != nil {
				return 0, err
			}
			if pos >= len(body) {
				return 0, errors.New("truncated ecdh kdf")
			}
			pos += 1 + int(body[pos])
		case 22: // EdDSA legacy (Ed25519)
			if pos >= len(body) {
				return 0, errors.New("truncated eddsa oid")
			}
			pos += 1 + int(body[pos])
			pos, err = skipMPI(body, pos)
			if err != nil {
				return 0, err
			}
		case 25, 27: // X25519 / Ed25519
			pos += 32
		case 26: // X448
			pos += 56
		case 28: // Ed448
			pos += 57
		default:
			return 0, errors.New("unsupported public key algorithm")
		}
	} else {
		return 0, errors.New("unsupported key packet version")
	}
	if pos >= len(body) {
		return 0, errors.New("missing s2k usage byte")
	}
	return body[pos], nil
}

func parseOptionalRFC3339(value string) (*time.Time, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		parsed, err = time.Parse(time.RFC3339Nano, trimmed)
		if err != nil {
			return nil, errors.New("invalid timestamp format")
		}
	}
	utc := parsed.UTC()
	return &utc, nil
}

func optionalTimeFromNull(value sql.NullString) *time.Time {
	if !value.Valid || strings.TrimSpace(value.String) == "" {
		return nil
	}
	t := parseTime(value.String)
	if t.IsZero() {
		return nil
	}
	return &t
}

func optionalTimeDBArg(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func (a *App) handleListPGPUserKeys(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	mailboxFilter := normalizeEmail(r.URL.Query().Get("mailboxAddress"))
	query := `SELECT id,user_id,mailbox_address,fingerprint,key_id,algorithm,public_key_armored,encrypted_private_key_armored,is_default,expires_at,revoked_at,created_at,updated_at
		FROM pgp_user_keys WHERE user_id=?`
	args := []any{user.ID}
	if mailboxFilter != "" {
		query += ` AND mailbox_address=?`
		args = append(args, mailboxFilter)
	}
	query += ` ORDER BY mailbox_address ASC, is_default DESC, created_at DESC`
	rows, err := a.db.QueryContext(r.Context(), query, args...)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to load pgp keys")
		return
	}
	defer rows.Close()
	items := []PGPUserKey{}
	for rows.Next() {
		item, err := scanPGPUserKey(rows)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to scan pgp key")
			return
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to load pgp keys")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"items": items})
}

func scanPGPUserKey(row interface{ Scan(...any) error }) (PGPUserKey, error) {
	var k PGPUserKey
	var isDefault int
	var expiresAt, revokedAt sql.NullString
	var createdAt, updatedAt string
	err := row.Scan(&k.ID, &k.UserID, &k.MailboxAddress, &k.Fingerprint, &k.KeyID, &k.Algorithm, &k.PublicKeyArmored, &k.EncryptedPrivateKeyArmored, &isDefault, &expiresAt, &revokedAt, &createdAt, &updatedAt)
	if err != nil {
		return k, err
	}
	k.IsDefault = intBool(isDefault)
	k.HasPrivateKeyBackup = strings.TrimSpace(k.EncryptedPrivateKeyArmored) != ""
	k.ExpiresAt = optionalTimeFromNull(expiresAt)
	k.RevokedAt = optionalTimeFromNull(revokedAt)
	k.CreatedAt = parseTime(createdAt)
	k.UpdatedAt = parseTime(updatedAt)
	return k, nil
}

type createPGPUserKeyInput struct {
	MailboxAddress             string `json:"mailboxAddress"`
	Fingerprint                string `json:"fingerprint"`
	KeyID                      string `json:"keyId"`
	Algorithm                  string `json:"algorithm"`
	PublicKeyArmored           string `json:"publicKeyArmored"`
	EncryptedPrivateKeyArmored string `json:"encryptedPrivateKeyArmored"`
	IsDefault                  bool   `json:"isDefault"`
	ExpiresAt                  string `json:"expiresAt"`
}

func (a *App) handleCreatePGPUserKey(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req createPGPUserKeyInput
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, err)
		return
	}
	a.createPGPUserKey(w, r, user, req, true)
}

func (a *App) handleInternalCreatePGPUserKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OwnerEmail                 string `json:"ownerEmail"`
		MailboxAddress             string `json:"mailboxAddress"`
		Fingerprint                string `json:"fingerprint"`
		KeyID                      string `json:"keyId"`
		Algorithm                  string `json:"algorithm"`
		PublicKeyArmored           string `json:"publicKeyArmored"`
		EncryptedPrivateKeyArmored string `json:"encryptedPrivateKeyArmored"`
		IsDefault                  bool   `json:"isDefault"`
		ExpiresAt                  string `json:"expiresAt"`
	}
	if err := decodeJSONWithLimit(r, &req, 128<<10); err != nil {
		badRequest(w, err)
		return
	}
	ownerEmail := normalizeEmail(req.OwnerEmail)
	if ownerEmail == "" || !strings.Contains(ownerEmail, "@") {
		badRequest(w, errors.New("valid ownerEmail is required"))
		return
	}
	owner, _, err := a.userByEmail(r.Context(), ownerEmail)
	if err != nil {
		if errors.Is(err, errNotFound) {
			respondError(w, http.StatusNotFound, "owner user not found")
			return
		}
		respondError(w, http.StatusInternalServerError, "failed to load owner user")
		return
	}
	if owner.Disabled {
		respondError(w, http.StatusForbidden, "owner user is disabled")
		return
	}
	// Mailbox ownership across nodes is verified by the gateway over HMAC V2 before calling this machine-only route.
	a.createPGPUserKey(w, r, owner, createPGPUserKeyInput{
		MailboxAddress:             req.MailboxAddress,
		Fingerprint:                req.Fingerprint,
		KeyID:                      req.KeyID,
		Algorithm:                  req.Algorithm,
		PublicKeyArmored:           req.PublicKeyArmored,
		EncryptedPrivateKeyArmored: req.EncryptedPrivateKeyArmored,
		IsDefault:                  req.IsDefault,
		ExpiresAt:                  req.ExpiresAt,
	}, false)
}

func (a *App) createPGPUserKey(w http.ResponseWriter, r *http.Request, user *User, req createPGPUserKeyInput, checkMailboxOwnership bool) {
	mailboxAddress := normalizeEmail(req.MailboxAddress)
	if mailboxAddress == "" || !strings.Contains(mailboxAddress, "@") {
		badRequest(w, errors.New("valid mailboxAddress is required"))
		return
	}
	if checkMailboxOwnership {
		var ownedMailboxID string
		if err := a.db.QueryRowContext(r.Context(), `SELECT id FROM mailboxes WHERE user_id=? AND address=? AND status='active'`, user.ID, mailboxAddress).Scan(&ownedMailboxID); errors.Is(err, sql.ErrNoRows) {
			respondError(w, http.StatusForbidden, "mailbox does not belong to user")
			return
		} else if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to verify mailbox ownership")
			return
		}
	}
	pub := strings.TrimSpace(req.PublicKeyArmored)
	primaryBody, err := extractPrimaryPublicKeyBody(pub)
	if err != nil {
		badRequest(w, err)
		return
	}
	derivedFP, derivedKeyID, err := deriveOpenPGPFingerprintAndKeyID(primaryBody)
	if err != nil {
		badRequest(w, errors.New("public key fingerprint or key id does not match armored public key"))
		return
	}
	fp := derivedFP
	if checkMailboxOwnership || strings.TrimSpace(req.Fingerprint) != "" {
		fp, err = normalizePGPFingerprint(req.Fingerprint)
		if err != nil {
			badRequest(w, err)
			return
		}
		if derivedFP != fp {
			badRequest(w, errors.New("public key fingerprint or key id does not match armored public key"))
			return
		}
	}
	keyID := derivedKeyID
	if checkMailboxOwnership || strings.TrimSpace(req.KeyID) != "" {
		keyID, err = normalizePGPKeyID(req.KeyID)
		if err != nil {
			badRequest(w, err)
			return
		}
		if derivedKeyID != keyID {
			badRequest(w, errors.New("public key fingerprint or key id does not match armored public key"))
			return
		}
	}
	priv := strings.TrimSpace(req.EncryptedPrivateKeyArmored)
	if priv != "" {
		if err := isEncryptedArmoredPrivateKey(priv); err != nil {
			badRequest(w, err)
			return
		}
	}
	expiresAt, err := parseOptionalRFC3339(req.ExpiresAt)
	if err != nil {
		badRequest(w, err)
		return
	}
	algo := strings.TrimSpace(req.Algorithm)
	if len(algo) > 64 {
		algo = algo[:64]
	}

	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to start transaction")
		return
	}
	defer tx.Rollback()

	var existingID string
	err = tx.QueryRowContext(r.Context(), `SELECT id FROM pgp_user_keys WHERE user_id=? AND mailbox_address=? AND fingerprint=?`, user.ID, mailboxAddress, fp).Scan(&existingID)
	if err == nil {
		respondError(w, http.StatusConflict, "pgp key with this fingerprint already exists for this mailbox")
		return
	}
	if !errors.Is(err, sql.ErrNoRows) {
		respondError(w, http.StatusInternalServerError, "failed to check existing pgp key")
		return
	}

	var existingCount int
	_ = tx.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM pgp_user_keys WHERE user_id=? AND mailbox_address=? AND revoked_at IS NULL`, user.ID, mailboxAddress).Scan(&existingCount)
	isDefault := req.IsDefault || existingCount == 0
	if isDefault {
		// Scope default reset strictly to this mailbox_address so separate mailboxes remain completely independent.
		if _, err := tx.ExecContext(r.Context(), `UPDATE pgp_user_keys SET is_default=0 WHERE user_id=? AND mailbox_address=?`, user.ID, mailboxAddress); err != nil {
			respondError(w, http.StatusInternalServerError, "failed to update default key")
			return
		}
	}
	id := newID("pgpk")
	now := a.now().UTC().Format(time.RFC3339Nano)
	_, err = tx.ExecContext(r.Context(), `INSERT INTO pgp_user_keys(id,user_id,mailbox_address,fingerprint,key_id,algorithm,public_key_armored,encrypted_private_key_armored,is_default,expires_at,revoked_at,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		id, user.ID, mailboxAddress, fp, keyID, algo, pub, priv, boolInt(isDefault), optionalTimeDBArg(expiresAt), nil, now, now)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to save pgp key")
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to save pgp key")
		return
	}
	row := a.db.QueryRowContext(r.Context(), `SELECT id,user_id,mailbox_address,fingerprint,key_id,algorithm,public_key_armored,encrypted_private_key_armored,is_default,expires_at,revoked_at,created_at,updated_at FROM pgp_user_keys WHERE id=?`, id)
	created, err := scanPGPUserKey(row)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to load created pgp key")
		return
	}
	respondJSON(w, http.StatusCreated, created)
}

func (a *App) handleUpdatePGPUserKey(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	id := chi.URLParam(r, "id")
	var req struct {
		IsDefault                  *bool   `json:"isDefault"`
		PublicKeyArmored           *string `json:"publicKeyArmored"`
		EncryptedPrivateKeyArmored *string `json:"encryptedPrivateKeyArmored"`
		Revoked                    *bool   `json:"revoked"`
	}
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, err)
		return
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to start transaction")
		return
	}
	defer tx.Rollback()

	var mailboxAddress, existingFP, existingKeyID string
	var currentPub, currentPriv string
	var currentDefault int
	var currentRevoked sql.NullString
	err = tx.QueryRowContext(r.Context(), `SELECT mailbox_address,fingerprint,key_id,public_key_armored,encrypted_private_key_armored,is_default,revoked_at FROM pgp_user_keys WHERE id=? AND user_id=?`, id, user.ID).
		Scan(&mailboxAddress, &existingFP, &existingKeyID, &currentPub, &currentPriv, &currentDefault, &currentRevoked)
	if errors.Is(err, sql.ErrNoRows) {
		respondError(w, http.StatusNotFound, "pgp key not found")
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to load pgp key")
		return
	}
	if req.PublicKeyArmored != nil {
		trimmed := strings.TrimSpace(*req.PublicKeyArmored)
		newPrimary, err := extractPrimaryPublicKeyBody(trimmed)
		if err != nil {
			badRequest(w, err)
			return
		}
		if trimmed != currentPub {
			oldPrimary, oldErr := extractPrimaryPublicKeyBody(currentPub)
			if oldErr != nil || !bytes.Equal(newPrimary, oldPrimary) {
				derivedFP, derivedKeyID, fpErr := deriveOpenPGPFingerprintAndKeyID(newPrimary)
				if fpErr != nil || derivedFP != existingFP || derivedKeyID != existingKeyID {
					badRequest(w, errors.New("public key material cannot change without matching fingerprint and key id"))
					return
				}
			}
		}
		currentPub = trimmed
	}
	if req.EncryptedPrivateKeyArmored != nil {
		trimmed := strings.TrimSpace(*req.EncryptedPrivateKeyArmored)
		if trimmed != "" {
			if err := isEncryptedArmoredPrivateKey(trimmed); err != nil {
				badRequest(w, err)
				return
			}
		}
		currentPriv = trimmed
	}
	var nextRevoked any
	if currentRevoked.Valid && strings.TrimSpace(currentRevoked.String) != "" {
		nextRevoked = currentRevoked.String
	}
	if req.Revoked != nil && *req.Revoked && nextRevoked == nil {
		nextRevoked = a.now().UTC().Format(time.RFC3339Nano)
		currentDefault = 0
	}
	if req.IsDefault != nil {
		if *req.IsDefault {
			if nextRevoked != nil {
				badRequest(w, errors.New("revoked key cannot be set as default"))
				return
			}
			if _, err := tx.ExecContext(r.Context(), `UPDATE pgp_user_keys SET is_default=0 WHERE user_id=? AND mailbox_address=?`, user.ID, mailboxAddress); err != nil {
				respondError(w, http.StatusInternalServerError, "failed to update default key")
				return
			}
			currentDefault = 1
		} else {
			currentDefault = 0
		}
	}
	now := a.now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(r.Context(), `UPDATE pgp_user_keys SET public_key_armored=?,encrypted_private_key_armored=?,is_default=?,revoked_at=?,updated_at=? WHERE id=? AND user_id=?`,
		currentPub, currentPriv, currentDefault, nextRevoked, now, id, user.ID); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to update pgp key")
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to update pgp key")
		return
	}
	row := a.db.QueryRowContext(r.Context(), `SELECT id,user_id,mailbox_address,fingerprint,key_id,algorithm,public_key_armored,encrypted_private_key_armored,is_default,expires_at,revoked_at,created_at,updated_at FROM pgp_user_keys WHERE id=?`, id)
	updated, err := scanPGPUserKey(row)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to load pgp key")
		return
	}
	respondJSON(w, http.StatusOK, updated)
}

func (a *App) handleDeletePGPUserKey(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	id := chi.URLParam(r, "id")
	res, err := a.db.ExecContext(r.Context(), `DELETE FROM pgp_user_keys WHERE id=? AND user_id=?`, id, user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to delete pgp key")
		return
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		respondError(w, http.StatusNotFound, "pgp key not found")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleListPGPContactKeys(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	emailFilter := normalizeEmail(r.URL.Query().Get("email"))
	query := `SELECT id,owner_user_id,email,display_name,fingerprint,key_id,algorithm,public_key_armored,trust_status,source,expires_at,created_at,updated_at
		FROM pgp_contact_keys WHERE owner_user_id=?`
	args := []any{user.ID}
	if emailFilter != "" {
		query += ` AND email=?`
		args = append(args, emailFilter)
	}
	query += ` ORDER BY email ASC, created_at DESC`
	rows, err := a.db.QueryContext(r.Context(), query, args...)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to load contact pgp keys")
		return
	}
	defer rows.Close()
	items := []PGPContactKey{}
	for rows.Next() {
		item, err := scanPGPContactKey(rows)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to scan contact pgp key")
			return
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to load contact pgp keys")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"items": items})
}

func scanPGPContactKey(row interface{ Scan(...any) error }) (PGPContactKey, error) {
	var k PGPContactKey
	var expiresAt sql.NullString
	var createdAt, updatedAt string
	err := row.Scan(&k.ID, &k.OwnerUserID, &k.Email, &k.DisplayName, &k.Fingerprint, &k.KeyID, &k.Algorithm, &k.PublicKeyArmored, &k.TrustStatus, &k.Source, &expiresAt, &createdAt, &updatedAt)
	if err != nil {
		return k, err
	}
	k.ExpiresAt = optionalTimeFromNull(expiresAt)
	k.CreatedAt = parseTime(createdAt)
	k.UpdatedAt = parseTime(updatedAt)
	return k, nil
}

func (a *App) handleCreatePGPContactKey(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		Email            string `json:"email"`
		DisplayName      string `json:"displayName"`
		Fingerprint      string `json:"fingerprint"`
		KeyID            string `json:"keyId"`
		Algorithm        string `json:"algorithm"`
		PublicKeyArmored string `json:"publicKeyArmored"`
		TrustStatus      string `json:"trustStatus"`
		Source           string `json:"source"`
		ExpiresAt        string `json:"expiresAt"`
		ConfirmDifferent bool   `json:"confirmDifferent"`
	}
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, err)
		return
	}
	email := normalizeEmail(req.Email)
	if email == "" || !strings.Contains(email, "@") {
		badRequest(w, errors.New("valid email is required"))
		return
	}
	fp, err := normalizePGPFingerprint(req.Fingerprint)
	if err != nil {
		badRequest(w, err)
		return
	}
	keyID, err := normalizePGPKeyID(req.KeyID)
	if err != nil {
		badRequest(w, err)
		return
	}
	pub := strings.TrimSpace(req.PublicKeyArmored)
	primaryBody, err := extractPrimaryPublicKeyBody(pub)
	if err != nil {
		badRequest(w, err)
		return
	}
	derivedFP, derivedKeyID, err := deriveOpenPGPFingerprintAndKeyID(primaryBody)
	if err != nil || derivedFP != fp || derivedKeyID != keyID {
		badRequest(w, errors.New("public key fingerprint or key id does not match armored public key"))
		return
	}
	trust := strings.TrimSpace(req.TrustStatus)
	if trust == "" {
		trust = "unverified"
	}
	if trust != "unverified" && trust != "verified" && trust != "revoked" {
		badRequest(w, errors.New("invalid trustStatus"))
		return
	}
	source := strings.TrimSpace(req.Source)
	if source == "" {
		source = "manual"
	}
	if source != "manual" && source != "attachment" && source != "autocrypt" {
		badRequest(w, errors.New("invalid source"))
		return
	}
	expiresAt, err := parseOptionalRFC3339(req.ExpiresAt)
	if err != nil {
		badRequest(w, err)
		return
	}
	algo := strings.TrimSpace(req.Algorithm)
	if len(algo) > 64 {
		algo = algo[:64]
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if len(displayName) > 255 {
		displayName = displayName[:255]
	}

	var dupID string
	err = a.db.QueryRowContext(r.Context(), `SELECT id FROM pgp_contact_keys WHERE owner_user_id=? AND email=? AND fingerprint=?`, user.ID, email, fp).Scan(&dupID)
	if err == nil {
		respondError(w, http.StatusConflict, "contact pgp key already imported")
		return
	}
	if !errors.Is(err, sql.ErrNoRows) {
		respondError(w, http.StatusInternalServerError, "failed to check contact pgp keys")
		return
	}
	// Anti-substitution check: warn explicitly before adding a different fingerprint for an existing email.
	if !req.ConfirmDifferent {
		var existingFP string
		if err := a.db.QueryRowContext(r.Context(), `SELECT fingerprint FROM pgp_contact_keys WHERE owner_user_id=? AND email=? AND trust_status<>'revoked' ORDER BY created_at DESC, id DESC LIMIT 1`, user.ID, email).Scan(&existingFP); err == nil && existingFP != fp {
			respondJSON(w, http.StatusConflict, map[string]any{
				"error":               "different key fingerprint already exists for this contact",
				"code":                "fingerprint_mismatch",
				"existingFingerprint": existingFP,
			})
			return
		}
	}

	id := newID("pgpc")
	now := a.now().UTC().Format(time.RFC3339Nano)
	_, err = a.db.ExecContext(r.Context(), `INSERT INTO pgp_contact_keys(id,owner_user_id,email,display_name,fingerprint,key_id,algorithm,public_key_armored,trust_status,source,expires_at,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		id, user.ID, email, displayName, fp, keyID, algo, pub, trust, source, optionalTimeDBArg(expiresAt), now, now)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to save contact pgp key")
		return
	}
	row := a.db.QueryRowContext(r.Context(), `SELECT id,owner_user_id,email,display_name,fingerprint,key_id,algorithm,public_key_armored,trust_status,source,expires_at,created_at,updated_at FROM pgp_contact_keys WHERE id=?`, id)
	created, err := scanPGPContactKey(row)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to load contact pgp key")
		return
	}
	respondJSON(w, http.StatusCreated, created)
}

func (a *App) handleUpdatePGPContactKey(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	id := chi.URLParam(r, "id")
	var req struct {
		DisplayName *string `json:"displayName"`
		TrustStatus *string `json:"trustStatus"`
	}
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, err)
		return
	}
	var displayName, trustStatus string
	err := a.db.QueryRowContext(r.Context(), `SELECT display_name,trust_status FROM pgp_contact_keys WHERE id=? AND owner_user_id=?`, id, user.ID).
		Scan(&displayName, &trustStatus)
	if errors.Is(err, sql.ErrNoRows) {
		respondError(w, http.StatusNotFound, "contact pgp key not found")
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to load contact pgp key")
		return
	}
	if req.DisplayName != nil {
		d := strings.TrimSpace(*req.DisplayName)
		if len(d) > 255 {
			d = d[:255]
		}
		displayName = d
	}
	if req.TrustStatus != nil {
		t := strings.TrimSpace(*req.TrustStatus)
		if t != "unverified" && t != "verified" && t != "revoked" {
			badRequest(w, errors.New("invalid trustStatus"))
			return
		}
		trustStatus = t
	}
	now := a.now().UTC().Format(time.RFC3339Nano)
	if _, err := a.db.ExecContext(r.Context(), `UPDATE pgp_contact_keys SET display_name=?,trust_status=?,updated_at=? WHERE id=? AND owner_user_id=?`,
		displayName, trustStatus, now, id, user.ID); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to update contact pgp key")
		return
	}
	row := a.db.QueryRowContext(r.Context(), `SELECT id,owner_user_id,email,display_name,fingerprint,key_id,algorithm,public_key_armored,trust_status,source,expires_at,created_at,updated_at FROM pgp_contact_keys WHERE id=?`, id)
	updated, err := scanPGPContactKey(row)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to load contact pgp key")
		return
	}
	respondJSON(w, http.StatusOK, updated)
}

func (a *App) handleDeletePGPContactKey(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	id := chi.URLParam(r, "id")
	res, err := a.db.ExecContext(r.Context(), `DELETE FROM pgp_contact_keys WHERE id=? AND owner_user_id=?`, id, user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to delete contact pgp key")
		return
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		respondError(w, http.StatusNotFound, "contact pgp key not found")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handlePGPLookup returns matching public keys STRICTLY scoped to the calling user:
// their own pgp_contact_keys and their own pgp_user_keys (never other users' keys and
// never making outbound WKD/HKP network calls).
func (a *App) handlePGPLookup(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	rawEmails := r.URL.Query().Get("emails")
	parts := strings.Split(rawEmails, ",")
	seen := map[string]struct{}{}
	emails := []string{}
	for _, p := range parts {
		e := normalizeEmail(p)
		if e == "" || !strings.Contains(e, "@") {
			continue
		}
		if _, ok := seen[e]; ok {
			continue
		}
		seen[e] = struct{}{}
		emails = append(emails, e)
		if len(emails) >= 50 {
			break
		}
	}
	items := []pgpLookupEntry{}
	for _, email := range emails {
		// 1. Contact keys imported by this user
		rows, err := a.db.QueryContext(r.Context(), `SELECT email,display_name,fingerprint,key_id,algorithm,public_key_armored,trust_status,source,expires_at
			FROM pgp_contact_keys WHERE owner_user_id=? AND email=? ORDER BY CASE trust_status WHEN 'verified' THEN 0 WHEN 'unverified' THEN 1 ELSE 2 END, created_at DESC`, user.ID, email)
		if err == nil {
			for rows.Next() {
				var entry pgpLookupEntry
				var exp sql.NullString
				if scanErr := rows.Scan(&entry.Email, &entry.DisplayName, &entry.Fingerprint, &entry.KeyID, &entry.Algorithm, &entry.PublicKeyArmored, &entry.TrustStatus, &entry.Source, &exp); scanErr == nil {
					entry.ExpiresAt = optionalTimeFromNull(exp)
					items = append(items, entry)
				}
			}
			_ = rows.Close()
		}
		// 2. Calling user's own key bound to that exact email (for self-send across aliases/mailboxes)
		ownRows, err := a.db.QueryContext(r.Context(), `SELECT mailbox_address,fingerprint,key_id,algorithm,public_key_armored,expires_at,revoked_at
			FROM pgp_user_keys WHERE user_id=? AND mailbox_address=? ORDER BY is_default DESC, created_at DESC`, user.ID, email)
		if err == nil {
			for ownRows.Next() {
				var entry pgpLookupEntry
				var exp, rev sql.NullString
				if scanErr := ownRows.Scan(&entry.Email, &entry.Fingerprint, &entry.KeyID, &entry.Algorithm, &entry.PublicKeyArmored, &exp, &rev); scanErr == nil {
					entry.ExpiresAt = optionalTimeFromNull(exp)
					entry.Source = "manual"
					entry.IsOwnKey = true
					if rev.Valid && strings.TrimSpace(rev.String) != "" {
						entry.TrustStatus = "revoked"
					} else {
						entry.TrustStatus = "verified"
					}
					items = append(items, entry)
				}
			}
			_ = ownRows.Close()
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *App) handleMailMessageRaw(w http.ResponseWriter, r *http.Request) {
	msg, err := a.loadMessageForReadRequest(r, chi.URLParam(r, "id"), false)
	if err != nil {
		respondError(w, http.StatusNotFound, "message not found")
		return
	}
	var external int
	if err := a.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM external_imap_messages WHERE local_message_id=?`, msg.ID).Scan(&external); err != nil || external > 0 {
		respondError(w, http.StatusNotFound, "message not found")
		return
	}
	access, err := a.mailboxReadAccessWithID(r, msg.MailboxID)
	if err != nil {
		respondError(w, http.StatusNotFound, "message not found")
		return
	}
	if !access.Owner && !access.AllowAttachments {
		respondError(w, http.StatusForbidden, "attachment access denied for shared mailbox")
		return
	}
	var rawPath string
	if err := a.db.QueryRowContext(r.Context(), `SELECT COALESCE(raw_path,'') FROM messages WHERE id=?`, msg.ID).Scan(&rawPath); err != nil || strings.TrimSpace(rawPath) == "" {
		respondError(w, http.StatusNotFound, "raw message not available")
		return
	}
	ok, err := a.pathIsUnderMaildirRoot(rawPath)
	if err != nil || !ok {
		respondError(w, http.StatusNotFound, "raw message not available")
		return
	}
	info, err := os.Stat(rawPath)
	if err != nil || info.IsDir() {
		respondError(w, http.StatusNotFound, "raw message not available")
		return
	}
	if info.Size() > maxPGPRawMessageBytes {
		respondError(w, http.StatusRequestEntityTooLarge, "raw message exceeds size limit")
		return
	}
	f, err := os.Open(rawPath)
	if err != nil {
		respondError(w, http.StatusNotFound, "raw message not available")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("Content-Disposition", `attachment; filename="message.eml"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, io.LimitReader(f, maxPGPRawMessageBytes))
}

func detectInlinePGPType(bodyText string) string {
	if strings.Contains(bodyText, "-----BEGIN PGP MESSAGE-----") && strings.Contains(bodyText, "-----END PGP MESSAGE-----") {
		return "inline_encrypted"
	}
	if strings.Contains(bodyText, "-----BEGIN PGP SIGNED MESSAGE-----") && strings.Contains(bodyText, "-----END PGP SIGNATURE-----") {
		return "inline_signed"
	}
	return ""
}

func validatePGPComposeInput(mode, contentType, rawBody string) (string, error) {
	mode = strings.TrimSpace(mode)
	if mode == "" {
		return "", nil
	}
	if len(rawBody) == 0 || len(rawBody) > maxPGPComposeBytes {
		return "", errors.New("invalid pgp payload size")
	}
	if strings.ContainsAny(contentType, "\r\n") {
		return "", errors.New("invalid pgp content type header")
	}
	ctLower := strings.ToLower(strings.TrimSpace(contentType))
	switch mode {
	case "mime_encrypted":
		if !strings.HasPrefix(ctLower, "multipart/encrypted") || !strings.Contains(ctLower, "application/pgp-encrypted") {
			return "", errors.New("mime_encrypted requires multipart/encrypted content type")
		}
		if !strings.Contains(rawBody, "-----BEGIN PGP MESSAGE-----") {
			return "", errors.New("encrypted mime payload is missing pgp message armor")
		}
		return "encrypted", nil
	case "mime_signed":
		if !strings.HasPrefix(ctLower, "multipart/signed") || !strings.Contains(ctLower, "application/pgp-signature") {
			return "", errors.New("mime_signed requires multipart/signed content type")
		}
		if !strings.Contains(rawBody, "-----BEGIN PGP SIGNATURE-----") {
			return "", errors.New("signed mime payload is missing pgp signature armor")
		}
		return "signed", nil
	case "inline_encrypted":
		if !strings.HasPrefix(ctLower, "text/plain") {
			return "", errors.New("inline_encrypted requires text/plain content type")
		}
		if detectInlinePGPType(rawBody) != "inline_encrypted" {
			return "", errors.New("inline_encrypted payload is missing pgp message armor")
		}
		return "inline_encrypted", nil
	case "inline_signed":
		if !strings.HasPrefix(ctLower, "text/plain") {
			return "", errors.New("inline_signed requires text/plain content type")
		}
		if detectInlinePGPType(rawBody) != "inline_signed" {
			return "", errors.New("inline_signed payload is missing pgp signed armor")
		}
		return "inline_signed", nil
	default:
		return "", errors.New("unsupported pgpMode")
	}
}

func isPGPMIMEEncryptedHeader(mediaType string, params map[string]string) bool {
	return strings.EqualFold(mediaType, "multipart/encrypted") && strings.EqualFold(strings.TrimSpace(params["protocol"]), "application/pgp-encrypted")
}

func isPGPMIMESignedHeader(mediaType string, params map[string]string) bool {
	return strings.EqualFold(mediaType, "multipart/signed") && strings.EqualFold(strings.TrimSpace(params["protocol"]), "application/pgp-signature")
}

func normalizeAutocryptHeader(value string) string {
	cleaned := strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(value))
	if len(cleaned) > 16*1024 {
		return ""
	}
	return cleaned
}

func stripTrailingCRLFBytes(b []byte) []byte {
	return bytes.TrimRight(b, "\r\n")
}
