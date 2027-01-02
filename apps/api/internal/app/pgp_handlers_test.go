package app

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildTestArmor(blockType string, packet []byte) string {
	b64 := base64.StdEncoding.EncodeToString(packet)
	crc := openPGPCRC24(packet)
	crcBytes := []byte{byte(crc >> 16), byte(crc >> 8), byte(crc)}
	crcLine := "=" + base64.StdEncoding.EncodeToString(crcBytes)
	return "-----BEGIN PGP " + blockType + "-----\n\n" + b64 + "\n" + crcLine + "\n-----END PGP " + blockType + "-----"
}

func makeTestPacket(tag byte, body []byte) []byte {
	out := make([]byte, 0, 2+len(body))
	out = append(out, 0xC0|(tag&0x3f))
	out = append(out, byte(len(body)))
	out = append(out, body...)
	return out
}

func makeV4Ed25519SecretBody(s2kUsage byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(4)
	buf.Write([]byte{0, 0, 0, 1})
	buf.WriteByte(22)
	oid := []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01}
	buf.WriteByte(byte(len(oid)))
	buf.Write(oid)
	var bits [2]byte
	binary.BigEndian.PutUint16(bits[:], 263)
	buf.Write(bits[:])
	buf.WriteByte(0x40)
	buf.Write(make([]byte, 32))
	buf.WriteByte(s2kUsage)
	if s2kUsage != 0 {
		buf.Write([]byte{9, 3, 8, 1, 2, 3, 4, 5, 6, 7, 8, 96})
	}
	return buf.Bytes()
}

func TestPGPEncryptedPrivateKeyGuard(t *testing.T) {
	t.Parallel()
	plainArmor := buildTestArmor("PRIVATE KEY BLOCK", makeTestPacket(5, makeV4Ed25519SecretBody(0)))
	if err := isEncryptedArmoredPrivateKey(plainArmor); err == nil {
		t.Fatal("expected unencrypted private key (s2kUsage=0) to be rejected")
	}
	encArmor := buildTestArmor("PRIVATE KEY BLOCK", makeTestPacket(5, makeV4Ed25519SecretBody(254)))
	if err := isEncryptedArmoredPrivateKey(encArmor); err != nil {
		t.Fatalf("expected encrypted private key (s2kUsage=254) to pass, got: %v", err)
	}
	mixed := append(makeTestPacket(5, makeV4Ed25519SecretBody(254)), makeTestPacket(7, makeV4Ed25519SecretBody(0))...)
	if err := isEncryptedArmoredPrivateKey(buildTestArmor("PRIVATE KEY BLOCK", mixed)); err == nil {
		t.Fatal("expected mixed key with plaintext subkey to be rejected")
	}
	if err := isEncryptedArmoredPrivateKey(buildTestArmor("PRIVATE KEY BLOCK", makeTestPacket(5, makeV4Ed25519SecretBody(7)))); err == nil {
		t.Fatal("expected private key with unsupported s2kUsage to be rejected")
	}
	badCRC := "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + base64.StdEncoding.EncodeToString(makeTestPacket(6, []byte{4, 0, 0, 0, 1, 22})) + "\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----"
	if err := isValidArmoredPublicKey(badCRC); err == nil {
		t.Fatal("expected armor with invalid CRC-24 to be rejected")
	}
	pubWithSecret := append(makeTestPacket(6, []byte{4, 0, 0, 0, 1, 22}), makeTestPacket(7, makeV4Ed25519SecretBody(254))...)
	if err := isValidArmoredPublicKey(buildTestArmor("PUBLIC KEY BLOCK", pubWithSecret)); err == nil {
		t.Fatal("expected public key block containing secret subkey packet to be rejected")
	}
	multiBlock := buildTestArmor("PUBLIC KEY BLOCK", makeTestPacket(6, []byte{4, 0, 0, 0, 1, 22})) + "\n" + buildTestArmor("PUBLIC KEY BLOCK", makeTestPacket(6, []byte{4, 0, 0, 0, 1, 22}))
	if err := isValidArmoredPublicKey(multiBlock); err == nil {
		t.Fatal("expected multiple armor blocks to be rejected")
	}
}

func TestBuildMIMEPassesRawPGPVerbatim(t *testing.T) {
	t.Parallel()
	rawBody := "--b1\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--b1\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nZm9v\r\n-----END PGP MESSAGE-----\r\n--b1--\r\n"
	ct := `multipart/encrypted; protocol="application/pgp-encrypted"; boundary="b1"`
	out, err := BuildMIME(MIMEMessage{
		From:           "k@alpha.test",
		To:             []string{"peer@example.com"},
		Subject:        "...",
		MessageID:      "<m1@alpha.test>",
		Date:           time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC),
		PGPContentType: ct,
		RawPGPBody:     rawBody,
		Autocrypt:      "addr=k@alpha.test; prefer-encrypt=mutual; keydata=AAA",
	})
	if err != nil {
		t.Fatalf("BuildMIME failed: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "Content-Type: "+ct+"\r\n") {
		t.Fatalf("missing PGP Content-Type header in:\n%s", s)
	}
	if !strings.Contains(s, "Autocrypt: addr=k@alpha.test") {
		t.Fatalf("missing Autocrypt header in:\n%s", s)
	}
	if !strings.Contains(s, "\r\n\r\n"+rawBody) {
		t.Fatalf("raw PGP body was altered:\n%s", s)
	}
}

func TestParseMaildirPGPMIME(t *testing.T) {
	a := newTestApp(t)
	rawEnc := strings.Join([]string{
		"From: alice@example.com",
		"To: k@alpha.test",
		"Subject: ...",
		"Message-Id: <enc1@example.com>",
		"Date: Tue, 29 Dec 2026 10:00:00 +0000",
		"MIME-Version: 1.0",
		`Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="enc"`,
		"",
		"--enc",
		"Content-Type: application/pgp-encrypted",
		"",
		"Version: 1",
		"--enc",
		`Content-Type: application/octet-stream; name="encrypted.asc"`,
		"",
		"-----BEGIN PGP MESSAGE-----",
		"",
		"Zm9v",
		"-----END PGP MESSAGE-----",
		"--enc--",
	}, "\r\n")
	msg, atts, err := a.parseMaildirMessage([]byte(rawEnc), "k@alpha.test")
	if err != nil {
		t.Fatalf("parseMaildirMessage encrypted failed: %v", err)
	}
	if msg.PGPType != "encrypted" {
		t.Fatalf("expected pgpType=encrypted, got %q", msg.PGPType)
	}
	if len(atts) != 0 {
		t.Fatalf("expected 0 exposed attachments for PGP/MIME encrypted mail, got %d", len(atts))
	}
	if msg.BodyText != "" || msg.BodyHTML != "" {
		t.Fatalf("expected empty plaintext body for encrypted mail")
	}

	rawSig := strings.Join([]string{
		"From: bob@example.com",
		"To: k@alpha.test",
		"Subject: Signed",
		"Message-Id: <sig1@example.com>",
		"Date: Tue, 29 Dec 2026 10:00:00 +0000",
		"MIME-Version: 1.0",
		`Content-Type: multipart/signed; micalg=pgp-sha256; protocol="application/pgp-signature"; boundary="sig"`,
		"",
		"--sig",
		"Content-Type: text/plain; charset=utf-8",
		"",
		"Hello signed world",
		"--sig",
		`Content-Type: application/pgp-signature; name="signature.asc"`,
		"",
		"-----BEGIN PGP SIGNATURE-----",
		"",
		"YmFy",
		"-----END PGP SIGNATURE-----",
		"--sig--",
	}, "\r\n")
	smsg, satts, err := a.parseMaildirMessage([]byte(rawSig), "k@alpha.test")
	if err != nil {
		t.Fatalf("parseMaildirMessage signed failed: %v", err)
	}
	if smsg.PGPType != "signed" {
		t.Fatalf("expected pgpType=signed, got %q", smsg.PGPType)
	}
	if len(satts) != 0 {
		t.Fatalf("expected signature.asc stripped from normal attachments, got %d", len(satts))
	}
	if !strings.Contains(smsg.BodyText, "Hello signed world") {
		t.Fatalf("expected signed text fallback, got %q", smsg.BodyText)
	}
}

func TestPGPEndpointsIsolationLookupAndRaw(t *testing.T) {
	const secret = "test-pgp-gateway-secret-32bytes!!"
	dir := newTestDir(t)
	maildir := filepath.Join(dir, "maildir")
	if err := os.MkdirAll(maildir, 0700); err != nil {
		t.Fatal(err)
	}
	a := newTestAppWithConfig(t, Config{
		Addr:              ":0",
		DBPath:            filepath.Join(dir, "keaidang.db"),
		DataDir:           filepath.Join(dir, "data"),
		MaildirRoot:       maildir,
		CookieName:        "keaidang_test",
		SessionTTLHours:   24,
		AdminEmail:        "admin@keaidang.local",
		AdminPassword:     "ChangeMe123!",
		PublicHostname:    "mail.example.test",
		PublicBaseURL:     "http://localhost:5173",
		AllowInsecureHTTP: true,
		GatewaySecret:     secret,
	})
	router := a.Router()
	ctx := context.Background()

	// Provision two separate users via gateway HMAC auth.
	call := func(method, path, userEmail string, payload any) *httptest.ResponseRecorder {
		var body []byte
		if payload != nil {
			body, _ = json.Marshal(payload)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("X-Keaidang-Ensure-User", "true")
		signGatewayTestReq(t, req, secret, userEmail, "user", body)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	pub1 := buildTestArmor("PUBLIC KEY BLOCK", makeTestPacket(6, []byte{4, 0, 0, 0, 1, 22}))
	pubOther := buildTestArmor("PUBLIC KEY BLOCK", makeTestPacket(6, []byte{4, 0, 0, 0, 2, 22}))
	encPriv1 := buildTestArmor("PRIVATE KEY BLOCK", makeTestPacket(5, makeV4Ed25519SecretBody(254)))
	plainPriv := buildTestArmor("PRIVATE KEY BLOCK", makeTestPacket(5, makeV4Ed25519SecretBody(0)))
	pub1Body, err := extractPrimaryPublicKeyBody(pub1)
	if err != nil {
		t.Fatal(err)
	}
	fp1, keyID1, err := deriveOpenPGPFingerprintAndKeyID(pub1Body)
	if err != nil {
		t.Fatal(err)
	}
	pubOtherBody, err := extractPrimaryPublicKeyBody(pubOther)
	if err != nil {
		t.Fatal(err)
	}
	fp2, keyID2, err := deriveOpenPGPFingerprintAndKeyID(pubOtherBody)
	if err != nil {
		t.Fatal(err)
	}

	// Provision alice and her owned mailboxes k@alpha.test / k@beta.test.
	if rec := call(http.MethodGet, "/api/me", "alice@alpha.test", nil); rec.Code != http.StatusOK {
		t.Fatalf("provision alice failed: %d %s", rec.Code, rec.Body.String())
	}
	var aliceID string
	if err := a.db.QueryRowContext(ctx, `SELECT id FROM users WHERE email=?`, "alice@alpha.test").Scan(&aliceID); err != nil {
		t.Fatal(err)
	}
	seedNow := time.Now().UTC().Format(time.RFC3339Nano)
	domID := newID("dom")
	domBetaID := newID("dom")
	for _, d := range []struct{ id, name string }{{domID, "alpha.test"}, {domBetaID, "beta.test"}} {
		if _, err := a.db.ExecContext(ctx, `INSERT INTO domains(id,name,status,dkim_selector,dkim_public_key,dkim_private_key,dns_status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)`, d.id, d.name, "active", "lanqin", "", "", "unchecked", seedNow, seedNow); err != nil {
			t.Fatal(err)
		}
	}
	for _, mb := range []struct{ dom, local, addr string }{{domID, "k", "k@alpha.test"}, {domBetaID, "k", "k@beta.test"}} {
		if _, err := a.db.ExecContext(ctx, `INSERT INTO mailboxes(id,user_id,domain_id,local_part,address,display_name,password_hash,quota_mb,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, newID("mbx"), aliceID, mb.dom, mb.local, mb.addr, mb.addr, "", 1024, "active", seedNow, seedNow); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Plaintext private key MUST be rejected with 400.
	recPlain := call(http.MethodPost, "/api/me/pgp/keys", "alice@alpha.test", map[string]any{
		"mailboxAddress":             "k@alpha.test",
		"fingerprint":                fp1,
		"keyId":                      keyID1,
		"algorithm":                  "ecc_curve25519",
		"publicKeyArmored":           pub1,
		"encryptedPrivateKeyArmored": plainPriv,
	})
	if recPlain.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for plaintext private key, got %d: %s", recPlain.Code, recPlain.Body.String())
	}

	// 1a. Mismatched fingerprint metadata on create MUST be rejected with 400.
	recBadMeta := call(http.MethodPost, "/api/me/pgp/keys", "alice@alpha.test", map[string]any{
		"mailboxAddress":   "k@alpha.test",
		"fingerprint":      strings.Repeat("A", 40),
		"keyId":            keyID1,
		"algorithm":        "ecc_curve25519",
		"publicKeyArmored": pub1,
	})
	if recBadMeta.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched fingerprint metadata on create, got %d: %s", recBadMeta.Code, recBadMeta.Body.String())
	}

	// 1b. Binding a key to another user's mailbox MUST be rejected with 403.
	recForeign := call(http.MethodPost, "/api/me/pgp/keys", "bob@alpha.test", map[string]any{
		"mailboxAddress":   "k@alpha.test",
		"fingerprint":      fp1,
		"keyId":            keyID1,
		"algorithm":        "ecc_curve25519",
		"publicKeyArmored": pub1,
	})
	if recForeign.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign mailbox pgp key, got %d: %s", recForeign.Code, recForeign.Body.String())
	}

	// 2. Two mailboxes under the same user each keep their own independent default key.
	var firstKeyID string
	for idx, item := range []struct{ addr, fp, keyID, pub string }{
		{"k@alpha.test", fp1, keyID1, pub1},
		{"k@beta.test", fp2, keyID2, pubOther},
	} {
		rec := call(http.MethodPost, "/api/me/pgp/keys", "alice@alpha.test", map[string]any{
			"mailboxAddress":             item.addr,
			"fingerprint":                item.fp,
			"keyId":                      item.keyID,
			"algorithm":                  "ecc_curve25519",
			"publicKeyArmored":           item.pub,
			"encryptedPrivateKeyArmored": encPriv1,
			"isDefault":                  true,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create key %s failed: %d %s", item.addr, rec.Code, rec.Body.String())
		}
		if idx == 0 {
			var created PGPUserKey
			if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
				t.Fatal(err)
			}
			firstKeyID = created.ID
		}
	}
	// Reject replacing public key primary packet material with a mismatched key.
	recSwap := call(http.MethodPost, "/api/me/pgp/keys/"+firstKeyID, "alice@alpha.test", map[string]any{
		"publicKeyArmored": pubOther,
	})
	if recSwap.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when replacing pgp primary key material, got %d: %s", recSwap.Code, recSwap.Body.String())
	}
	var defaultCount int
	if err := a.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pgp_user_keys WHERE is_default=1`).Scan(&defaultCount); err != nil {
		t.Fatal(err)
	}
	if defaultCount != 2 {
		t.Fatalf("expected 2 independent mailbox defaults, got %d", defaultCount)
	}

	// 3. Another user looking up k@beta.test MUST NOT see alice's key.
	recLookup := call(http.MethodGet, "/api/me/pgp/lookup?emails=k@beta.test", "bob@alpha.test", nil)
	if recLookup.Code != http.StatusOK || strings.Contains(recLookup.Body.String(), fp2) {
		t.Fatalf("privacy leak: bob saw alice's key: %d %s", recLookup.Code, recLookup.Body.String())
	}

	// 4. Anti-substitution check on contact keys.
	recC1 := call(http.MethodPost, "/api/me/pgp/contacts", "alice@alpha.test", map[string]any{
		"email":            "peer@example.com",
		"fingerprint":      fp1,
		"keyId":            keyID1,
		"algorithm":        "ecc_curve25519",
		"publicKeyArmored": pub1,
	})
	if recC1.Code != http.StatusCreated {
		t.Fatalf("create contact key failed: %d %s", recC1.Code, recC1.Body.String())
	}
	recC2 := call(http.MethodPost, "/api/me/pgp/contacts", "alice@alpha.test", map[string]any{
		"email":            "peer@example.com",
		"fingerprint":      fp2,
		"keyId":            keyID2,
		"algorithm":        "ecc_curve25519",
		"publicKeyArmored": pubOther,
	})
	if recC2.Code != http.StatusConflict || !strings.Contains(recC2.Body.String(), "fingerprint_mismatch") {
		t.Fatalf("expected 409 fingerprint_mismatch, got %d: %s", recC2.Code, recC2.Body.String())
	}

	// 5. Raw message endpoint returns exact Maildir bytes only to the owner.
	mbID := newID("mbx")
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = a.db.ExecContext(ctx, `INSERT INTO mailboxes(id,user_id,domain_id,local_part,address,display_name,password_hash,quota_mb,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, mbID, aliceID, domID, "alice", "alice@alpha.test", "Alice", "", 1024, "active", now, now)
	if err != nil {
		t.Fatal(err)
	}
	folderID, err := a.ensureFolder(ctx, mbID, "Inbox")
	if err != nil {
		t.Fatal(err)
	}
	rawContent := "From: peer@example.com\r\nTo: alice@alpha.test\r\nSubject: ...\r\n\r\nciphertext\r\n"
	rawFile := filepath.Join(maildir, "raw-test.eml")
	if err := os.WriteFile(rawFile, []byte(rawContent), 0600); err != nil {
		t.Fatal(err)
	}
	msgID, err := a.insertMessage(ctx, storedMessage{
		MailboxID:  mbID,
		FolderID:   folderID,
		MessageUID: newID("uid"),
		MessageID:  "<raw1@example.com>",
		Subject:    "...",
		From:       "peer@example.com",
		To:         []string{"alice@alpha.test"},
		SentAt:     time.Now().UTC(),
		ReceivedAt: time.Now().UTC(),
		Snippet:    "[Encrypted Message]",
		RawPath:    rawFile,
		PGPType:    "encrypted",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	recRaw := call(http.MethodGet, "/api/mail/messages/"+msgID+"/raw", "alice@alpha.test", nil)
	if recRaw.Code != http.StatusOK || recRaw.Body.String() != rawContent {
		t.Fatalf("raw endpoint mismatch: %d %q", recRaw.Code, recRaw.Body.String())
	}
	recRawBob := call(http.MethodGet, "/api/mail/messages/"+msgID+"/raw", "bob@alpha.test", nil)
	if recRawBob.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for non-owner raw fetch, got %d", recRawBob.Code)
	}
	// Shared mailbox with allow_attachments=0 MUST return 403 for raw fetch.
	var bobID string
	if err := a.db.QueryRowContext(ctx, `SELECT id FROM users WHERE email=?`, "bob@alpha.test").Scan(&bobID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.ExecContext(ctx, `INSERT INTO mailbox_shares(id,mailbox_id,owner_user_id,shared_with_user_id,scope,allow_attachments,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`, newID("shr"), mbID, aliceID, bobID, "all", 0, now, now); err != nil {
		t.Fatal(err)
	}
	recRawSharedDenied := call(http.MethodGet, "/api/mail/messages/"+msgID+"/raw", "bob@alpha.test", nil)
	if recRawSharedDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for shared mailbox raw fetch without allow_attachments, got %d: %s", recRawSharedDenied.Code, recRawSharedDenied.Body.String())
	}

	// 6. Contact keys enforce the schema's source CHECK constraint (discovered keys save as "manual").
	recBadSrc := call(http.MethodPost, "/api/me/pgp/contacts", "alice@alpha.test", map[string]any{
		"email":            "peer-wkd@example.com",
		"fingerprint":      fp1,
		"keyId":            keyID1,
		"algorithm":        "ecc_curve25519",
		"publicKeyArmored": pub1,
		"source":           "wkd",
	})
	if recBadSrc.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported contact source, got %d %s", recBadSrc.Code, recBadSrc.Body.String())
	}

	// 7. Machine-only POST /api/internal/pgp/keys creates key for remote mailbox under ownerEmail.
	callMachine := func(payload any) *httptest.ResponseRecorder {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/internal/pgp/keys", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		signGatewayTestReq(t, req, secret, "", "", body)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	if rec := call(http.MethodPost, "/api/internal/pgp/keys", "alice@alpha.test", map[string]any{
		"ownerEmail":       "alice@alpha.test",
		"mailboxAddress":   "remote@secondary.test",
		"publicKeyArmored": pub1,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Act-As call to internal pgp keys, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := callMachine(map[string]any{
		"ownerEmail":       "missing@alpha.test",
		"mailboxAddress":   "remote@secondary.test",
		"publicKeyArmored": pub1,
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown ownerEmail, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := callMachine(map[string]any{
		"ownerEmail":                 "alice@alpha.test",
		"mailboxAddress":             "remote@secondary.test",
		"publicKeyArmored":           pub1,
		"encryptedPrivateKeyArmored": plainPriv,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for plaintext private key on internal pgp keys, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := callMachine(map[string]any{
		"ownerEmail":                 "alice@alpha.test",
		"mailboxAddress":             "remote@secondary.test",
		"publicKeyArmored":           pub1,
		"encryptedPrivateKeyArmored": encPriv1,
		"isDefault":                  true,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for internal pgp key creation, got %d: %s", rec.Code, rec.Body.String())
	}
	var remoteKeyCount int
	if err := a.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pgp_user_keys WHERE user_id=? AND mailbox_address=?`, aliceID, "remote@secondary.test").Scan(&remoteKeyCount); err != nil || remoteKeyCount != 1 {
		t.Fatalf("expected 1 remote pgp key under alice, got %d err=%v", remoteKeyCount, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPGPDiscoverHelpersAndHandler(t *testing.T) {
	// GnuPG WKD vector for "joe.doe"
	sum := sha1.Sum([]byte("joe.doe"))
	if got := zBase32Encode(sum[:]); got != "iy9q119eutrkn8s1mk4r39qejnbu3n5q" {
		t.Fatalf("unexpected zBase32 vector: %s", got)
	}

	// SSRF / query validation
	for _, bad := range []string{"", "not-valid", "alice@localhost", "alice@127.0.0.1", "alice@foo.local", "alice@bar.internal", "alice@foo.invalid", "alice@bar.onion", "1234"} {
		if _, ok := parsePGPDiscoverQuery(bad); ok {
			t.Fatalf("expected invalid query to be rejected: %q", bad)
		}
	}
	if q, ok := parsePGPDiscoverQuery("Alice@Example.TEST"); !ok || q.QueryType != "email" || q.Query != "alice@example.test" {
		t.Fatalf("unexpected email parse: %+v ok=%v", q, ok)
	}
	if q, ok := parsePGPDiscoverQuery("0x0123456789abcdef0123456789abcdef01234567"); !ok || q.QueryType != "fingerprint" {
		t.Fatalf("unexpected fingerprint parse: %+v ok=%v", q, ok)
	}
	if q, ok := parsePGPDiscoverQuery("0123456789abcdef"); !ok || q.QueryType != "keyid" {
		t.Fatalf("unexpected keyid parse: %+v ok=%v", q, ok)
	}
	for _, ip := range []string{"0.0.0.1", "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "169.254.169.254", "192.0.2.1", "198.18.0.1", "203.0.113.1", "240.0.0.1", "::1", "::ffff:127.0.0.1", "64:ff9b::1", "2001:db8::1"} {
		if isPublicPGPDiscoverIP(net.ParseIP(ip)) {
			t.Fatalf("expected non-public IP to be blocked: %s", ip)
		}
	}
	if !isPublicPGPDiscoverIP(net.ParseIP("1.1.1.1")) {
		t.Fatal("expected 1.1.1.1 to be allowed")
	}

	// Handler integration with mocked HTTP client
	origClient := pgpDiscoverHTTPClient
	t.Cleanup(func() { pgpDiscoverHTTPClient = origClient })
	sampleArmor := buildTestArmor("PUBLIC KEY BLOCK", makeTestPacket(6, []byte{4, 0, 0, 0, 1, 22, 1, 2}))
	binaryBytes := makeTestPacket(6, []byte{4, 0, 0, 0, 1, 22, 1, 2})
	binaryHex := hex.EncodeToString(binaryBytes)
	pgpDiscoverHTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			u := r.URL.String()
			resp := func(code int, body []byte) *http.Response {
				rec := httptest.NewRecorder()
				rec.WriteHeader(code)
				_, _ = rec.Write(body)
				return rec.Result()
			}
			switch {
			case strings.HasPrefix(u, "https://openpgpkey.example.test/"):
				return resp(http.StatusNotFound, nil), nil
			case strings.HasPrefix(u, "https://example.test/.well-known/openpgpkey/hu/"):
				return resp(http.StatusOK, binaryBytes), nil
			case strings.HasPrefix(u, "https://keys.openpgp.org/vks/v1/by-email/"):
				return resp(http.StatusOK, []byte(sampleArmor)), nil
			case strings.Contains(u, "keyserver.ubuntu.com/pks/lookup?op=index"):
				return resp(http.StatusOK, []byte("pub:0123456789ABCDEF:1:4096:1700000000::\n")), nil
			case strings.Contains(u, "keyserver.ubuntu.com/pks/lookup?op=get"):
				return resp(http.StatusOK, []byte(sampleArmor)), nil
			case strings.HasPrefix(u, "https://cloudflare-dns.com/dns-query?"):
				return resp(http.StatusOK, []byte(`{"Answer":[{"type":61,"data":"\\# 10 `+binaryHex+`"}]}`)), nil
			default:
				return resp(http.StatusNotFound, nil), nil
			}
		}),
	}

	a := &App{}
	req := httptest.NewRequest(http.MethodGet, "/api/me/pgp/discover?q=alice@example.test&sources=wkd,openpgp,hkp,dane", nil)
	req = req.WithContext(context.WithValue(req.Context(), userContextKey, &User{ID: "u1", Email: "alice@alpha.test"}))
	rec := httptest.NewRecorder()
	a.handlePGPDiscover(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Items []pgpDiscoverItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, it := range payload.Items {
		found[it.Source] = true
	}
	for _, src := range []string{"wkd", "openpgp", "hkp", "dane"} {
		if !found[src] {
			t.Fatalf("missing source %s in response: %+v", src, payload.Items)
		}
	}
	// Rate limit: 30/min per user.
	for i := 1; i < pgpDiscoverRateLimit; i++ {
		r2 := httptest.NewRequest(http.MethodGet, "/api/me/pgp/discover?q=alice@example.test&sources=openpgp", nil)
		r2 = r2.WithContext(context.WithValue(r2.Context(), userContextKey, &User{ID: "u1", Email: "alice@alpha.test"}))
		w2 := httptest.NewRecorder()
		a.handlePGPDiscover(w2, r2)
		if w2.Code != http.StatusOK {
			t.Fatalf("discover request %d failed: %d", i+1, w2.Code)
		}
	}
	rOver := httptest.NewRequest(http.MethodGet, "/api/me/pgp/discover?q=alice@example.test&sources=openpgp", nil)
	rOver = rOver.WithContext(context.WithValue(rOver.Context(), userContextKey, &User{ID: "u1", Email: "alice@alpha.test"}))
	wOver := httptest.NewRecorder()
	a.handlePGPDiscover(wOver, rOver)
	if wOver.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after %d discover requests, got %d", pgpDiscoverRateLimit, wOver.Code)
	}
}

func TestPGPPublishHandler(t *testing.T) {
	origClient := pgpDiscoverHTTPClient
	t.Cleanup(func() { pgpDiscoverHTTPClient = origClient })

	samplePub := buildTestArmor("PUBLIC KEY BLOCK", makeTestPacket(6, []byte{4, 0, 0, 0, 1, 22, 1, 2}))
	samplePriv := buildTestArmor("PRIVATE KEY BLOCK", makeTestPacket(5, []byte{4, 0, 0, 0, 1, 22, 1, 2}))

	verifyCalls := 0
	var lastVerifiedAddrs []string
	uploadStatus := http.StatusOK
	uploadBody := `{"key_fpr":"0123456789abcdef0123456789abcdef01234567","token":"tok_1","status":{"alice@example.test":"unpublished","victim@example.test":"unpublished"}}`
	pgpDiscoverHTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "application/json")
			switch r.URL.String() {
			case "https://keys.openpgp.org/vks/v1/upload":
				rec.WriteHeader(uploadStatus)
				_, _ = rec.WriteString(uploadBody)
			case "https://keys.openpgp.org/vks/v1/request-verify":
				verifyCalls++
				var p struct {
					Addresses []string `json:"addresses"`
				}
				_ = json.NewDecoder(r.Body).Decode(&p)
				lastVerifiedAddrs = p.Addresses
				rec.WriteHeader(http.StatusOK)
				_, _ = rec.WriteString(`{"key_fpr":"0123456789abcdef0123456789abcdef01234567","token":"tok_1","status":{"alice@example.test":"pending"}}`)
			default:
				rec.WriteHeader(http.StatusNotFound)
			}
			return rec.Result(), nil
		}),
	}

	a := newTestApp(t)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := a.db.Exec(`INSERT INTO users(id,email,display_name,role,password_hash,disabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`, "u1", "alice@alpha.test", "Alice", "user", "x", 0, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`INSERT INTO domains(id,name,status,dkim_selector,dkim_public_key,dkim_private_key,dns_status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)`, "dom_pub", "example.test", "active", "lanqin", "", "", "unchecked", now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`INSERT INTO mailboxes(id,user_id,domain_id,local_part,address,display_name,password_hash,quota_mb,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, "mbx_pub", "u1", "dom_pub", "alice", "alice@example.test", "Alice", "", 1024, "active", now, now); err != nil {
		t.Fatal(err)
	}
	callPublish := func(body map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/me/pgp/publish", bytes.NewReader(raw))
		req = req.WithContext(context.WithValue(req.Context(), userContextKey, &User{ID: "u1", Email: "alice@alpha.test"}))
		rec := httptest.NewRecorder()
		a.handlePGPPublish(rec, req)
		return rec
	}

	// Reject private key
	if rec := callPublish(map[string]any{"publicKeyArmored": samplePriv}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for private key, got %d: %s", rec.Code, rec.Body.String())
	}

	// Reject explicit unowned address with 403 before calling request-verify
	if rec := callPublish(map[string]any{"publicKeyArmored": samplePub, "requestVerify": true, "addresses": []string{"victim@example.test"}}); rec.Code != http.StatusForbidden || verifyCalls != 0 {
		t.Fatalf("expected 403 for unowned address, got code=%d verifyCalls=%d body=%s", rec.Code, verifyCalls, rec.Body.String())
	}

	// Upload + auto request-verify filters implicit status map to owned mailboxes only
	rec := callPublish(map[string]any{"publicKeyArmored": samplePub, "requestVerify": true})
	if rec.Code != http.StatusOK || verifyCalls != 1 || !strings.Contains(rec.Body.String(), `"pending"`) {
		t.Fatalf("unexpected publish response: code=%d verifyCalls=%d body=%s", rec.Code, verifyCalls, rec.Body.String())
	}
	if len(lastVerifiedAddrs) != 1 || lastVerifiedAddrs[0] != "alice@example.test" {
		t.Fatalf("expected only owned mailbox in request-verify, got %v", lastVerifiedAddrs)
	}

	// Upload without request-verify
	rec2 := callPublish(map[string]any{"publicKeyArmored": samplePub, "requestVerify": false})
	if rec2.Code != http.StatusOK || verifyCalls != 1 || !strings.Contains(rec2.Body.String(), `"unpublished"`) {
		t.Fatalf("unexpected publish no-verify response: code=%d verifyCalls=%d body=%s", rec2.Code, verifyCalls, rec2.Body.String())
	}

	// Upstream error text is NOT echoed verbatim
	uploadStatus = http.StatusBadRequest
	uploadBody = `{"error":"SECRET_UPSTREAM_INTERNAL_DETAIL"}`
	recErr := callPublish(map[string]any{"publicKeyArmored": samplePub, "requestVerify": false})
	if recErr.Code != http.StatusBadRequest || strings.Contains(recErr.Body.String(), "SECRET_UPSTREAM_INTERNAL_DETAIL") {
		t.Fatalf("expected sanitized 400 error, got code=%d body=%s", recErr.Code, recErr.Body.String())
	}

	// 6th publish call within 1 minute returns 429
	recLimit := callPublish(map[string]any{"publicKeyArmored": samplePub, "requestVerify": false})
	if recLimit.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after %d publish requests, got %d: %s", pgpPublishRateLimit, recLimit.Code, recLimit.Body.String())
	}
}
