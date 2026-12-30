# Keaidang Mail — Zero-Knowledge End-to-End OpenPGP Email (`v1.5.0`)

Keaidang Mail supports browser-side, zero-knowledge **OpenPGP end-to-end encryption (E2EE)** and digital signing for both **PGP/MIME (RFC 3156)** and **Inline PGP** messages. All key generation, passphrase protection, encryption, decryption, signing, and signature verification run strictly inside a lazy-loaded Web Worker in the browser (`openpgp@6.4.0`). The backend never sees plaintext private keys, passphrases, or decrypted email bodies/attachments.

## 1. Zero-Knowledge Security Model

- **Browser-side Web Worker**: Crypto operations run off the main thread in `apps/web/src/lib/pgp/worker.ts` using bundled `openpgp@6.4.0` (compatible with `default-src 'self'` CSP and zero initial bundle overhead until PGP is used).
- **Private Key Protection (Slow Hash / KDF)**:
  - Newly generated private keys default to RFC 9580 **Argon2id** (`passes: 3`, `parallelism: 4`, `memoryExponent: 16` = **64 MiB** memory-hard derivation) to resist offline GPU/ASIC brute-force attacks against weak passphrases.
  - A high-cost **Iterated SHA-256** mode (`s2kIterationCountByte: 255`) remains selectable for legacy GnuPG 2.2/2.3 compatibility.
  - Existing keys display their detected S2K protection badge and can be upgraded in-place to Argon2id via **升级保护** without changing the public key or fingerprint.
  - CSP (`edgeone.json` and `deploy/all-in-one/nginx.conf`) includes `'wasm-unsafe-eval'` in `script-src` exclusively for `openpgp@6.4.0`'s bundled Argon2id WebAssembly module (never `'unsafe-eval'`).
- **Private Key Storage Modes**:
  - **Encrypted cloud sync** (optional): private keys are passphrase-encrypted before upload to `encryptedPrivateKeyArmored`, letting you unlock them across browsers/devices.
  - **Local-only vault**: private keys remain in browser `IndexedDB` and are never sent to the server.
- **Auto-lock & Session Cleanup**: Unlocked keys stay only in volatile worker memory, lock automatically on idle timeout, and are cleared immediately on logout (`lockAllPGPKeys()`).
- **Strict Server-Side Enforcement**:
  - `isEncryptedArmoredPrivateKey` parses OpenPGP v4/v6 packet headers (primary secret key tag `5` and any secret subkey tag `7`).
  - Any unencrypted private key (`S2K usage == 0`) or malformed armor block is rejected with `400 Bad Request`.
- **Zero-Knowledge Message Handling**:
  - When sending encrypted mail (`mime_encrypted` or `inline_encrypted`), the backend clears `HTML` and plaintext `attachments`, omits plaintext `Text` from storage, sets `snippet` to `[Encrypted Message]`, and skips plaintext `messages_fts` indexing and `local_delivery_jobs` plaintext copies.
  - Incoming and stored messages are classified by Maildir sync into `messages.pgp_type`:
    - `encrypted` — RFC 3156 `multipart/encrypted` (`protocol="application/pgp-encrypted"`)
    - `signed` — RFC 3156 `multipart/signed` (`protocol="application/pgp-signature"`)
    - `inline_encrypted` — `-----BEGIN PGP MESSAGE-----`
    - `inline_signed` — `-----BEGIN PGP SIGNED MESSAGE-----`
    - `""` — standard non-PGP message
- **Size Limits**:
  - Armored public/private key upload: `128 KB` (`maxPGPArmoredKeyBytes`)
  - PGP compose payload: `26 MB` (`maxPGPComposeBytes`)
  - Raw RFC 822 download (`/api/mail/messages/{id}/raw`): `30 MB` (`maxPGPRawMessageBytes`)

## 2. User Guide

### Key Management (`Profile > PGP 加密`)
- **Generate Keypair**: Choose **ECC Curve25519** (default, fast and compact) or **RSA-4096**, bound to any of your mailboxes, protected by a strong passphrase.
- **Default Key**: Mark one active key per mailbox as default for outbound signing and encrypt-to-self.
- **Unlock / Lock**: Unlock keys in memory for decryption/signing during the session; lock manually anytime or rely on automatic timeout / logout cleanup.
- **Export / Revoke / Delete**: Export public keys (`.asc`) to share, download encrypted private key backups, or revoke/delete retired keys.

### Contact Public Keybook
- Import recipients' public keys by pasting ASCII armor or uploading `.asc` files.
- Track trust status (`unverified`, `verified`, `revoked`).
- **Discover Public Keys Online**: Search by email, 40-char fingerprint, or 16-char Key ID across **WKD** and **`keys.openpgp.org`** (enabled by default), plus optional **Ubuntu HKP** and **DANE `OPENPGPKEY` (DoH)**. External keys are always parsed and verified locally in the Web Worker (private keys rejected, UID mismatch warned) and imported as `unverified` with anti-substitution confirmation if a different fingerprint already exists.
- **Publish Own Public Key**: Upload any mailbox public key (including revoked keys to propagate revocation) directly to **`keys.openpgp.org`** via `POST /api/me/pgp/publish` with optional automatic verification email dispatch (`/vks/v1/request-verify`). Private keys are rejected outright.
- **Contact Keybook Filter**: Filter saved contacts locally by email, display name, fingerprint, Key ID, or source.
- **Compose One-Click Lookup**: Missing recipient badges (`缺公钥`) include a **搜公钥** button to search and import directly from the compose dialog.
- **Discover automatically** from inbound `Autocrypt` headers and `.asc` message attachments.

### Composing & Reading Encrypted Mail
- **PGP/MIME (default)**: Full RFC 3156 support including encrypted attachments and Protected Headers.
- **Inline PGP**: Plaintext-armored body for legacy clients that do not render `multipart/encrypted` or `multipart/signed`.
- **Encrypt + Sign / Sign Only**: Encrypting automatically adds your own default public key (**encrypt-to-self**) so messages in `Sent` remain decryptable later.
- **Autocrypt**: Outbound messages can carry an `Autocrypt` header advertising your public key to compatible recipients.
- **Reader & Previews**: Encrypted messages display a decryption/signature verification banner; decrypted attachments are previewed from in-memory `Blob` URLs and never uploaded back in plaintext.

## 3. Session-Authenticated API Reference

All endpoints require an authenticated user session (with `mail.access`; message raw fetch requires `mail.read`). They are not part of the bearer-token `/api/open/v1` OpenAPI contract.

| Method & Path | Description |
|---|---|
| `GET /api/me/pgp/keys` | List current user's PGP keys (metadata, public key, and optional encrypted backup). |
| `POST /api/me/pgp/keys` | Create/upload a keypair; rejects unencrypted private keys (`400`). |
| `POST /api/me/pgp/keys/{id}` | Update public key, encrypted private backup, default flag, or revoke status. |
| `DELETE /api/me/pgp/keys/{id}` | Delete a user PGP key. |
| `GET /api/me/pgp/contacts` | List saved contact public keys. |
| `POST /api/me/pgp/contacts` | Import a contact public key. |
| `POST /api/me/pgp/contacts/{id}` | Update contact display name, trust status, or key block. |
| `DELETE /api/me/pgp/contacts/{id}` | Delete a contact public key. |
| `GET /api/me/pgp/lookup?emails=a@example.com,b@example.com` | Lookup matching public keys across own keys and contact keybook. |
| `GET /api/me/pgp/discover?q=<email\|fpr\|keyid>&sources=wkd,openpgp,hkp,dane` | Proxy public key discovery (EdgeOne edge node in distributed mode, Go API with SSRF IP guard in standalone mode; 128 KiB / 3.5s limit per source). |
| `POST /api/me/pgp/publish` | Upload a user's armored **public** key to `https://keys.openpgp.org` (`/vks/v1/upload`) and optionally trigger `/vks/v1/request-verify` (rejects private keys with `400`). |
| `GET /api/mail/messages/{id}/raw` | Fetch raw RFC 822 message bytes (`message/rfc822`, `Content-Disposition` preserved, up to 30 MB). |

### `POST /api/mail/send` PGP Fields

| Field | Allowed Values / Notes |
|---|---|
| `pgpMode` | `mime_encrypted`, `mime_signed`, `inline_encrypted`, `inline_signed` |
| `pgpContentType` | Must match `pgpMode` (`multipart/encrypted; protocol="application/pgp-encrypted"`, `multipart/signed; protocol="application/pgp-signature"`, or `text/plain`) |
| `rawPgpBody` | Armored PGP payload / MIME body validated against `pgpMode` |
| `autocrypt` | Optional normalized `Autocrypt` header value (max 16 KB, CR/LF stripped) |

### Multi-Node EdgeOne Gateway Routing
- `/api/me/pgp/*` always routes to `PRIMARY_AUTH_NODE` so user keys and contact keybooks stay unified across all backend nodes.
- `/api/mail/messages/{id}/raw` routes directly (`O(1)`) to the owning node using composite IDs (`<nodeId>~<rawId>`) and preserves `Content-Type` and `Content-Disposition`.
- For large encrypted attachments sent to cross-root-domain nodes without CORS, see [DISTRIBUTED_EDGEONE.md](./DISTRIBUTED_EDGEONE.md#3-same-root-domain-direct-cors-vs-cross-root-domain-stealth-streaming-proxy).

## 4. Database Schema (`v13`)

Schema version `13` adds idempotent support across **SQLite**, **PostgreSQL 16**, and **MySQL 8.4** (verified via CI upgrade contracts from `v8` → `v13`):

- `pgp_user_keys` — indexed by `(user_id, mailbox_address, is_default)`
- `pgp_contact_keys` — indexed by `(owner_user_id, email)`
- `messages.pgp_type` — `TEXT` / `VARCHAR(32)` default `''`

## 5. Known Boundaries & Roadmap

- Plaintext draft autosave is paused while PGP encryption is active so unencrypted text is never persisted to drafts.
- Planned enhancements: encrypted cloud draft sync, client-side decrypted message search, and combined encrypted private+public `.asc` pair import in the upload dialog.
