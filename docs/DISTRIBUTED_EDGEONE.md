# Keaidang Mail — Distributed EdgeOne Control Plane & Multi-Node Setup

This guide covers running a **unified Keaidang Mail control plane** on Tencent Cloud EdgeOne Pages + Edge Functions (`apps/edge-gateway` and `functions/api/[[path]].ts`) in front of two or more independent Go/Docker mail backends — including **cross-root-domain stealth routing (zero CORS, zero origin exposure)**, **same-origin streaming large-attachment uploads**, and **1 GB low-memory VPS tuning**.

> All domains, addresses, and secrets below are placeholders. Never commit real server IPs, SSH credentials, API tokens, or private domains to a public repository.

## 1. Architecture Overview

- **Control Plane (EdgeOne Pages + Edge Functions)**:
  - Serves the single-page React frontend (`VITE_GATEWAY_MODE=edge`).
  - Proxies `/api/*` via `functions/api/[[path]].ts` → `apps/edge-gateway/src/router.ts`.
  - Uses **Zero-KV mode** by default (AES-256-GCM encrypted `HttpOnly` cookie `__Host-keaidang_edge_session` + stateless composite resource IDs `<nodeId>~<rawId>`). Optionally binds EdgeOne KV (`KEAIDANG_ROUTING_KV`) for server-side session storage and revocation.
  - Supports unified inbox (`mailboxId=all`) using each node's native `mailboxId=all` fast path with automatic per-mailbox fan-out fallback.
  - Routes identity, auth, optional TOTP 2FA, RBAC, and `/api/me/pgp/*` requests to `PRIMARY_AUTH_NODE`.
- **Data Plane (Independent Mail Backend Nodes)**:
  - Each backend node runs the standard all-in-one container (Go API, Nginx, Postfix, Dovecot, Rspamd, SQLite) with its own domains, Maildir, DKIM keys, and IP reputation.
  - **Unified Control Plane Features**:
  - **Cluster Node Status (`Admin > Settings > 节点状态`)**: live online status, latency, transport mode (`同根域直连` vs `跨根域隐匿流式 · 零 CORS`), hosted domains, mailbox counts, Maildir sync health, and backup destination counts per node.
  - **Multi-Node Backups (`Admin > Backups`)**: node switcher powered by `X-Keaidang-Target-Node` header so WebDAV/S3/Drive destinations, encryption, schedules, retention, discoveries, restores, and manual snapshots operate independently per node, plus one-click **一键备份全部节点** batch triggering.
  - **Node-Scoped Settings & External Client Setup (`Admin > Settings > SMTP`)**: edit `基础` / `SMTP` / `存储` / `邮件` and run SMTP test sends against any node, alongside dynamic per-server external client cards (IMAP `993 SSL/TLS`, POP3 `995 SSL/TLS`, SMTP `465 SSL/TLS` / `587 STARTTLS`, hostname, hosted domains, copy buttons).
- **Gateway-to-node API traffic** is authenticated with HMAC-SHA256 headers (`X-Keaidang-Gateway-Version`, timestamp, nonce replay protection, SHA-256 body hash, `X-Keaidang-Act-As`, and `X-Keaidang-Act-As-Role`).
  - `/api/internal/*` and `/api/open/*` are strictly blocked at the browser gateway.

## 2. EdgeOne Pages Deployment

Connect your GitHub repository in **Tencent Cloud EdgeOne Pages**:

- **Branch**: `main`
- **Build Command**:
  ```bash
  corepack enable && corepack prepare pnpm@10.28.2 --activate && pnpm install --frozen-lockfile --filter keaidang-mail-web... && VITE_GATEWAY_MODE=edge pnpm --dir apps/web run build
  ```
- **Output Directory**: `apps/web/dist`
- **Functions Directory**: `functions` (auto-detected at repository root: `functions/api/[[path]].ts`)
- **Custom Domain**: `work.example.com` (keep backend mail hostnames such as `mail-a.example.com` and `mail-b.other-domain.example` strictly DNS-Only so SMTP/IMAP/POP3 bypass HTTP proxies)

### Required EdgeOne Environment Variables

| Variable | Example / Description |
|---|---|
| `PRIMARY_AUTH_NODE` | `node-a` (Primary Identity Node for multi-user auth, optional TOTP 2FA, RBAC, and PGP keybook) |
| `NODE_SG_ORIGIN_URL` | `https://mail-a.example.com` (same root domain as `work.example.com`) |
| `NODE_SG_GATEWAY_SECRET` | `<SECRET_NODE_A>` (matches `KEAIDANG_GATEWAY_SECRET` on Node A) |
| `NODE_SG_NAME` | `SGP` |
| `NODE_SG_REGION` | `SGP` |
| `NODE_SG_MX_HOST` | `mail-a.example.com` |
| `NODE_US_ORIGIN_URL` | `https://mail-b.other-domain.example` (cross-root-domain stealth node) |
| `NODE_US_GATEWAY_SECRET` | `<SECRET_NODE_B>` (matches `KEAIDANG_GATEWAY_SECRET` on Node B) |
| `NODE_US_NAME` | `BUF` |
| `NODE_US_REGION` | `BUF` |
| `NODE_US_MX_HOST` | `mail-b.other-domain.example` |
| `EDGE_SESSION_SECRET` | `<RANDOM_32B_HEX>` (KV session hashing & Zero-KV AES-256-GCM cookie encryption) |
| `PRESIGN_HMAC_KEY` | `<PRESIGN_SECRET>` (matches `KEAIDANG_GATEWAY_PRESIGN_SECRET` on all nodes) |
| `USER_IDENTITY_MAP` | `{"alice@example.com":{"sg":"alice@example.com","us":"alice@other-domain.example"}}` |

For custom node IDs or 3+ nodes, pass `KEAIDANG_NODES_JSON` instead of individual `NODE_SG_*` / `NODE_US_*` variables.

## 3. Same-Root-Domain Direct CORS vs Cross-Root-Domain Stealth Streaming Proxy

If a secondary mail node lives on a separate root domain that must **not** be linkable to the control-plane domain, enabling `KEAIDANG_GATEWAY_ALLOWED_ORIGINS=https://work.example.com` on that backend leaks `Access-Control-Allow-Origin` on unauthenticated `OPTIONS` probes.

To eliminate that leak while keeping large-attachment uploads and inline previews fast, `apps/edge-gateway/src/router.ts` automatically compares registrable domains (`eTLD+1`) via `sharesRootDomain()`:

| Node Relationship | Backend `KEAIDANG_GATEWAY_ALLOWED_ORIGINS` | `POST /api/gateway/presign-send` | Large Upload (`>= 700 KB` JSON) | Attachment Download & Preview |
|---|---|---|---|---|
| **Same root domain** (`work.example.com` ↔ `mail-a.example.com`) | `https://work.example.com` | `mode: "direct"` with presigned origin URL | Direct browser `POST` to backend presigned endpoint (up to `64 MB`, `credentials: "omit"`) | Download: fast `302` redirect to presigned origin URL; Preview / forward fetch (`?inline=1`): same-origin stream (`200`) |
| **Cross root domain / stealth** (`work.example.com` ↔ `mail-b.other-domain.example`) | *(empty — zero CORS)* | `mode: "stream"` with `/api/gateway/stream-send?...` (zero origin leak) | Same-origin `POST /api/gateway/stream-send` (`credentials: "include"`), piping `request.body` as a `ReadableStream` (`duplex: "half"`) with **0 chunking** | Both downloads and `?inline=1` previews stream same-origin (`200`, no `Location` header, zero origin leak) |

### Why Streaming Bypasses the EdgeOne 1 MB Limit
EdgeOne Edge Functions enforce a `1 MB` `OverSize` cap when buffering the full request body into memory (`request.arrayBuffer()`, `request.json()`, `request.text()`). `/api/gateway/stream-send` never buffers the body: it validates the session and query parameters (`mailboxId`, `kind`, `draftId`), signs a short-lived presigned URL (`120s` TTL), and streams `request.body` directly to the target node's `/api/internal/presigned/*` endpoint (`55s` timeout, forwarding `Content-Type`, `Content-Length`, and `Idempotency-Key`).

The frontend (`apps/web/src/lib/api.ts`) automatically switches `credentials` to `"include"` for relative `/api/gateway/stream-send` URLs and `"omit"` for direct presigned URLs. Attachment inline previews (`apps/web/src/components/mail-attachment.tsx`) and forward/draft attachment loaders (`apps/web/src/pages/mail.tsx`) append `?inline=1`.

## 4. Backend Node `.env` & Security Hardening

Example `deploy/.env` additions per backend node:

```env
KEAIDANG_NODE_ID=us
KEAIDANG_NODE_NAME=BUF
KEAIDANG_NODE_REGION=BUF
KEAIDANG_GATEWAY_SECRET=<SECRET_NODE_B>
KEAIDANG_GATEWAY_PRESIGN_SECRET=<PRESIGN_SECRET>

# Same-root-domain node: set to https://work.example.com
# Cross-root-domain stealth node: leave EMPTY (zero CORS reflection)
KEAIDANG_GATEWAY_ALLOWED_ORIGINS=

KEAIDANG_OPEN_REGISTRATION=false
KEAIDANG_GATEWAY_ONLY_MODE=false

# Optional: WireGuard mutual backup MX (omit if strict node isolation is required)
# KEAIDANG_BACKUP_MX_DOMAINS=example.com
# KEAIDANG_BACKUP_MX_RELAY_HOST=[10.66.0.2]:25
# KEAIDANG_TRUSTED_RELAY_IPS=10.66.0.2/32
```

### Security Checklist
- **Close public registration in BOTH places**: `KEAIDANG_OPEN_REGISTRATION=false` in `.env` **and** `openRegistration='false'` in SQLite `system_settings` (persisted DB settings override `.env` on startup). Keep `inviteRegistrationEnabled=true` if invite-only signups are desired.
- **Keep CSP clean**: `edgeone.json` uses `connect-src 'self' https:` so no secondary backend domains ever appear in static response headers or JS bundles.
- **Verify `OPTIONS` isolation**: run `OPTIONS` against stealth backends with `Origin: https://work.example.com` and confirm no `Access-Control-Allow-Origin` header is returned.
- **Gateway-only lockdown**: set `KEAIDANG_GATEWAY_ONLY_MODE=true` after verifying `https://work.example.com` end-to-end (an SSH tunnel to `127.0.0.1:8080` remains available for break-glass admin access).
- **Identity collision guard**: `USER_IDENTITY_MAP` prevents cross-node email hijacking when a primary user maps to a different mailbox address on another node.
- **Secret hygiene**: rotate `NODE_*_GATEWAY_SECRET`, `EDGE_SESSION_SECRET`, and `PRESIGN_HMAC_KEY` periodically, and remove temporary deployment accounts once setup completes.

## 5. Low-Memory VPS Tuning (1 GB RAM Hosts)

On a 960 MB–1 GB VPS running the all-in-one container, apply these safe, persistent optimizations to reclaim ~170–200 MB of real physical RAM (PSS) without sacrificing DKIM signing, SMTP/IMAP/POP3, or core anti-spam filtering.

### 5.1 Disable Docker `userland-proxy` (saves ~100 MB on 7-port dual-stack hosts)
Create `/etc/docker/daemon.json` and restart Docker:
```json
{
  "userland-proxy": false
}
```
```bash
sudo systemctl restart docker
```
Docker then routes published ports directly through kernel iptables/nftables instead of spawning 14 Go `docker-proxy` processes.

### 5.2 Cap Go Runtime Memory (`docker-compose.yml`)
Add soft memory limits so `keaidang-api` returns heap memory aggressively under pressure:
```yaml
services:
  keaidang-mail:
    environment:
      - GOMEMLIMIT=48MiB
      - GOGC=50
```

### 5.3 Persistent Rspamd Low-Memory Overrides
Create `/opt/keaidang-mail/deploy/rspamd-override/` with `enabled = false;` files for heavy/unused Lua modules (keeping **`dkim_signing`, `dkim`, `spf`, `dmarc`, `arc`, `rbl`, `surbl`, `milter_headers`, `mime_types`, `regexp`, and `force_actions`** enabled):

- Optional modules safe to disable for personal/small mail servers: `antivirus`, `asn`, `aws_s3`, `bimi`, `chartable`, `clickhouse`, `dcc`, `elastic`, `emails`, `external_relay`, `external_services`, `forged_recipients`, `fuzzy_check`, `greylist`, `hfilter`, `history_redis`, `http_headers`, `maillist`, `metadata_exporter`, `metric_exporter`, `mid`, `multimap`, `mx_check`, `neural`, `once_received`, `p0f`, `phishing`, `ratelimit`, `redis`, `replies`, `reputation`, `rspamd_update`, `spamassassin`, `spamtrap`, `trie`, `url_redirector`, `whitelist`.
- Add `rspamd-override/options.inc`:
  ```ucl
  disable_hyperscan = true;
  map_watch_interval = 15min;
  ```
- Mount read-only in `docker-compose.yml` so changes persist across image upgrades:
  ```yaml
    volumes:
      - ./rspamd-override:/etc/rspamd/override.d:ro
  ```

> **Warning (Rspamd 3.4):** Do **NOT** put `worker "hs_helper" { enabled = false; }` inside `/etc/rspamd/rspamd.conf.local.override`. Because that file is included with `priority=10`, defining a `worker` block replaces the **entire** `worker` section and silently stops `rspamd_proxy` (port `11332`, Postfix milter & DKIM signing), while `hs_helper` still spawns anyway.

### 5.4 Cap `systemd-journald` & Disable Unneeded Host Services
Create `/etc/systemd/journald.conf.d/lowmem.conf`:
```ini
[Journal]
RuntimeMaxUse=16M
SystemMaxUse=64M
```
```bash
sudo systemctl restart systemd-journald
sudo journalctl --vacuum-size=16M
sudo systemctl disable --now ModemManager.service
```
If you do not rely on cloud-vendor host security/monitoring dashboards, disabling vendor agents (e.g., `hostguard`, `uniagent`) frees an additional ~60–70 MB.

### 5.5 Verification & Rollback
After recreating the container (`sudo docker compose up -d --force-recreate`), verify:
```bash
docker exec deploy-keaidang-mail-1 rspamadm configtest
docker exec deploy-keaidang-mail-1 rspamadm control stat        # confirm rspamd_proxy is running
docker exec deploy-keaidang-mail-1 rspamadm configdump dkim_signing.enabled
docker exec deploy-keaidang-mail-1 bash -c '</dev/tcp/127.0.0.1/11332' && echo "11332 OK"
free -m
```
Note: `rspamadm configtest` may log benign warnings about missing `FREEMAIL_REPLYTO` / `FREEMAIL_FROM` symbol dependencies when `multimap` is disabled; verify the final output ends with `syntax OK`.

**Rollback**:
- Restore `docker-proxy`: `sudo rm /etc/docker/daemon.json && sudo systemctl restart docker`
- Restore `docker-compose.yml`: copy back your `.bak` file and run `sudo docker compose up -d --force-recreate`

## 6. Reserved Backup Interface

`POST /api/internal/backup/snapshot` (gateway-signed) performs an atomic SQLite `VACUUM INTO` snapshot under `/data/snapshots/` and returns filename, byte size, and SHA-256 digest for a future dedicated backup server.
