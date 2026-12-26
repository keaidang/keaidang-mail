# Keaidang Mail — Distributed EdgeOne Control Plane & Multi-Node Setup

## 1. EdgeOne Pages Deployment (`work.9o.pw`)

Connect the public GitHub repository `https://github.com/keaidang/keaidang-mail` in **Tencent Cloud EdgeOne Pages**:

- **Branch**: `main`
- **Build Command**:
  ```bash
  corepack enable && corepack prepare pnpm@10.28.2 --activate && pnpm install --frozen-lockfile --filter keaidang-mail-web... && VITE_GATEWAY_MODE=edge pnpm --dir apps/web run build
  ```
- **Output Directory**: `apps/web/dist`
- **Functions Directory**: `functions` (auto-detected at repository root: `functions/api/[[path]].ts`)
- **Custom Domain**: `work.9o.pw` (keep `mail.cg.ax` and `mail.9o.pw` strictly DNS-Only!)

### Required EdgeOne Environment Variables (use Secret type for secrets)

| Variable | Example / Description |
|---|---|
| `PRIMARY_AUTH_NODE` | `sg` (Primary Identity Node for multi-user auth, optional TOTP 2FA, and RBAC) |
| `NODE_SG_ORIGIN_URL` | `https://mail.9o.pw` |
| `NODE_SG_GATEWAY_SECRET` | `<SECRET_SG>` (must match `KEAIDANG_GATEWAY_SECRET` on Node B) |
| `NODE_SG_NAME` | `新加坡节点` |
| `NODE_SG_REGION` | `SG` |
| `NODE_SG_MX_HOST` | `mail.9o.pw` |
| `NODE_US_ORIGIN_URL` | `https://mail.cg.ax` |
| `NODE_US_GATEWAY_SECRET` | `<SECRET_US>` (must match `KEAIDANG_GATEWAY_SECRET` on Node A) |
| `NODE_US_NAME` | `布法罗节点` |
| `NODE_US_REGION` | `US-Buffalo` |
| `NODE_US_MX_HOST` | `mail.cg.ax` |
| `EDGE_SESSION_SECRET` | `<RANDOM_32B_HEX>` (used for KV session hashing and Zero-KV AES-256-GCM cookie encryption) |
| `PRESIGN_HMAC_KEY` | `<PRESIGN_SECRET>` (must match `KEAIDANG_GATEWAY_PRESIGN_SECRET` on both nodes) |
| `USER_IDENTITY_MAP` | `{"k@9o.pw":{"sg":"k@9o.pw","us":"k@cg.ax"}}` |

- **Optional KV Binding**: Bind an EdgeOne KV namespace as `KEAIDANG_ROUTING_KV`. If KV is not bound, the gateway automatically runs in **Zero-KV mode** using AES-256-GCM encrypted HttpOnly session cookies and stateless composite-ID routing (`us~...` / `sg~...`).

## 2. Backend Node Environment Variables

Add to each node's `deploy/.env`:

```env
KEAIDANG_NODE_ID=us
KEAIDANG_NODE_NAME=布法罗节点
KEAIDANG_NODE_REGION=US-Buffalo
KEAIDANG_GATEWAY_SECRET=<SECRET_US>
KEAIDANG_GATEWAY_PRESIGN_SECRET=<PRESIGN_SECRET>
KEAIDANG_GATEWAY_ALLOWED_ORIGINS=https://work.9o.pw
KEAIDANG_GATEWAY_ONLY_MODE=false

# Mutual Backup MX over WireGuard (10.66.0.1 <-> 10.66.0.2)
KEAIDANG_BACKUP_MX_DOMAINS=9o.pw,keaidang.com,ntzt.cn
KEAIDANG_BACKUP_MX_RELAY_HOST=[10.66.0.2]:25
KEAIDANG_TRUSTED_RELAY_IPS=10.66.0.2/32
```

Set `KEAIDANG_GATEWAY_ONLY_MODE=true` after verifying `https://work.9o.pw` works end-to-end (SSH tunnel to `127.0.0.1:8080` remains available as Break-Glass emergency access).

## 3. Reserved Backup Interface

`POST /api/internal/backup/snapshot` (gateway-signed) performs an atomic SQLite `VACUUM INTO` snapshot under `/data/snapshots/` and returns filename, byte size, and SHA-256 digest for a future dedicated backup server.
