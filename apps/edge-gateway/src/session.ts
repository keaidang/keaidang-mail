import { randomHex, sha256Hex } from "./signer.ts"
import { getKV, type EdgeEnv, type EdgeSession } from "./types.ts"

const encoder = new TextEncoder()
const decoder = new TextDecoder()

export const EDGE_COOKIE_SECURE = "__Host-keaidang_edge_session"
export const EDGE_COOKIE_PLAIN = "keaidang_edge_session"

function isSecureRequest(request: Request, _env: EdgeEnv): boolean {
  return new URL(request.url).protocol === "https:"
}

function cookieNameFor(request: Request, env: EdgeEnv): string {
  return isSecureRequest(request, env) ? EDGE_COOKIE_SECURE : EDGE_COOKIE_PLAIN
}

function parseCookies(cookieHeader: string | null): Record<string, string> {
  const out: Record<string, string> = {}
  if (!cookieHeader) return out
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=")
    if (idx <= 0) continue
    const key = part.slice(0, idx).trim()
    const val = part.slice(idx + 1).trim()
    if (key) out[key] = val
  }
  return out
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = ""
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

function fromBase64Url(str: string): Uint8Array {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4)
  const binary = atob(padded)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

async function deriveAesKey(secret: string): Promise<CryptoKey> {
  const keyBytes = await crypto.subtle.digest("SHA-256", encoder.encode(secret))
  return crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ])
}

async function sealStatelessSession(session: EdgeSession, secret: string): Promise<string> {
  const iv = new Uint8Array(12)
  crypto.getRandomValues(iv)
  const key = await deriveAesKey(secret)
  const plaintext = encoder.encode(JSON.stringify(session))
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext)
  )
  return `v1.${toBase64Url(iv)}.${toBase64Url(ciphertext)}`
}

async function unsealStatelessSession(
  token: string,
  secret: string
): Promise<EdgeSession | null> {
  const parts = token.split(".")
  if (parts.length !== 3 || parts[0] !== "v1") return null
  try {
    const iv = fromBase64Url(parts[1])
    const ciphertext = fromBase64Url(parts[2])
    if (iv.length !== 12 || ciphertext.length < 16) return null
    const key = await deriveAesKey(secret)
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext)
    const session = JSON.parse(decoder.decode(plain)) as EdgeSession
    if (!session || !session.email || typeof session.expiresAt !== "number") return null
    if (Date.now() > session.expiresAt) return null
    return session
  } catch {
    return null
  }
}

function sessionSecret(env: EdgeEnv): string {
  const secret = String(env.EDGE_SESSION_SECRET || "").trim()
  if (!secret) {
    throw new Error("EDGE_SESSION_SECRET is required")
  }
  return secret
}

export function sessionTTLSeconds(env: EdgeEnv): number {
  const raw = Number(env.SESSION_TTL_SECONDS || 0)
  return Number.isFinite(raw) && raw >= 300 ? Math.floor(raw) : 7 * 24 * 3600
}

export async function createEdgeSession(
  request: Request,
  env: EdgeEnv,
  user: {
    id: string
    email: string
    displayName?: string
    role?: string
    twoFactorEnabled?: boolean
    issuedAt?: number
  }
): Promise<{ session: EdgeSession; setCookieHeader: string }> {
  const ttl = sessionTTLSeconds(env)
  const sid = randomHex(24)
  const issuedAt =
    typeof user.issuedAt === "number" && Number.isFinite(user.issuedAt) && user.issuedAt > 0
      ? Math.floor(user.issuedAt)
      : Date.now()
  const session: EdgeSession = {
    sid,
    userId: user.id,
    email: user.email.trim().toLowerCase(),
    displayName: user.displayName || user.email.split("@")[0],
    role: user.role === "admin" ? "admin" : "user",
    twoFactorEnabled: Boolean(user.twoFactorEnabled),
    issuedAt,
    expiresAt: Date.now() + ttl * 1000,
  }

  const kv = getKV(env)
  let cookieValue: string
  if (kv) {
    const sidHash = await sha256Hex(sid)
    await kv.put(`session:${sidHash}`, JSON.stringify(session), { expirationTtl: ttl })
    const userKey = `user_sessions:${session.email}`
    const existingRaw = await kv.get(userKey)
    const list: string[] = existingRaw ? (JSON.parse(existingRaw) as string[]) : []
    const nextList = [...list.slice(-19), sidHash]
    await kv.put(userKey, JSON.stringify(nextList), { expirationTtl: ttl })
    cookieValue = `kv.${sid}`
  } else {
    cookieValue = await sealStatelessSession(session, sessionSecret(env))
  }

  const secure = isSecureRequest(request, env)
  const name = cookieNameFor(request, env)
  const attrs = [
    `${name}=${cookieValue}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${ttl}`,
  ]
  if (secure) attrs.push("Secure")
  return { session, setCookieHeader: attrs.join("; ") }
}

export async function readEdgeSession(
  request: Request,
  env: EdgeEnv
): Promise<EdgeSession | null> {
  const cookies = parseCookies(request.headers.get("Cookie"))
  const raw = cookies[cookieNameFor(request, env)]
  if (!raw) return null

  if (raw.startsWith("kv.")) {
    const kv = getKV(env)
    if (!kv) return null
    const sid = raw.slice(3)
    const sidHash = await sha256Hex(sid)
    const stored = await kv.get(`session:${sidHash}`)
    if (!stored) return null
    try {
      const session = JSON.parse(stored) as EdgeSession
      if (!session || Date.now() > session.expiresAt) return null
      return session
    } catch {
      return null
    }
  }

  return unsealStatelessSession(raw, sessionSecret(env))
}

export async function destroyEdgeSession(
  request: Request,
  env: EdgeEnv
): Promise<string> {
  const cookies = parseCookies(request.headers.get("Cookie"))
  const name = cookieNameFor(request, env)
  const raw = cookies[name]
  const kv = getKV(env)
  if (kv && raw && raw.startsWith("kv.")) {
    const sidHash = await sha256Hex(raw.slice(3))
    await kv.delete(`session:${sidHash}`)
  }
  const secure = isSecureRequest(request, env)
  const attrs = [`${name}=`, "Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=0"]
  if (secure) attrs.push("Secure")
  return attrs.join("; ")
}

export async function revokeAllUserSessions(env: EdgeEnv, email: string): Promise<void> {
  const kv = getKV(env)
  if (!kv) return
  const userKey = `user_sessions:${email.trim().toLowerCase()}`
  const existingRaw = await kv.get(userKey)
  if (!existingRaw) return
  try {
    const hashes = JSON.parse(existingRaw) as string[]
    await Promise.all(hashes.map((h) => kv.delete(`session:${h}`)))
  } catch {
    // Ignore malformed session index.
  }
  await kv.delete(userKey)
}
