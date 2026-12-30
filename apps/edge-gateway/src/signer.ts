const encoder = new TextEncoder()

function toHex(bytes: Uint8Array): string {
  let out = ""
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0")
  }
  return out
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? encoder.encode(data) : data
  const digest = await crypto.subtle.digest("SHA-256", bytes)
  return toHex(new Uint8Array(digest))
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  )
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message))
  return toHex(new Uint8Array(sig))
}

export function randomHex(byteLen = 16): string {
  const buf = new Uint8Array(byteLen)
  crypto.getRandomValues(buf)
  return toHex(buf)
}

export async function signGatewayHeaders(params: {
  secret: string
  method: string
  path: string
  rawQuery: string
  bodyBytes: Uint8Array
  actAs?: string
  actAsRole?: string
  actAsName?: string
  ensureUser?: boolean
  clientIP?: string
  sessionIat?: number
  nowUnix?: number
}): Promise<Record<string, string>> {
  const ts = String(params.nowUnix ?? Math.floor(Date.now() / 1000))
  const nonce = randomHex(16)
  const bodyHex = await sha256Hex(params.bodyBytes)
  const actAs = (params.actAs || "").trim().toLowerCase()
  const actAsRole = (params.actAsRole || "").trim().toLowerCase()
  const canonical = [
    params.method.toUpperCase(),
    params.path,
    params.rawQuery,
    bodyHex,
    ts,
    nonce,
    actAs,
    actAsRole,
  ].join("\n")
  const signature = await hmacSha256Hex(params.secret, canonical)

  const headers: Record<string, string> = {
    "X-Keaidang-Gateway-Version": "1",
    "X-Keaidang-Timestamp": ts,
    "X-Keaidang-Nonce": nonce,
    "X-Keaidang-Gateway-Signature": signature,
  }
  if (actAs) headers["X-Keaidang-Act-As"] = actAs
  if (actAsRole) headers["X-Keaidang-Act-As-Role"] = actAsRole
  if (params.actAsName) headers["X-Keaidang-Act-As-Name"] = params.actAsName
  if (params.ensureUser) headers["X-Keaidang-Ensure-User"] = "true"
  if (params.clientIP) headers["X-Keaidang-Client-IP"] = params.clientIP
  if (actAs && params.sessionIat !== undefined && Number.isFinite(params.sessionIat) && params.sessionIat > 0) {
    headers["X-Keaidang-Session-Iat"] = String(Math.floor(params.sessionIat))
  }
  return headers
}

export async function signPresignedAttachmentURL(params: {
  originUrl: string
  presignSecret: string
  rawAttachmentId: string
  uid: string
  adminFlag: "0" | "1"
  ttlSeconds?: number
  nowUnix?: number
}): Promise<string> {
  const now = params.nowUnix ?? Math.floor(Date.now() / 1000)
  const exp = String(now + (params.ttlSeconds ?? 90))
  const uid = params.uid.trim().toLowerCase()
  const canonical = ["GET", "att", params.rawAttachmentId, exp, uid, params.adminFlag].join("\n")
  const sig = await hmacSha256Hex(params.presignSecret, canonical)
  const qs = new URLSearchParams({ exp, uid, admin: params.adminFlag, sig })
  return `${params.originUrl.replace(/\/+$/, "")}/api/internal/presigned/attachments/${encodeURIComponent(params.rawAttachmentId)}?${qs.toString()}`
}

export async function signPresignedSendURL(params: {
  originUrl: string
  presignSecret: string
  rawMailboxId: string
  kind: "send" | "draft" | "draft_update" | "schedule_send"
  draftId?: string
  uid: string
  ttlSeconds?: number
  nowUnix?: number
}): Promise<string> {
  const now = params.nowUnix ?? Math.floor(Date.now() / 1000)
  const exp = String(now + (params.ttlSeconds ?? 90))
  const uid = params.uid.trim().toLowerCase()
  const draftId = params.draftId || ""
  const canonical = [
    "POST",
    "send",
    params.rawMailboxId,
    params.kind,
    draftId,
    exp,
    uid,
  ].join("\n")
  const sig = await hmacSha256Hex(params.presignSecret, canonical)
  const qs = new URLSearchParams({
    exp,
    uid,
    mbx: params.rawMailboxId,
    kind: params.kind,
    draftId,
    sig,
  })
  const endpoint =
    params.kind === "schedule_send"
      ? "/api/internal/presigned/schedule-send"
      : "/api/internal/presigned/send"
  return `${params.originUrl.replace(/\/+$/, "")}${endpoint}?${qs.toString()}`
}
