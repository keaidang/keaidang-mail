export type PGPDiscoverSource = "wkd" | "openpgp" | "hkp" | "dane"
export type PGPDiscoverQueryType = "email" | "fingerprint" | "keyid"

export interface PGPDiscoverItem {
  source: PGPDiscoverSource
  publicKeyArmored?: string
  keyDataBase64?: string
}

export interface PGPDiscoverError {
  source: PGPDiscoverSource
  reason: string
}

export interface ParsedDiscoverQuery {
  query: string
  queryType: PGPDiscoverQueryType
  local?: string
  domain?: string
}

const ZBASE32_ALPHABET = "ybndrfg8ejkmcpqxot1uwisza345h769"
const ALLOWED_SOURCES: PGPDiscoverSource[] = ["wkd", "openpgp", "hkp", "dane"]
const DEFAULT_SOURCES: PGPDiscoverSource[] = ["wkd", "openpgp"]
const MAX_KEY_BYTES = 128 * 1024
const SOURCE_TIMEOUT_MS = 3500
const MAX_HKP_RESULTS = 3
const RESERVED_DOMAIN_SUFFIXES = [
  ".local",
  ".internal",
  ".lan",
  ".localhost",
  ".arpa",
  ".invalid",
  ".onion",
]
const FQDN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i
const ARMOR_PUB_BEGIN = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
const ARMOR_PUB_END = "-----END PGP PUBLIC KEY BLOCK-----"
const ARMOR_PRIV_BEGIN = "-----BEGIN PGP PRIVATE KEY BLOCK-----"
const PUBLISH_TIMEOUT_MS = 8000
const PUBLISH_MAX_RESP_BYTES = 64 * 1024
const OPENPGP_MANAGE_URL = "https://keys.openpgp.org/manage"
const RATE_LIMIT_WINDOW_MS = 60_000
const RATE_LIMIT_PRUNE_THRESHOLD = 1024
const RATE_LIMIT_MAX_ENTRIES = 4096
const DISCOVER_RATE_LIMIT = 30
const PUBLISH_RATE_LIMIT = 5
const pgpRateLimits = new Map<string, number[]>()

export function resetPGPRateLimitsForTest(): void {
  pgpRateLimits.clear()
}

export function checkPGPRateLimit(
  userKey: string,
  action: "discover" | "publish",
  nowMs = Date.now()
): boolean {
  const limit = action === "discover" ? DISCOVER_RATE_LIMIT : PUBLISH_RATE_LIMIT
  const key = `${action}:${userKey.trim().toLowerCase()}`
  const cutoff = nowMs - RATE_LIMIT_WINDOW_MS
  if (pgpRateLimits.size >= RATE_LIMIT_PRUNE_THRESHOLD) {
    for (const [k, stamps] of pgpRateLimits.entries()) {
      const kept = stamps.filter((t) => t > cutoff)
      if (kept.length === 0) pgpRateLimits.delete(k)
      else pgpRateLimits.set(k, kept)
    }
  }
  const existing = (pgpRateLimits.get(key) || []).filter((t) => t > cutoff)
  if (existing.length >= limit) {
    pgpRateLimits.set(key, existing)
    return false
  }
  if (!pgpRateLimits.has(key) && pgpRateLimits.size >= RATE_LIMIT_MAX_ENTRIES) {
    return false
  }
  existing.push(nowMs)
  pgpRateLimits.set(key, existing)
  return true
}

export function validatePublicArmor(text: string, mustStartWith = false): string | null {
  const trimmed = String(text || "").trim()
  if (!trimmed) return null
  if (trimmed.includes(ARMOR_PRIV_BEGIN)) return null
  if (
    mustStartWith
      ? !trimmed.startsWith(ARMOR_PUB_BEGIN)
      : !trimmed.includes(ARMOR_PUB_BEGIN)
  ) {
    return null
  }
  const beginIdx = trimmed.indexOf(ARMOR_PUB_BEGIN)
  const endIdx = trimmed.lastIndexOf(ARMOR_PUB_END)
  if (beginIdx < 0 || endIdx <= beginIdx) return null
  const begins = trimmed.split(ARMOR_PUB_BEGIN).length - 1
  const ends = trimmed.split(ARMOR_PUB_END).length - 1
  if (begins !== 1 || ends !== 1) return null
  return trimmed.slice(beginIdx, endIdx + ARMOR_PUB_END.length)
}

function isPublicFQDN(domain: string): boolean {
  const lower = domain.trim().toLowerCase()
  if (!lower || lower.length > 253 || !FQDN_RE.test(lower)) return false
  if (lower.includes(":") || lower.includes("[") || lower.includes("]")) return false
  const labels = lower.split(".")
  const tld = labels[labels.length - 1]
  if (/^\d+$/.test(tld)) return false
  if (RESERVED_DOMAIN_SUFFIXES.some((suffix) => lower.endsWith(suffix))) return false
  return true
}

export function parseDiscoverQuery(raw: string): ParsedDiscoverQuery | null {
  const trimmed = String(raw || "").trim()
  if (!trimmed || trimmed.length > 254) return null

  if (trimmed.includes("@")) {
    const parts = trimmed.split("@")
    if (parts.length !== 2) return null
    const local = parts[0]
    const domain = parts[1].toLowerCase()
    if (!local || local.length > 64 || /[\s\x00-\x1f\x7f]/.test(local)) return null
    if (!isPublicFQDN(domain)) return null
    return {
      query: `${local.toLowerCase()}@${domain}`,
      queryType: "email",
      local,
      domain,
    }
  }

  const hex = trimmed.replace(/\s+/g, "").replace(/^0x/i, "")
  if (/^[0-9a-fA-F]{40}$/.test(hex)) {
    return { query: hex.toUpperCase(), queryType: "fingerprint" }
  }
  if (/^[0-9a-fA-F]{16}$/.test(hex)) {
    return { query: hex.toUpperCase(), queryType: "keyid" }
  }
  return null
}

export function parseDiscoverSources(raw: string | null): PGPDiscoverSource[] {
  if (!raw || !raw.trim()) return [...DEFAULT_SOURCES]
  const seen = new Set<PGPDiscoverSource>()
  for (const token of raw.split(",")) {
    const normalized = token.trim().toLowerCase() as PGPDiscoverSource
    if (ALLOWED_SOURCES.includes(normalized)) {
      seen.add(normalized)
    }
  }
  return seen.size > 0 ? Array.from(seen) : [...DEFAULT_SOURCES]
}

export function zBase32Encode(bytes: Uint8Array): string {
  let out = ""
  let buffer = 0
  let bits = 0
  for (let i = 0; i < bytes.length; i++) {
    buffer = (buffer << 8) | bytes[i]
    bits += 8
    while (bits >= 5) {
      bits -= 5
      out += ZBASE32_ALPHABET[(buffer >> bits) & 0x1f]
    }
  }
  if (bits > 0) {
    out += ZBASE32_ALPHABET[(buffer << (5 - bits)) & 0x1f]
  }
  return out
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = ""
  const chunk = 0x8000
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk))
  }
  return btoa(binary)
}

function hexToBytes(hex: string): Uint8Array | null {
  const clean = hex.replace(/\s+/g, "")
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null
  const out = new Uint8Array(clean.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

function bytesToHex(bytes: Uint8Array): string {
  let out = ""
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0")
  }
  return out
}

async function sha1Bytes(input: string): Promise<Uint8Array> {
  const data = new TextEncoder().encode(input)
  const digest = await crypto.subtle.digest("SHA-1", data)
  return new Uint8Array(digest)
}

async function sha256Bytes(input: string): Promise<Uint8Array> {
  const data = new TextEncoder().encode(input)
  const digest = await crypto.subtle.digest("SHA-256", data)
  return new Uint8Array(digest)
}

async function readStreamWithLimit(
  body: ReadableStream<Uint8Array> | null,
  contentLengthHeader: string | null,
  maxBytes: number,
  fallbackRead?: () => Promise<ArrayBuffer>
): Promise<Uint8Array> {
  const contentLength = Number(contentLengthHeader || 0)
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    if (body) {
      await body.cancel().catch(() => undefined)
    }
    throw new Error("response_too_large")
  }
  if (!body) {
    if (!fallbackRead) return new Uint8Array(0)
    const buf = new Uint8Array(await fallbackRead())
    if (buf.byteLength > maxBytes) throw new Error("response_too_large")
    return buf
  }
  const reader = body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    if (!value) continue
    total += value.byteLength
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined)
      throw new Error("response_too_large")
    }
    chunks.push(value)
  }
  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    merged.set(chunk, offset)
    offset += chunk.byteLength
  }
  return merged
}

export async function readRequestBytesWithLimit(
  request: Request,
  maxBytes: number
): Promise<Uint8Array | null> {
  const contentLength = Number(request.headers.get("Content-Length") || 0)
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    if (request.body) {
      await request.body.cancel().catch(() => undefined)
    }
    return null
  }
  // EdgeOne Pages Functions may yield empty chunks from incoming request.body.getReader(),
  // while arrayBuffer() returns the full payload reliably.
  if (maxBytes <= 1024 * 1024) {
    const buf = new Uint8Array(await request.arrayBuffer())
    if (buf.byteLength > maxBytes) return null
    return buf
  }
  try {
    return await readStreamWithLimit(
      request.body,
      request.headers.get("Content-Length"),
      maxBytes,
      () => request.arrayBuffer()
    )
  } catch (err) {
    if (err instanceof Error && err.message === "response_too_large") {
      return null
    }
    throw err
  }
}

async function fetchWithLimit(
  url: string,
  init: RequestInit = {},
  timeoutMs = SOURCE_TIMEOUT_MS,
  maxBytes = MAX_KEY_BYTES
): Promise<{ status: number; bytes: Uint8Array }> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetch(url, {
      ...init,
      redirect: "error",
      signal: controller.signal,
    })
    if (!res.ok) {
      await res.body?.cancel().catch(() => undefined)
      return { status: res.status, bytes: new Uint8Array(0) }
    }
    const contentLength = Number(res.headers.get("Content-Length") || 0)
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      await res.body?.cancel().catch(() => undefined)
      throw new Error("response_too_large")
    }
    const bytes =
      maxBytes <= 512 * 1024
        ? new Uint8Array(await res.arrayBuffer())
        : await readStreamWithLimit(
            res.body,
            res.headers.get("Content-Length"),
            maxBytes,
            () => res.arrayBuffer()
          )
    if (bytes.byteLength > maxBytes) throw new Error("response_too_large")
    return { status: res.status, bytes }
  } finally {
    clearTimeout(timer)
  }
}

function decodeUTF8(bytes: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes)
}

function parseHKPIndexKeyIds(indexText: string): string[] {
  const candidates: Array<{ id: string; created: number }> = []
  for (const rawLine of indexText.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line.startsWith("pub:")) continue
    const cols = line.split(":")
    if (cols.length < 2) continue
    const keyId = cols[1].trim().replace(/^0x/i, "").toUpperCase()
    if (!/^[0-9A-F]{8,40}$/.test(keyId)) continue
    const flags = (cols[6] || "").toLowerCase()
    if (flags.includes("r") || flags.includes("d") || flags.includes("e")) continue
    const created = Number(cols[4] || 0)
    candidates.push({ id: keyId, created: Number.isFinite(created) ? created : 0 })
  }
  candidates.sort((a, b) => b.created - a.created)
  const unique: string[] = []
  for (const c of candidates) {
    if (!unique.includes(c.id)) unique.push(c.id)
    if (unique.length >= MAX_HKP_RESULTS) break
  }
  return unique
}

function parseOpenPGPKeyRData(dataField: string): Uint8Array | null {
  const trimmed = String(dataField || "").trim()
  if (!trimmed) return null
  const rfc3597 = trimmed.match(/^\\#\s+(\d+)\s+([0-9a-fA-F\s]+)$/)
  if (rfc3597) {
    const expectedLen = Number(rfc3597[1])
    const bytes = hexToBytes(rfc3597[2])
    if (!bytes || bytes.length !== expectedLen || bytes.length > MAX_KEY_BYTES) return null
    return bytes
  }
  if (/^[0-9a-fA-F\s]+$/.test(trimmed)) {
    const bytes = hexToBytes(trimmed)
    if (bytes && bytes.length > 0 && bytes.length <= MAX_KEY_BYTES) return bytes
  }
  try {
    const cleaned = trimmed.replace(/\s+/g, "")
    const bin = atob(cleaned)
    if (bin.length === 0 || bin.length > MAX_KEY_BYTES) return null
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
    return out
  } catch {
    return null
  }
}

async function queryWKD(parsed: ParsedDiscoverQuery): Promise<{
  items: PGPDiscoverItem[]
  error?: PGPDiscoverError
}> {
  if (parsed.queryType !== "email" || !parsed.local || !parsed.domain) {
    return { items: [] }
  }
  const lowerLocal = parsed.local.toLowerCase()
  const hash = zBase32Encode(await sha1Bytes(lowerLocal))
  const encodedLocal = encodeURIComponent(lowerLocal)
  const urls = [
    `https://openpgpkey.${parsed.domain}/.well-known/openpgpkey/${parsed.domain}/hu/${hash}?l=${encodedLocal}`,
    `https://${parsed.domain}/.well-known/openpgpkey/hu/${hash}?l=${encodedLocal}`,
  ]
  let lastErr: string | null = null
  for (const targetUrl of urls) {
    try {
      const res = await fetchWithLimit(targetUrl, {
        headers: { Accept: "application/octet-stream, application/pgp-keys" },
      })
      if (res.status === 200 && res.bytes.length > 0) {
        const text = decodeUTF8(res.bytes).trim()
        const validArmor = validatePublicArmor(text, true)
        if (validArmor) {
          return { items: [{ source: "wkd", publicKeyArmored: validArmor }] }
        }
        if (text.startsWith(ARMOR_PUB_BEGIN) || text.includes(ARMOR_PRIV_BEGIN)) {
          return { items: [] }
        }
        if ((res.bytes[0] & 0x80) !== 0) {
          return { items: [{ source: "wkd", keyDataBase64: bytesToBase64(res.bytes) }] }
        }
      }
      if (res.status !== 200 && res.status !== 404) {
        lastErr = `http_${res.status}`
      }
    } catch (err) {
      lastErr =
        err instanceof Error && err.name === "AbortError"
          ? "timeout"
          : err instanceof Error && err.message === "response_too_large"
            ? "response_too_large"
            : "network_error"
    }
  }
  return lastErr ? { items: [], error: { source: "wkd", reason: lastErr } } : { items: [] }
}

async function queryOpenPGP(parsed: ParsedDiscoverQuery): Promise<{
  items: PGPDiscoverItem[]
  error?: PGPDiscoverError
}> {
  let targetUrl: string
  if (parsed.queryType === "email") {
    targetUrl = `https://keys.openpgp.org/vks/v1/by-email/${encodeURIComponent(parsed.query)}`
  } else if (parsed.queryType === "fingerprint") {
    targetUrl = `https://keys.openpgp.org/vks/v1/by-fingerprint/${parsed.query}`
  } else {
    targetUrl = `https://keys.openpgp.org/vks/v1/by-keyid/${parsed.query}`
  }
  try {
    const res = await fetchWithLimit(targetUrl, {
      headers: { Accept: "application/pgp-keys, text/plain" },
    })
    if (res.status === 404) return { items: [] }
    if (res.status !== 200) {
      return { items: [], error: { source: "openpgp", reason: `http_${res.status}` } }
    }
    const validArmor = validatePublicArmor(decodeUTF8(res.bytes), false)
    if (validArmor) {
      return { items: [{ source: "openpgp", publicKeyArmored: validArmor }] }
    }
    return { items: [] }
  } catch (err) {
    const reason =
      err instanceof Error && err.name === "AbortError"
        ? "timeout"
        : err instanceof Error && err.message === "response_too_large"
          ? "response_too_large"
          : "network_error"
    return { items: [], error: { source: "openpgp", reason } }
  }
}

async function queryHKP(parsed: ParsedDiscoverQuery): Promise<{
  items: PGPDiscoverItem[]
  error?: PGPDiscoverError
}> {
  const base = "https://keyserver.ubuntu.com/pks/lookup"
  try {
    if (parsed.queryType === "fingerprint" || parsed.queryType === "keyid") {
      const targetUrl = `${base}?op=get&options=mr&search=0x${parsed.query}`
      const res = await fetchWithLimit(targetUrl)
      if (res.status === 404) return { items: [] }
      if (res.status !== 200) {
        return { items: [], error: { source: "hkp", reason: `http_${res.status}` } }
      }
      const validArmor = validatePublicArmor(decodeUTF8(res.bytes), false)
      return validArmor
        ? { items: [{ source: "hkp", publicKeyArmored: validArmor }] }
        : { items: [] }
    }

    const indexUrl = `${base}?op=index&options=mr&exact=on&search=${encodeURIComponent(
      parsed.query
    )}`
    const idxRes = await fetchWithLimit(indexUrl, {}, SOURCE_TIMEOUT_MS, 64 * 1024)
    if (idxRes.status === 404) return { items: [] }
    if (idxRes.status !== 200) {
      return { items: [], error: { source: "hkp", reason: `http_${idxRes.status}` } }
    }
    const keyIds = parseHKPIndexKeyIds(decodeUTF8(idxRes.bytes))
    if (keyIds.length === 0) return { items: [] }
    const fetched = await Promise.all(
      keyIds.map(async (id) => {
        try {
          const getUrl = `${base}?op=get&options=mr&search=0x${id}`
          const res = await fetchWithLimit(getUrl)
          if (res.status !== 200) return null
          const validArmor = validatePublicArmor(decodeUTF8(res.bytes), false)
          return validArmor
            ? ({ source: "hkp", publicKeyArmored: validArmor } as PGPDiscoverItem)
            : null
        } catch {
          return null
        }
      })
    )
    return { items: fetched.filter((x): x is PGPDiscoverItem => x !== null) }
  } catch (err) {
    const reason =
      err instanceof Error && err.name === "AbortError"
        ? "timeout"
        : err instanceof Error && err.message === "response_too_large"
          ? "response_too_large"
          : "network_error"
    return { items: [], error: { source: "hkp", reason } }
  }
}

async function queryDANE(parsed: ParsedDiscoverQuery): Promise<{
  items: PGPDiscoverItem[]
  error?: PGPDiscoverError
}> {
  if (parsed.queryType !== "email" || !parsed.local || !parsed.domain) {
    return { items: [] }
  }
  try {
    const digest = await sha256Bytes(parsed.local.toLowerCase())
    const hex56 = bytesToHex(digest.subarray(0, 28))
    const qName = `${hex56}._openpgpkey.${parsed.domain}`
    const targetUrl = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(
      qName
    )}&type=OPENPGPKEY`
    const res = await fetchWithLimit(
      targetUrl,
      { headers: { Accept: "application/dns-json" } },
      SOURCE_TIMEOUT_MS,
      256 * 1024
    )
    if (res.status === 404) return { items: [] }
    if (res.status !== 200) {
      return { items: [], error: { source: "dane", reason: `http_${res.status}` } }
    }
    const payload = JSON.parse(decodeUTF8(res.bytes)) as {
      Answer?: Array<{ type?: number; data?: string }>
    }
    const items: PGPDiscoverItem[] = []
    for (const ans of payload.Answer || []) {
      if (ans?.type !== 61 || !ans.data) continue
      const decoded = parseOpenPGPKeyRData(ans.data)
      if (!decoded || decoded.length === 0 || (decoded[0] & 0x80) === 0) continue
      items.push({ source: "dane", keyDataBase64: bytesToBase64(decoded) })
    }
    return { items }
  } catch (err) {
    const reason =
      err instanceof Error && err.name === "AbortError"
        ? "timeout"
        : err instanceof Error && err.message === "response_too_large"
          ? "response_too_large"
          : "network_error"
    return { items: [], error: { source: "dane", reason } }
  }
}

export async function discoverPGPPublicKeys(
  rawQuery: string,
  rawSources: string | null
): Promise<{ status: number; body: Record<string, unknown> }> {
  const parsed = parseDiscoverQuery(rawQuery)
  if (!parsed) {
    return {
      status: 400,
      body: { error: "invalid pgp discovery query; expected email, fingerprint, or key id" },
    }
  }
  const sources = parseDiscoverSources(rawSources)
  const tasks: Array<Promise<{ items: PGPDiscoverItem[]; error?: PGPDiscoverError }>> = []
  for (const source of sources) {
    if (source === "wkd") tasks.push(queryWKD(parsed))
    else if (source === "openpgp") tasks.push(queryOpenPGP(parsed))
    else if (source === "hkp") tasks.push(queryHKP(parsed))
    else if (source === "dane") tasks.push(queryDANE(parsed))
  }
  const results = await Promise.all(tasks)
  const items: PGPDiscoverItem[] = []
  const errors: PGPDiscoverError[] = []
  for (const r of results) {
    items.push(...r.items)
    if (r.error) errors.push(r.error)
  }
  return {
    status: 200,
    body: {
      query: parsed.query,
      queryType: parsed.queryType,
      items,
      errors,
    },
  }
}

async function postJSONWithLimit(
  url: string,
  payload: Record<string, unknown>,
  timeoutMs = PUBLISH_TIMEOUT_MS,
  maxBytes = PUBLISH_MAX_RESP_BYTES
): Promise<{ status: number; json: Record<string, unknown> | null }> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(payload),
      redirect: "error",
      signal: controller.signal,
    })
    const contentLength = Number(res.headers.get("Content-Length") || 0)
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      await res.body?.cancel().catch(() => undefined)
      throw new Error("response_too_large")
    }
    const buf =
      maxBytes <= 512 * 1024
        ? new Uint8Array(await res.arrayBuffer())
        : await readStreamWithLimit(
            res.body,
            res.headers.get("Content-Length"),
            maxBytes,
            () => res.arrayBuffer()
          )
    if (buf.byteLength > maxBytes) throw new Error("response_too_large")
    if (buf.byteLength === 0) return { status: res.status, json: null }
    try {
      const parsed = JSON.parse(decodeUTF8(buf)) as Record<string, unknown>
      return { status: res.status, json: parsed && typeof parsed === "object" ? parsed : null }
    } catch {
      return { status: res.status, json: null }
    }
  } finally {
    clearTimeout(timer)
  }
}

function normalizeStringList(raw: unknown, maxLen: number, lower: boolean): string[] {
  if (!Array.isArray(raw)) return []
  const seen = new Set<string>()
  const out: string[] = []
  for (const entry of raw) {
    if (typeof entry !== "string") continue
    const val = lower ? entry.trim().toLowerCase() : entry.trim()
    if (!val || val.length > 254 || seen.has(val)) continue
    seen.add(val)
    out.push(val)
    if (out.length >= maxLen) break
  }
  return out
}

export async function publishPGPPublicKey(
  payload: {
    publicKeyArmored?: unknown
    requestVerify?: unknown
    addresses?: unknown
    locale?: unknown
  },
  options?: { allowedAddresses?: ReadonlySet<string> }
): Promise<{ status: number; body: Record<string, unknown> }> {
  const armored = typeof payload.publicKeyArmored === "string" ? payload.publicKeyArmored.trim() : ""
  const armoredBytes = new TextEncoder().encode(armored).byteLength
  if (!armored || armoredBytes > MAX_KEY_BYTES || !validatePublicArmor(armored, false)) {
    return {
      status: 400,
      body: { error: "valid armored pgp public key required (private keys are rejected)" },
    }
  }

  const requestVerify = payload.requestVerify !== false
  const requestedFilter = normalizeStringList(payload.addresses, 20, true)
  const locale = normalizeStringList(payload.locale, 5, false)
  const allowedAddresses = options?.allowedAddresses

  if (requestVerify && allowedAddresses && requestedFilter.length > 0) {
    const unauthorized = requestedFilter.some((addr) => !allowedAddresses.has(addr))
    if (unauthorized) {
      return {
        status: 403,
        body: { error: "cannot request key verification for unowned email address" },
      }
    }
  }

  let uploadRes: { status: number; json: Record<string, unknown> | null }
  try {
    uploadRes = await postJSONWithLimit("https://keys.openpgp.org/vks/v1/upload", {
      keytext: armored,
    })
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === "AbortError"
    return {
      status: isTimeout ? 504 : 502,
      body: { error: isTimeout ? "keyserver upload timed out" : "keyserver upload failed" },
    }
  }

  if (uploadRes.status < 200 || uploadRes.status >= 300) {
    const mappedStatus =
      uploadRes.status === 429
        ? 429
        : uploadRes.status === 503
          ? 503
          : uploadRes.status === 400 || uploadRes.status === 422
            ? 400
            : 502
    const safeError =
      mappedStatus === 429
        ? "keyserver rate limit exceeded"
        : mappedStatus === 503
          ? "keyserver temporarily unavailable"
          : mappedStatus === 400
            ? "keyserver rejected public key"
            : "keyserver upload failed"
    return {
      status: mappedStatus,
      body: { error: safeError },
    }
  }

  const rawStatus = uploadRes.json?.status
  const statusMap: Record<string, string> = {}
  if (rawStatus && typeof rawStatus === "object" && !Array.isArray(rawStatus)) {
    for (const [k, v] of Object.entries(rawStatus)) {
      if (typeof v === "string") statusMap[k] = v
    }
  }
  const token = typeof uploadRes.json?.token === "string" ? uploadRes.json.token.trim() : ""
  const keyFpr =
    typeof uploadRes.json?.key_fpr === "string" ? uploadRes.json.key_fpr.toUpperCase() : ""

  let verificationRequested = false
  let requestedAddresses: string[] = []
  let verifyError = ""

  if (requestVerify && token) {
    const toVerify: string[] = []
    for (const [addr, state] of Object.entries(statusMap)) {
      const normalized = addr.toLowerCase()
      if (allowedAddresses && !allowedAddresses.has(normalized)) continue
      const matchesFilter = requestedFilter.length === 0 || requestedFilter.includes(normalized)
      if (matchesFilter && (state === "unpublished" || state === "none")) {
        toVerify.push(addr)
      }
    }
    if (toVerify.length > 0) {
      try {
        const verifyBody: Record<string, unknown> = { token, addresses: toVerify }
        if (locale.length > 0) verifyBody.locale = locale
        const verifyRes = await postJSONWithLimit(
          "https://keys.openpgp.org/vks/v1/request-verify",
          verifyBody
        )
        if (verifyRes.status >= 200 && verifyRes.status < 300) {
          const nextStatus = verifyRes.json?.status
          if (nextStatus && typeof nextStatus === "object" && !Array.isArray(nextStatus)) {
            for (const [k, v] of Object.entries(nextStatus)) {
              if (typeof v === "string") statusMap[k] = v
            }
          }
          verificationRequested = true
          requestedAddresses = toVerify
        } else {
          verifyError =
            verifyRes.status === 429
              ? "verification request rate limit exceeded"
              : verifyRes.status === 503
                ? "verification service temporarily unavailable"
                : verifyRes.status === 400 || verifyRes.status === 422
                  ? "verification request rejected"
                  : "verification request failed"
        }
      } catch (err) {
        verifyError =
          err instanceof Error && err.name === "AbortError"
            ? "verification request timed out"
            : "verification request failed"
      }
    }
  }

  return {
    status: 200,
    body: {
      keyFpr,
      status: statusMap,
      verificationRequested,
      requestedAddresses,
      ...(verifyError ? { verifyError } : {}),
      manageUrl: OPENPGP_MANAGE_URL,
    },
  }
}
