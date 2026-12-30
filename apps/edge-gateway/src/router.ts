import {
  collectCompositeNodeIdsDeep,
  encodeCompositeId,
  parseCompositeId,
  prefixIdsDeep,
  stripIdsDeep,
} from "./composite-id.ts"
import { discoverPGPPublicKeys, publishPGPPublicKey } from "./pgp-discover.ts"
import {
  createEdgeSession,
  destroyEdgeSession,
  readEdgeSession,
  revokeAllUserSessions,
} from "./session.ts"
import {
  signGatewayHeaders,
  signPresignedAttachmentURL,
  signPresignedSendURL,
} from "./signer.ts"
import {
  getAllMappedTargetEmails,
  getKV,
  loadNodesFromEnv,
  loadUserIdentityMap,
  resolveActAsEmail,
  resolveAuthorizedActAsEmail,
  type EdgeContext,
  type EdgeEnv,
  type EdgeSession,
  type NodeConfig,
  type UserIdentityMap,
} from "./types.ts"

const UPSTREAM_TIMEOUT_MS = 10_000
const GET_FIRST_ATTEMPT_TIMEOUT_MS = 2_200
const FANOUT_CONCURRENCY = 6
const MAX_UNIFIED_MAILBOXES = 48
const CURSOR_DONE_SENTINEL = "__DONE__"
const encoder = new TextEncoder()

let cachedDomainMap: { expiresAt: number; map: Record<string, string> } = {
  expiresAt: 0,
  map: {},
}
let inFlightDomainIndex: Promise<Record<string, string>> | null = null

const cachedUserMailboxes = new Map<
  string,
  { expiresAt: number; targets: Array<{ nodeId: string; rawMailboxId: string }> }
>()
const inFlightUserMailboxes = new Map<
  string,
  Promise<{ targets: Array<{ node: NodeConfig; rawMailboxId: string }>; degraded: string[] }>
>()
const cachedPrimaryMailboxId = new Map<string, { expiresAt: number; rawId: string }>()
const nodeNativeAllSupport = new Map<string, { supported: boolean; expiresAt: number }>()

const NATIVE_ALL_SUPPORT_TTL_MS = 5 * 60_000

function canTryNativeAll(nodeId: string): boolean {
  const entry = nodeNativeAllSupport.get(nodeId)
  if (!entry || Date.now() >= entry.expiresAt) return true
  return entry.supported
}

function recordNativeAllSupport(nodeId: string, supported: boolean): void {
  nodeNativeAllSupport.set(nodeId, { supported, expiresAt: Date.now() + NATIVE_ALL_SUPPORT_TTL_MS })
}

function clearMailboxCaches(): void {
  cachedUserMailboxes.clear()
  inFlightUserMailboxes.clear()
  cachedPrimaryMailboxId.clear()
}

export function resetGatewayCachesForTest(): void {
  cachedDomainMap = { expiresAt: 0, map: {} }
  inFlightDomainIndex = null
  nodeNativeAllSupport.clear()
  clearMailboxCaches()
}

async function runWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  fn: (item: T) => Promise<R>
): Promise<R[]> {
  if (items.length === 0) return []
  const results = new Array<R>(items.length)
  let nextIdx = 0
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (true) {
      const i = nextIdx++
      if (i >= items.length) break
      results[i] = await fn(items[i])
    }
  })
  await Promise.all(workers)
  return results
}

function encodeBackendMessageCursor(receivedAt: string, rawId: string): string {
  const payload = JSON.stringify({ receivedAt, id: rawId })
  return btoa(payload).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

function normalizeMailListLimit(raw: string | null): number {
  const n = Number(raw || 30)
  if (n === 20 || n === 30 || n === 50) return n
  return 30
}

async function listActiveUserMailboxes(params: {
  nodes: NodeConfig[]
  session: EdgeSession
  identityMap: UserIdentityMap
}): Promise<{ targets: Array<{ node: NodeConfig; rawMailboxId: string }>; degraded: string[] }> {
  const nodeById = new Map(params.nodes.map((n) => [n.id, n]))
  const cacheKey = `${params.session.email.toLowerCase()}|${params.nodes.map((n) => n.id).join(",")}`
  const cached = cachedUserMailboxes.get(cacheKey)
  if (cached && Date.now() < cached.expiresAt && cached.targets.length > 0) {
    const resolved = cached.targets
      .map((t) => {
        const node = nodeById.get(t.nodeId)
        return node ? { node, rawMailboxId: t.rawMailboxId } : null
      })
      .filter((x): x is { node: NodeConfig; rawMailboxId: string } => x !== null)
    if (resolved.length > 0) {
      return { targets: resolved, degraded: [] }
    }
  }

  const inflight = inFlightUserMailboxes.get(cacheKey)
  if (inflight) return inflight

  const promise = (async () => {
    const degraded: string[] = []
    const targets: Array<{ node: NodeConfig; rawMailboxId: string }> = []
    await Promise.all(
      params.nodes.map(async (node) => {
        try {
          const res = await fetchNode({
            node,
            method: "GET",
            path: "/api/mail/mailboxes",
            session: params.session,
            identityMap: params.identityMap,
            ensureUser: false,
          })
          if (res.status === 401 || res.status === 403 || res.status === 404) return
          if (!res.ok) {
            degraded.push(node.id)
            return
          }
          const data = (await res.json()) as {
            items?: Array<{ id?: string; status?: string }>
          }
          for (const mbx of data.items || []) {
            if (mbx.id && mbx.status !== "disabled" && targets.length < MAX_UNIFIED_MAILBOXES) {
              targets.push({ node, rawMailboxId: mbx.id })
            }
          }
        } catch {
          degraded.push(node.id)
        }
      })
    )

    if (degraded.length === 0 && targets.length > 0) {
      cachedUserMailboxes.set(cacheKey, {
        expiresAt: Date.now() + 15_000,
        targets: targets.map((t) => ({ nodeId: t.node.id, rawMailboxId: t.rawMailboxId })),
      })
    }
    return { targets, degraded }
  })()

  inFlightUserMailboxes.set(cacheKey, promise)
  try {
    return await promise
  } finally {
    inFlightUserMailboxes.delete(cacheKey)
  }
}

const TWO_PART_PUBLIC_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "gov.uk",
  "ac.uk",
  "com.cn",
  "net.cn",
  "org.cn",
  "gov.cn",
  "com.hk",
  "com.tw",
  "com.au",
  "co.jp",
  "co.kr",
  "com.sg",
  "com.br",
])

function registrableDomain(hostname: string): string {
  const parts = hostname.trim().toLowerCase().split(".").filter(Boolean)
  if (parts.length <= 2) return parts.join(".")
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`
  if (TWO_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`
  }
  return lastTwo
}

function sharesRootDomain(urlA: string, urlB: string): boolean {
  try {
    const hostA = new URL(urlA).hostname
    const hostB = new URL(urlB).hostname
    if (!hostA || !hostB) return false
    return registrableDomain(hostA) === registrableDomain(hostB)
  } catch {
    return false
  }
}

type PresignSendKind = "send" | "draft" | "draft_update" | "schedule_send"

const VALID_PRESIGN_SEND_KINDS = new Set<PresignSendKind>([
  "send",
  "draft",
  "draft_update",
  "schedule_send",
])

async function resolvePresignSendTarget(params: {
  mailboxId?: string
  kind?: string
  draftId?: string
  primaryNode: NodeConfig
  nodeById: Map<string, NodeConfig>
  knownNodeIds: Set<string>
  session: EdgeSession
  identityMap: UserIdentityMap
}): Promise<
  | { error: Response }
  | {
      targetNode: NodeConfig
      rawMailboxId: string
      rawDraftId: string
      kind: PresignSendKind
      uid: string
    }
> {
  const rawKind = (params.kind || "send").trim() as PresignSendKind
  if (!VALID_PRESIGN_SEND_KINDS.has(rawKind)) {
    return { error: jsonResponse({ error: "unsupported presign kind" }, 400) }
  }
  let targetNode = params.primaryNode
  let rawMailboxId = params.mailboxId || ""
  let rawDraftId = params.draftId || ""

  const parsedMbx = parseCompositeId(rawMailboxId, params.knownNodeIds)
  if (parsedMbx) {
    targetNode = params.nodeById.get(parsedMbx.nodeId) || params.primaryNode
    rawMailboxId = parsedMbx.rawId
  } else if (rawMailboxId === "all" || !rawMailboxId) {
    rawMailboxId = await resolveDefaultPrimaryMailboxId({
      primaryNode: params.primaryNode,
      session: params.session,
      identityMap: params.identityMap,
    })
  }
  const parsedDraft = parseCompositeId(rawDraftId, params.knownNodeIds)
  if (parsedMbx && parsedDraft && parsedMbx.nodeId !== parsedDraft.nodeId) {
    return { error: jsonResponse({ error: "cross-node draft reference is not allowed" }, 400) }
  }
  if (parsedDraft) {
    if (!parsedMbx) targetNode = params.nodeById.get(parsedDraft.nodeId) || params.primaryNode
    rawDraftId = parsedDraft.rawId
  }

  const uid = resolveAuthorizedActAsEmail(params.session.email, targetNode.id, params.identityMap)
  if (uid === null) {
    return { error: jsonResponse({ error: "cross-node identity conflict" }, 403) }
  }
  return { targetNode, rawMailboxId, rawDraftId, kind: rawKind, uid }
}

const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
}

function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  })
}

function hasUnsafePath(rawPathname: string): boolean {
  if (!rawPathname || rawPathname.includes("\\") || rawPathname.includes("\0")) return true
  const rawLower = rawPathname.toLowerCase()
  if (rawLower.includes("%2e%2e") || rawLower.includes("%5c") || rawLower.includes("%00")) {
    return true
  }
  let decoded = rawPathname
  try {
    decoded = decodeURIComponent(rawPathname)
  } catch {
    return true
  }
  const lower = decoded.toLowerCase()
  return (
    rawPathname.includes("..") ||
    lower.includes("..") ||
    lower.includes("\\") ||
    lower.includes("\0")
  )
}

async function resolveDefaultPrimaryMailboxId(params: {
  primaryNode: NodeConfig
  session: EdgeSession
  identityMap: UserIdentityMap
}): Promise<string> {
  const cacheKey = `${params.primaryNode.id}|${params.session.email.toLowerCase()}`
  const cached = cachedPrimaryMailboxId.get(cacheKey)
  if (cached && Date.now() < cached.expiresAt && cached.rawId) {
    return cached.rawId
  }
  const mbxRes = await fetchNode({
    node: params.primaryNode,
    method: "GET",
    path: "/api/mail/mailboxes",
    rawQuery: "owned=1",
    session: params.session,
    identityMap: params.identityMap,
  })
  if (!mbxRes.ok) return ""
  const mbxData = (await mbxRes.json()) as {
    items?: Array<{ id?: string; address?: string; status?: string }>
  }
  const items = (mbxData.items || []).filter((m) => m.id && m.status !== "disabled")
  if (items.length === 0) return ""
  const preferredEmail = resolveActAsEmail(
    params.session.email,
    params.primaryNode.id,
    params.identityMap
  )
  const exact = items.find((m) => (m.address || "").trim().toLowerCase() === preferredEmail)
  const chosen = (exact?.id || items[0]?.id || "").trim()
  if (chosen) {
    cachedPrimaryMailboxId.set(cacheKey, { expiresAt: Date.now() + 60_000, rawId: chosen })
  }
  return chosen
}

interface PrimaryUserMeta {
  id: string
  email: string
  displayName: string
  role: string
  disabled: boolean
}

async function parseJsonObject(
  request: Request
): Promise<{ ok: true; value: Record<string, unknown> } | { ok: false; response: Response }> {
  try {
    const parsed = await request.json()
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, response: jsonResponse({ error: "invalid JSON body" }, 400) }
    }
    return { ok: true, value: parsed as Record<string, unknown> }
  } catch {
    return { ok: false, response: jsonResponse({ error: "invalid JSON body" }, 400) }
  }
}

async function requireFreshAdminSession(params: {
  primaryNode: NodeConfig
  session: EdgeSession
  identityMap: UserIdentityMap
  clientIP?: string
}): Promise<Response | null> {
  if (params.session.role !== "admin") {
    return jsonResponse({ error: "admin access required" }, 403)
  }
  try {
    const res = await fetchNode({
      node: params.primaryNode,
      method: "GET",
      path: "/api/me",
      session: params.session,
      identityMap: params.identityMap,
      clientIP: params.clientIP,
      timeoutMs: 4500,
    })
    if (res.status === 401 || res.status === 403) {
      return jsonResponse({ error: "admin access required" }, res.status)
    }
    if (!res.ok) {
      return jsonResponse({ error: "unable to verify administrator role" }, 502)
    }
    const data = (await res.json()) as { user?: { role?: string; disabled?: boolean } }
    if (!data.user || data.user.disabled || data.user.role !== "admin") {
      return jsonResponse({ error: "admin access required" }, 403)
    }
    return null
  } catch {
    return jsonResponse({ error: "unable to verify administrator role" }, 502)
  }
}

async function lookupPrimaryUserById(params: {
  primaryNode: NodeConfig
  primaryUserId: string
  session: EdgeSession
  identityMap: UserIdentityMap
}): Promise<PrimaryUserMeta | null> {
  const usersRes = await fetchNode({
    node: params.primaryNode,
    method: "GET",
    path: "/api/admin/users",
    session: params.session,
    identityMap: params.identityMap,
  })
  if (!usersRes.ok) return null
  const usersData = (await usersRes.json()) as { items?: Array<PrimaryUserMeta> }
  return usersData.items?.find((u) => u.id === params.primaryUserId) || null
}

async function resolveSecondaryNodeUserId(params: {
  primaryNode: NodeConfig
  targetNode: NodeConfig
  primaryUserId: string
  session: EdgeSession
  identityMap: UserIdentityMap
}): Promise<string | null> {
  if (params.targetNode.id === params.primaryNode.id || !params.primaryUserId) return null
  const owner = await lookupPrimaryUserById(params)
  if (!owner) return null
  const targetEmail = resolveActAsEmail(owner.email, params.targetNode.id, params.identityMap)
  const syncRes = await fetchNode({
    node: params.targetNode,
    method: "POST",
    path: "/api/internal/users/sync",
    bodyBytes: encoder.encode(
      JSON.stringify({
        email: targetEmail,
        displayName: owner.displayName,
        role: owner.role,
        disabled: owner.disabled,
      })
    ),
    identityMap: params.identityMap,
  })
  if (!syncRes.ok) return null
  const synced = (await syncRes.json()) as { user?: { id?: string } }
  return synced.user?.id || null
}

function getClientIP(request: Request): string {
  return (
    request.headers.get("EO-Client-IP") ||
    request.headers.get("CF-Connecting-IP") ||
    request.headers.get("X-Real-IP") ||
    request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ||
    ""
  )
}

function getPrimaryNode(nodes: NodeConfig[], env: EdgeEnv): NodeConfig {
  const preferred = String(env.PRIMARY_AUTH_NODE || "sg").trim()
  return (
    nodes.find((n) => n.id === preferred && n.enabled) ||
    nodes.find((n) => n.enabled) ||
    nodes[0]
  )
}

async function fetchNode(params: {
  node: NodeConfig
  method: string
  path: string
  rawQuery?: string
  bodyBytes?: Uint8Array
  contentType?: string
  session?: EdgeSession | null
  identityMap: UserIdentityMap
  ensureUser?: boolean
  clientIP?: string
  timeoutMs?: number
  retryable?: boolean
}): Promise<Response> {
  const method = params.method.toUpperCase()
  const rawQuery = params.rawQuery || ""
  const bodyBytes = params.bodyBytes || new Uint8Array(0)
  let actAs = ""
  if (params.session) {
    const authorized = resolveAuthorizedActAsEmail(
      params.session.email,
      params.node.id,
      params.identityMap
    )
    if (authorized === null) {
      return jsonResponse({ error: "cross-node identity conflict" }, 403)
    }
    actAs = authorized
  }
  const url = `${params.node.originUrl}${params.path}${rawQuery ? `?${rawQuery}` : ""}`
  const isIdempotent = method === "GET" || method === "HEAD"
  const maxAttempts = isIdempotent && params.retryable !== false ? 2 : 1
  const totalTimeout = params.timeoutMs ?? UPSTREAM_TIMEOUT_MS

  let lastErr: unknown
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    // Always mint a fresh HMAC timestamp + nonce per attempt so retries never hit replay rejection.
    const sigHeaders = await signGatewayHeaders({
      secret: params.node.gatewaySecret,
      method,
      path: params.path,
      rawQuery,
      bodyBytes,
      actAs,
      actAsRole: params.session?.role,
      actAsName: params.session?.displayName,
      ensureUser: params.ensureUser,
      clientIP: params.clientIP,
      sessionIat: params.session?.issuedAt,
    })
    const headers = new Headers(sigHeaders)
    if (params.contentType) {
      headers.set("Content-Type", params.contentType)
    } else if (bodyBytes.length > 0) {
      headers.set("Content-Type", "application/json")
    }

    const attemptTimeout =
      attempt < maxAttempts ? Math.min(GET_FIRST_ATTEMPT_TIMEOUT_MS, totalTimeout) : totalTimeout
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), attemptTimeout)
    try {
      const res = await fetch(url, {
        method,
        headers,
        body:
          method === "GET" || method === "HEAD" || bodyBytes.length === 0 ? undefined : bodyBytes,
        signal: controller.signal,
      })
      if (
        attempt < maxAttempts &&
        (res.status === 502 || res.status === 503 || res.status === 504)
      ) {
        try {
          await res.body?.cancel()
        } catch {
          // Ignore cancel error on transient gateway response.
        }
        continue
      }
      return res
    } catch (err) {
      lastErr = err
      if (attempt >= maxAttempts) throw err
    } finally {
      clearTimeout(timer)
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error("upstream fetch failed")
}

async function updateDomainIndexKV(env: EdgeEnv, map: Record<string, string>): Promise<void> {
  cachedDomainMap = { expiresAt: Date.now() + 30_000, map }
  const kv = getKV(env)
  if (kv) {
    await kv.put("route:domains:index", JSON.stringify(map))
  }
}

async function loadDomainIndexWithStatus(
  env: EdgeEnv,
  nodes: NodeConfig[],
  session: EdgeSession,
  identityMap: UserIdentityMap,
  forceRefresh = false
): Promise<{ map: Record<string, string>; failedNodes: string[] }> {
  if (!forceRefresh && Date.now() < cachedDomainMap.expiresAt && Object.keys(cachedDomainMap.map).length > 0) {
    return { map: cachedDomainMap.map, failedNodes: [] }
  }
  const kv = getKV(env)
  if (!forceRefresh && kv) {
    const raw = await kv.get("route:domains:index")
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Record<string, string>
        cachedDomainMap = { expiresAt: Date.now() + 30_000, map: parsed }
        return { map: parsed, failedNodes: [] }
      } catch {
        // Rebuild below.
      }
    }
  }

  if (inFlightDomainIndex && !forceRefresh) {
    const map = await inFlightDomainIndex
    return { map, failedNodes: [] }
  }

  const failedNodes: string[] = []
  const promise = (async () => {
    const map: Record<string, string> = {}
    const enabledNodes = nodes.filter((n) => n.enabled)
    await Promise.all(
      enabledNodes.map(async (node) => {
        try {
          const res = await fetchNode({
            node,
            method: "GET",
            path: "/api/admin/domains",
            session,
            identityMap,
          })
          if (!res.ok) {
            failedNodes.push(node.id)
            return
          }
          const data = (await res.json()) as { items?: Array<{ name?: string }> }
          for (const d of data.items || []) {
            if (d.name) map[d.name.toLowerCase()] = node.id
          }
        } catch {
          failedNodes.push(node.id)
        }
      })
    )
    if (failedNodes.length === 0) {
      await updateDomainIndexKV(env, map)
    }
    return map
  })()
  if (!forceRefresh) inFlightDomainIndex = promise
  try {
    const map = await promise
    return { map, failedNodes }
  } finally {
    if (inFlightDomainIndex === promise) inFlightDomainIndex = null
  }
}

function encodeMergedCursor(cursors: Record<string, string>): string {
  const nonEmpty: Record<string, string> = {}
  for (const [k, v] of Object.entries(cursors)) {
    if (v) nonEmpty[k] = v
  }
  if (Object.keys(nonEmpty).length === 0) return ""
  return btoa(JSON.stringify(nonEmpty))
}

function decodeMergedCursor(cursor: string): Record<string, string> {
  if (!cursor) return {}
  try {
    const parsed = JSON.parse(atob(cursor))
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, string>
    }
  } catch {
    // Ignore non-composite cursor.
  }
  return {}
}

function itemTimestamp(item: Record<string, unknown>): number {
  const raw =
    item.receivedAt ||
    item.latestReceivedAt ||
    item.lastMessageAt ||
    item.createdAt ||
    item.updatedAt
  if (typeof raw !== "string") return 0
  const parsed = Date.parse(raw)
  return Number.isFinite(parsed) ? parsed : 0
}

function extractCompositePathParam(
  pathname: string,
  knownNodeIds: ReadonlySet<string>
): { nodeId: string; strippedPath: string; rawId: string; conflict?: boolean } | null {
  const segments = pathname.split("/")
  const next = [...segments]
  let matchedNodeId = ""
  let firstRawId = ""
  let conflict = false
  for (let i = 0; i < segments.length; i++) {
    let decoded: string
    try {
      decoded = decodeURIComponent(segments[i])
    } catch {
      continue
    }
    const parsed = parseCompositeId(decoded, knownNodeIds)
    if (parsed) {
      if (!matchedNodeId) {
        matchedNodeId = parsed.nodeId
        firstRawId = parsed.rawId
      } else if (matchedNodeId !== parsed.nodeId) {
        conflict = true
      }
      next[i] = encodeURIComponent(parsed.rawId)
    }
  }
  if (!matchedNodeId) return null
  return {
    nodeId: matchedNodeId,
    rawId: firstRawId,
    strippedPath: next.join("/"),
    ...(conflict ? { conflict: true } : {}),
  }
}

async function readBodyBytes(request: Request): Promise<Uint8Array> {
  if (request.method === "GET" || request.method === "HEAD") return new Uint8Array(0)
  return new Uint8Array(await request.arrayBuffer())
}

async function passthroughNodeJson(
  res: Response,
  node: NodeConfig,
  annotateTop = false
): Promise<Response> {
  const contentType = res.headers.get("Content-Type") || ""
  if (!contentType.includes("application/json")) {
    const extraHeaders: Record<string, string> = {}
    const contentDisposition = res.headers.get("Content-Disposition")
    if (contentDisposition) extraHeaders["Content-Disposition"] = contentDisposition
    return new Response(res.body, {
      status: res.status,
      headers: {
        "Content-Type": contentType || "application/octet-stream",
        "Cache-Control": "no-store",
        ...SECURITY_HEADERS,
        ...extraHeaders,
      },
    })
  }
  const text = await res.text()
  if (!res.ok || !text) {
    return new Response(text, {
      status: res.status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        ...SECURITY_HEADERS,
      },
    })
  }
  try {
    const parsed = JSON.parse(text)
    const prefixed = prefixIdsDeep(parsed, node.id, node.name, annotateTop)
    return jsonResponse(prefixed, res.status)
  } catch {
    return new Response(text, {
      status: res.status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        ...SECURITY_HEADERS,
      },
    })
  }
}

function resolveRequestedAdminNode(
  request: Request,
  url: URL,
  nodeById: Map<string, NodeConfig>,
  primaryNode: NodeConfig
): { node: NodeConfig; isExplicitSecondary: boolean } | null {
  const rawId = (
    request.headers.get("X-Keaidang-Target-Node") ||
    url.searchParams.get("nodeId") ||
    ""
  ).trim()
  if (!rawId) return { node: primaryNode, isExplicitSecondary: false }
  const found = nodeById.get(rawId)
  if (!found) return null
  return { node: found, isExplicitSecondary: found.id !== primaryNode.id }
}

function stripNodeIdQuery(url: URL): string {
  const q = new URLSearchParams(url.searchParams)
  q.delete("nodeId")
  return q.toString()
}

export async function handleGatewayRequest(context: EdgeContext): Promise<Response> {
  const { request, env } = context
  const url = new URL(request.url)
  const pathname = url.pathname
  const method = request.method.toUpperCase()
  const clientIP = getClientIP(request)

  // Security gate: reject path traversal and block internal/open-API endpoints from browser gateway
  if (hasUnsafePath(pathname)) {
    return jsonResponse({ error: "invalid request path" }, 400)
  }
  if (
    pathname === "/api/internal" ||
    pathname.startsWith("/api/internal/") ||
    pathname === "/api/open" ||
    pathname.startsWith("/api/open/")
  ) {
    return jsonResponse({ error: "not found" }, 404)
  }

  const nodes = loadNodesFromEnv(env)
  if (nodes.length === 0) {
    return jsonResponse({ error: "no backend nodes configured on gateway" }, 503)
  }
  const activeNodes = nodes.filter((n) => n.enabled)
  const nodeById = new Map(activeNodes.map((n) => [n.id, n]))
  const knownNodeIds = new Set(activeNodes.map((n) => n.id))
  const primaryNode = getPrimaryNode(activeNodes, env)
  const identityMap = loadUserIdentityMap(env)

  // 1. Public unauthenticated endpoints -> Primary Identity Node
  if (pathname === "/api/public/settings" || pathname === "/api/favicon.ico") {
    const res = await fetchNode({
      node: primaryNode,
      method,
      path: pathname,
      rawQuery: url.search.slice(1),
      identityMap,
      clientIP,
    })
    return new Response(res.body, {
      status: res.status,
      headers: {
        "Content-Type": res.headers.get("Content-Type") || "application/json",
        "Cache-Control":
          pathname === "/api/favicon.ico"
            ? "public, max-age=3600"
            : "public, max-age=15, stale-while-revalidate=60",
        ...SECURITY_HEADERS,
      },
    })
  }

  // 2. Authentication endpoints (multi-user + optional TOTP 2FA on Primary Identity Node)
  if (
    pathname === "/api/auth/login" ||
    pathname === "/api/auth/register" ||
    pathname === "/api/auth/linuxdo/register" ||
    pathname === "/api/auth/linuxdo/2fa"
  ) {
    const bodyBytes = await readBodyBytes(request)
    if (pathname === "/api/auth/register" && bodyBytes.length > 0) {
      try {
        const regBody = JSON.parse(new TextDecoder().decode(bodyBytes)) as { email?: string }
        const regEmail = String(regBody.email || "").trim().toLowerCase()
        if (regEmail) {
          const mappedTargets = getAllMappedTargetEmails(identityMap)
          if (mappedTargets.has(regEmail)) {
            return jsonResponse({ error: "registration email domain is not allowed" }, 403)
          }
          const atIdx = regEmail.lastIndexOf("@")
          if (atIdx > 0) {
            const regDomain = regEmail.slice(atIdx + 1)
            let knownMap = cachedDomainMap.map
            if (Object.keys(knownMap).length === 0) {
              const kv = getKV(env)
              if (kv) {
                const raw = await kv.get("route:domains:index")
                if (raw) {
                  try {
                    knownMap = JSON.parse(raw) as Record<string, string>
                  } catch {
                    knownMap = {}
                  }
                }
              }
            }
            const ownerNode = knownMap[regDomain]
            if (ownerNode && ownerNode !== primaryNode.id) {
              return jsonResponse({ error: "registration email domain is not allowed" }, 403)
            }
          }
        }
      } catch {
        // Let backend validate malformed JSON.
      }
    }
    const res = await fetchNode({
      node: primaryNode,
      method,
      path: pathname,
      rawQuery: url.search.slice(1),
      bodyBytes,
      contentType: request.headers.get("Content-Type") || "application/json",
      identityMap,
      clientIP,
    })
    const text = await res.text()
    if (!res.ok) {
      return new Response(text, {
        status: res.status,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          ...SECURITY_HEADERS,
        },
      })
    }
    try {
      const parsed = JSON.parse(text) as {
        user?: {
          id: string
          email: string
          displayName?: string
          role?: string
          twoFactorEnabled?: boolean
        }
        twoFactorRequired?: boolean
        requiresTwoFactor?: boolean
      }
      if (parsed.user && !parsed.twoFactorRequired && !parsed.requiresTwoFactor) {
        const issuedAtHeader = Number(res.headers.get("X-Keaidang-Session-Issued-At") || 0)
        const issuedAt =
          Number.isFinite(issuedAtHeader) && issuedAtHeader > 0
            ? Math.floor(issuedAtHeader)
            : Date.now()
        const { setCookieHeader } = await createEdgeSession(request, env, {
          ...parsed.user,
          issuedAt,
        })
        return jsonResponse(parsed, res.status, { "Set-Cookie": setCookieHeader })
      }
      return jsonResponse(parsed, res.status)
    } catch {
      return new Response(text, { status: res.status })
    }
  }

  if (pathname === "/api/auth/logout") {
    const clearCookie = await destroyEdgeSession(request, env)
    return jsonResponse({ ok: true }, 200, { "Set-Cookie": clearCookie })
  }

  // 3. Require valid Edge session for all remaining /api/* routes
  const session = await readEdgeSession(request, env)
  if (!session) {
    return jsonResponse({ error: "authentication required" }, 401)
  }

  // 4. Gateway-native endpoints
  if (pathname === "/api/me/pgp/discover" && method === "GET") {
    const result = await discoverPGPPublicKeys(
      url.searchParams.get("q") || "",
      url.searchParams.get("sources")
    )
    return jsonResponse(result.body, result.status)
  }

  if (pathname === "/api/me/pgp/publish" && method === "POST") {
    let payload: Record<string, unknown>
    try {
      payload = (await request.json()) as Record<string, unknown>
    } catch {
      return jsonResponse({ error: "invalid JSON body" }, 400)
    }
    const result = await publishPGPPublicKey(payload || {})
    return jsonResponse(result.body, result.status)
  }

  if (pathname === "/api/gateway/nodes" && method === "GET") {
    const denied = await requireFreshAdminSession({ primaryNode, session, identityMap, clientIP })
    if (denied) return denied
    const settled = await Promise.all(
      activeNodes.map(async (node) => {
        const transportMode = sharesRootDomain(request.url, node.originUrl)
          ? "direct"
          : "stealth-stream"
        const isPrimary = node.id === primaryNode.id
        const startedAt = Date.now()
        try {
          const res = await fetchNode({
            node,
            method: "GET",
            path: "/api/internal/node-info",
            identityMap,
            timeoutMs: 4500,
          })
          const latencyMs = Date.now() - startedAt
          if (!res.ok) throw new Error(`status ${res.status}`)
          const info = (await res.json()) as {
            domainCount?: number
            mailboxCount?: number
            userCount?: number
            hostname?: string
            backup?: { lastSnapshotAt: string | null; status: string }
          }
          const [domainsRes, backupsRes, maildirRes] = await Promise.allSettled([
            fetchNode({
              node,
              method: "GET",
              path: "/api/admin/domains",
              session,
              identityMap,
              clientIP,
              timeoutMs: 3500,
            }),
            fetchNode({
              node,
              method: "GET",
              path: "/api/admin/backups/destinations",
              session,
              identityMap,
              clientIP,
              timeoutMs: 3500,
            }),
            fetchNode({
              node,
              method: "GET",
              path: "/api/admin/maildir-sync/health",
              session,
              identityMap,
              clientIP,
              timeoutMs: 3500,
            }),
          ])
          let domains: string[] = []
          if (domainsRes.status === "fulfilled" && domainsRes.value.ok) {
            try {
              const dJson = (await domainsRes.value.json()) as {
                items?: Array<{ name?: string; status?: string }>
              }
              domains = (dJson.items || [])
                .filter((d) => d?.name && d.status !== "disabled")
                .map((d) => String(d.name))
                .sort((a, b) => a.localeCompare(b))
            } catch {
              // Ignore optional telemetry parse errors.
            }
          }
          let backupDestinationCount = 0
          let activeBackupDestinationCount = 0
          let backupDestinationTypes: string[] = []
          if (backupsRes.status === "fulfilled" && backupsRes.value.ok) {
            try {
              const bJson = (await backupsRes.value.json()) as {
                items?: Array<{ type?: string; disabled?: boolean }>
              }
              const items = bJson.items || []
              backupDestinationCount = items.length
              activeBackupDestinationCount = items.filter((it) => !it.disabled).length
              backupDestinationTypes = Array.from(
                new Set(items.map((it) => String(it.type || "")).filter(Boolean))
              )
            } catch {
              // Ignore optional telemetry parse errors.
            }
          }
          let maildirSyncHealthy: boolean | undefined
          let maildirRunning: boolean | undefined
          let maildirLastError = ""
          if (maildirRes.status === "fulfilled" && maildirRes.value.ok) {
            try {
              const mJson = (await maildirRes.value.json()) as {
                running?: boolean
                lastError?: string
              }
              maildirRunning = Boolean(mJson.running)
              maildirLastError = String(mJson.lastError || "")
              maildirSyncHealthy = !maildirLastError
            } catch {
              // Ignore optional telemetry parse errors.
            }
          }
          const backupStatus =
            activeBackupDestinationCount > 0
              ? "configured"
              : info.backup?.status || "unconfigured"
          return {
            id: node.id,
            name: node.name,
            region: node.region,
            mxHost: node.mxHost,
            hostname: info.hostname || node.mxHost,
            isPrimary,
            transportMode,
            latencyMs,
            enabled: node.enabled,
            healthy: true,
            domainCount: info.domainCount ?? 0,
            mailboxCount: info.mailboxCount ?? 0,
            userCount: info.userCount ?? 0,
            domains,
            backupDestinationCount,
            activeBackupDestinationCount,
            backupDestinationTypes,
            maildirSyncHealthy,
            maildirRunning,
            maildirLastError,
            backup: {
              lastSnapshotAt: info.backup?.lastSnapshotAt ?? null,
              status: backupStatus,
            },
          }
        } catch {
          return {
            id: node.id,
            name: node.name,
            region: node.region,
            mxHost: node.mxHost,
            hostname: node.mxHost,
            isPrimary,
            transportMode,
            enabled: node.enabled,
            healthy: false,
            backup: { lastSnapshotAt: null, status: "unconfigured" },
          }
        }
      })
    )
    return jsonResponse({ items: settled })
  }

  // 4b. Multi-node admin backups & node-scoped settings/SMTP/Maildir-health routing
  if (
    pathname.startsWith("/api/admin/backups/") ||
    pathname === "/api/admin/settings" ||
    pathname === "/api/admin/settings/test-smtp" ||
    pathname === "/api/admin/maildir-sync/health"
  ) {
    const resolved = resolveRequestedAdminNode(request, url, nodeById, primaryNode)
    if (!resolved) {
      return jsonResponse({ error: "unknown target node" }, 400)
    }
    if (resolved.isExplicitSecondary) {
      const denied = await requireFreshAdminSession({ primaryNode, session, identityMap, clientIP })
      if (denied) return denied
    }
    const bodyBytes = await readBodyBytes(request)
    const res = await fetchNode({
      node: resolved.node,
      method,
      path: pathname,
      rawQuery: stripNodeIdQuery(url),
      bodyBytes,
      contentType: request.headers.get("Content-Type") || undefined,
      session,
      identityMap,
      clientIP,
    })
    return passthroughNodeJson(res, resolved.node, false)
  }

  if (pathname === "/api/gateway/export-topology" && method === "GET") {
    const denied = await requireFreshAdminSession({ primaryNode, session, identityMap, clientIP })
    if (denied) return denied
    const { map: domains, failedNodes } = await loadDomainIndexWithStatus(
      env,
      activeNodes,
      session,
      identityMap,
      true
    )
    const headers: Record<string, string> = {}
    if (failedNodes.length > 0) {
      headers["X-Keaidang-Degraded-Nodes"] = failedNodes.join(",")
    }
    return jsonResponse(
      {
        primaryAuthNode: primaryNode.id,
        nodes: activeNodes.map((n) => ({
          id: n.id,
          name: n.name,
          region: n.region,
          mxHost: n.mxHost,
          enabled: n.enabled,
        })),
        domains,
        exportedAt: new Date().toISOString(),
      },
      200,
      headers
    )
  }

  if (pathname === "/api/events/poll" && method === "GET") {
    const versions: Record<string, string> = {}
    await Promise.allSettled(
      activeNodes.map(async (node) => {
        const res = await fetchNode({
          node,
          method: "GET",
          path: "/api/internal/sync-cursor",
          session,
          identityMap,
          timeoutMs: 4000,
        })
        if (res.ok) {
          const data = (await res.json()) as { version?: string }
          versions[node.id] = data.version || ""
        }
      })
    )
    const combined = activeNodes.map((n) => `${n.id}=${versions[n.id] || ""}`).join("|")
    return jsonResponse({ version: combined, nodes: versions })
  }

  if (pathname === "/api/gateway/presign-send" && method === "POST") {
    const parsedReq = await parseJsonObject(request)
    if (!parsedReq.ok) return parsedReq.response
    const reqBody = parsedReq.value as {
      mailboxId?: string
      kind?: string
      draftId?: string
    }
    const resolved = await resolvePresignSendTarget({
      mailboxId: reqBody.mailboxId,
      kind: reqBody.kind,
      draftId: reqBody.draftId,
      primaryNode,
      nodeById,
      knownNodeIds,
      session,
      identityMap,
    })
    if ("error" in resolved) return resolved.error
    const { targetNode, rawMailboxId, rawDraftId, kind, uid } = resolved

    if (sharesRootDomain(request.url, targetNode.originUrl)) {
      const signedUrl = await signPresignedSendURL({
        originUrl: targetNode.originUrl,
        presignSecret: targetNode.presignSecret,
        rawMailboxId,
        kind,
        draftId: rawDraftId,
        uid,
        ttlSeconds: 90,
      })
      return jsonResponse({
        url: signedUrl,
        mode: "direct",
        nodeId: targetNode.id,
        nodeName: targetNode.name,
        payloadMailboxId: rawMailboxId,
        ...(rawDraftId ? { payloadDraftId: rawDraftId } : {}),
      })
    }

    const streamQs = new URLSearchParams()
    streamQs.set("mailboxId", encodeCompositeId(targetNode.id, rawMailboxId))
    streamQs.set("kind", kind)
    if (rawDraftId) streamQs.set("draftId", encodeCompositeId(targetNode.id, rawDraftId))
    const streamUrl = `/api/gateway/stream-send?${streamQs.toString()}`
    return jsonResponse({
      url: streamUrl,
      mode: "stream",
      nodeId: targetNode.id,
      nodeName: targetNode.name,
      payloadMailboxId: rawMailboxId,
      ...(rawDraftId ? { payloadDraftId: rawDraftId } : {}),
    })
  }

  // Same-origin streaming upload proxy (bypasses EdgeOne 1 MB buffered-body OverSize limit & keeps cross-domain nodes hidden/CORS-free)
  if (pathname === "/api/gateway/stream-send" && method === "POST") {
    const resolved = await resolvePresignSendTarget({
      mailboxId: url.searchParams.get("mailboxId") || "",
      kind: url.searchParams.get("kind") || "send",
      draftId: url.searchParams.get("draftId") || "",
      primaryNode,
      nodeById,
      knownNodeIds,
      session,
      identityMap,
    })
    if ("error" in resolved) return resolved.error
    const { targetNode, rawMailboxId, rawDraftId, kind, uid } = resolved

    const signedUrl = await signPresignedSendURL({
      originUrl: targetNode.originUrl,
      presignSecret: targetNode.presignSecret,
      rawMailboxId,
      kind,
      draftId: rawDraftId,
      uid,
      ttlSeconds: 120,
    })
    const upstreamHeaders: Record<string, string> = {
      "Content-Type": request.headers.get("Content-Type") || "application/json",
    }
    const contentLength = request.headers.get("Content-Length")
    if (contentLength) upstreamHeaders["Content-Length"] = contentLength
    const idempotencyKey = request.headers.get("Idempotency-Key")
    if (idempotencyKey) upstreamHeaders["Idempotency-Key"] = idempotencyKey

    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 55_000)
    try {
      const init: RequestInit & { duplex?: "half" } = {
        method: "POST",
        headers: upstreamHeaders,
        body: request.body,
        duplex: "half",
        signal: controller.signal,
      }
      const upstreamRes = await fetch(signedUrl, init)
      return await passthroughNodeJson(upstreamRes, targetNode, true)
    } catch (err) {
      const isTimeout = err instanceof Error && err.name === "AbortError"
      return jsonResponse({ error: "upstream stream upload failed" }, isTimeout ? 504 : 502)
    } finally {
      clearTimeout(timer)
    }
  }

  // 5. Attachment download -> stream same-origin for inline previews or cross-root-domain nodes; 302 direct download for same-root-domain nodes
  if (
    method === "GET" &&
    (pathname.startsWith("/api/mail/attachments/") || pathname.startsWith("/api/admin/attachments/"))
  ) {
    const isAdmin = pathname.startsWith("/api/admin/attachments/")
    if (isAdmin && session.role !== "admin") {
      return jsonResponse({ error: "admin access required" }, 403)
    }
    const rawSegment = decodeURIComponent(pathname.split("/").pop() || "")
    const parsed = parseCompositeId(rawSegment, knownNodeIds)
    const targetNode = parsed ? nodeById.get(parsed.nodeId) || primaryNode : primaryNode
    const rawAttId = parsed ? parsed.rawId : rawSegment
    const uid = resolveAuthorizedActAsEmail(session.email, targetNode.id, identityMap)
    if (uid === null) {
      return jsonResponse({ error: "cross-node identity conflict" }, 403)
    }
    const signedUrl = await signPresignedAttachmentURL({
      originUrl: targetNode.originUrl,
      presignSecret: targetNode.presignSecret,
      rawAttachmentId: rawAttId,
      uid,
      adminFlag: isAdmin ? "1" : "0",
      ttlSeconds: 90,
    })
    const streamRequested =
      url.searchParams.get("inline") === "1" || url.searchParams.get("proxy") === "1"
    const sameRoot = sharesRootDomain(request.url, targetNode.originUrl)
    if (streamRequested || !sameRoot) {
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), 30_000)
      try {
        const upstreamRes = await fetch(signedUrl, {
          method: "GET",
          signal: controller.signal,
        })
        const headers: Record<string, string> = {
          "Content-Type": upstreamRes.headers.get("Content-Type") || "application/octet-stream",
          "Cache-Control": "no-store",
          ...SECURITY_HEADERS,
        }
        const contentLength = upstreamRes.headers.get("Content-Length")
        if (contentLength) headers["Content-Length"] = contentLength
        const contentDisposition = upstreamRes.headers.get("Content-Disposition")
        if (contentDisposition) headers["Content-Disposition"] = contentDisposition
        return new Response(upstreamRes.body, {
          status: upstreamRes.status,
          headers,
        })
      } catch (err) {
        const isTimeout = err instanceof Error && err.name === "AbortError"
        return jsonResponse({ error: "upstream attachment fetch failed" }, isTimeout ? 504 : 502)
      } finally {
        clearTimeout(timer)
      }
    }
    return new Response(null, {
      status: 302,
      headers: {
        Location: signedUrl,
        "Cache-Control": "no-store",
        ...SECURITY_HEADERS,
      },
    })
  }

  // 5b. Cross-node aware /api/me/stats and /api/me/signatures/default
  if (pathname === "/api/me/stats" && method === "GET") {
    const statsMbx = url.searchParams.get("mailboxId") || ""
    const parsedStatsMbx = parseCompositeId(statsMbx, knownNodeIds)
    if (parsedStatsMbx) {
      const targetNode = nodeById.get(parsedStatsMbx.nodeId) || primaryNode
      const q = new URLSearchParams(url.searchParams)
      q.set("mailboxId", parsedStatsMbx.rawId)
      const res = await fetchNode({
        node: targetNode,
        method: "GET",
        path: "/api/me/stats",
        rawQuery: q.toString(),
        session,
        identityMap,
        clientIP,
      })
      return passthroughNodeJson(res, targetNode, false)
    }
    if (statsMbx === "all") {
      const degradedSet = new Set<string>()
      const totals: Record<string, number> = {
        totalMessages: 0,
        unreadMessages: 0,
        starredMessages: 0,
        attachmentCount: 0,
        attachmentBytes: 0,
        storageBytes: 0,
        quotaBytes: 0,
      }
      const byFolderMap = new Map<
        string,
        { folder: string; role: string; count: number; unread: number; bytes: number }
      >()
      const mergeStatsDoc = (d: Record<string, unknown>) => {
        for (const [k, v] of Object.entries(d)) {
          if (k === "quotaUsedPct") continue
          if (typeof v === "number" && k in totals) {
            totals[k] += v
          } else if (k === "byFolder" && Array.isArray(v)) {
            for (const rawEntry of v as Array<Record<string, unknown>>) {
              const folder = String(rawEntry.folder || "")
              const role = String(rawEntry.role || "")
              const key = (role || folder).toLowerCase()
              if (!key) continue
              const prev = byFolderMap.get(key)
              if (!prev) {
                byFolderMap.set(key, {
                  folder,
                  role,
                  count: Number(rawEntry.count || 0),
                  unread: Number(rawEntry.unread || 0),
                  bytes: Number(rawEntry.bytes || 0),
                })
              } else {
                prev.count += Number(rawEntry.count || 0)
                prev.unread += Number(rawEntry.unread || 0)
                prev.bytes += Number(rawEntry.bytes || 0)
              }
            }
          }
        }
      }

      const fallbackNodes: NodeConfig[] = []
      await Promise.all(
        activeNodes.map(async (node) => {
          if (!canTryNativeAll(node.id)) {
            fallbackNodes.push(node)
            return
          }
          try {
            const res = await fetchNode({
              node,
              method: "GET",
              path: "/api/me/stats",
              rawQuery: "mailboxId=all",
              session,
              identityMap,
            })
            if (res.status === 404) {
              recordNativeAllSupport(node.id, false)
              fallbackNodes.push(node)
              return
            }
            if (res.status === 401 || res.status === 403) return
            if (!res.ok) {
              degradedSet.add(node.id)
              return
            }
            recordNativeAllSupport(node.id, true)
            mergeStatsDoc((await res.json()) as Record<string, unknown>)
          } catch {
            degradedSet.add(node.id)
          }
        })
      )

      if (fallbackNodes.length > 0) {
        const { targets, degraded: listDegraded } = await listActiveUserMailboxes({
          nodes: fallbackNodes,
          session,
          identityMap,
        })
        for (const d of listDegraded) degradedSet.add(d)
        await runWithConcurrency(targets, FANOUT_CONCURRENCY, async ({ node, rawMailboxId }) => {
          try {
            const res = await fetchNode({
              node,
              method: "GET",
              path: "/api/me/stats",
              rawQuery: `mailboxId=${encodeURIComponent(rawMailboxId)}`,
              session,
              identityMap,
            })
            if (res.status === 401 || res.status === 403 || res.status === 404) return
            if (!res.ok) {
              degradedSet.add(node.id)
              return
            }
            mergeStatsDoc((await res.json()) as Record<string, unknown>)
          } catch {
            degradedSet.add(node.id)
          }
        })
      }

      const headers: Record<string, string> = {}
      if (degradedSet.size > 0) {
        headers["X-Keaidang-Degraded-Nodes"] = Array.from(degradedSet).join(",")
      }
      const quotaUsedPct =
        totals.quotaBytes > 0 ? (totals.storageBytes / totals.quotaBytes) * 100 : 0
      return jsonResponse(
        {
          ...totals,
          quotaUsedPct,
          byFolder: Array.from(byFolderMap.values()),
        },
        200,
        headers
      )
    }
  }

  if (pathname === "/api/me/signatures/default" && method === "GET") {
    const q = new URLSearchParams(url.searchParams)
    const sigMbx = q.get("mailboxId") || ""
    const parsedSigMbx = parseCompositeId(sigMbx, knownNodeIds)
    if (parsedSigMbx && parsedSigMbx.nodeId !== primaryNode.id) {
      const targetNode = nodeById.get(parsedSigMbx.nodeId)
      if (!targetNode) {
        return jsonResponse({ error: "target node unavailable" }, 502)
      }
      const targetRes = await fetchNode({
        node: targetNode,
        method: "GET",
        path: "/api/me/signatures/default",
        rawQuery: `mailboxId=${encodeURIComponent(parsedSigMbx.rawId)}`,
        session,
        identityMap,
        clientIP,
      })
      // Never fall back to primaryNode default signature for a secondary-node mailbox,
      // to prevent cross-domain identity leakage in outgoing mail.
      return passthroughNodeJson(targetRes, targetNode, false)
    }
    if (sigMbx === "all") {
      return jsonResponse({ signature: null }, 200)
    }
    if (parsedSigMbx) {
      q.set("mailboxId", parsedSigMbx.rawId)
    }
    const res = await fetchNode({
      node: primaryNode,
      method: "GET",
      path: "/api/me/signatures/default",
      rawQuery: q.toString(),
      session,
      identityMap,
      clientIP,
    })
    return passthroughNodeJson(res, primaryNode, false)
  }

  // 5c. Cross-node fan-out GET lists for personal mailbox-scoped resources
  if (
    method === "GET" &&
    (pathname === "/api/me/rules" ||
      pathname === "/api/me/blocked-senders" ||
      pathname === "/api/me/signatures" ||
      pathname === "/api/me/mailbox-shares" ||
      pathname === "/api/me/mailbox-shares/received" ||
      pathname === "/api/me/mailbox-push-requests")
  ) {
    const mbxFilter = url.searchParams.get("mailboxId") || ""
    const parsedMbxFilter = parseCompositeId(mbxFilter, knownNodeIds)
    if (parsedMbxFilter) {
      const targetNode = nodeById.get(parsedMbxFilter.nodeId) || primaryNode
      const q = new URLSearchParams(url.searchParams)
      q.set("mailboxId", parsedMbxFilter.rawId)
      const res = await fetchNode({
        node: targetNode,
        method: "GET",
        path: pathname,
        rawQuery: q.toString(),
        session,
        identityMap,
        clientIP,
      })
      return passthroughNodeJson(res, targetNode, true)
    }
    const degraded: string[] = []
    const merged: Array<Record<string, unknown>> = []
    await Promise.all(
      activeNodes.map(async (node) => {
        try {
          const res = await fetchNode({
            node,
            method: "GET",
            path: pathname,
            rawQuery: url.search.slice(1),
            session,
            identityMap,
          })
          if (res.status === 401 || res.status === 403 || res.status === 404) return
          if (!res.ok) {
            degraded.push(node.id)
            return
          }
          const data = (await res.json()) as { items?: Array<Record<string, unknown>> }
          merged.push(...prefixIdsDeep(data.items || [], node.id, node.name, true))
        } catch {
          degraded.push(node.id)
        }
      })
    )
    merged.sort((a, b) => itemTimestamp(b) - itemTimestamp(a))
    const headers: Record<string, string> = {}
    if (degraded.length > 0) headers["X-Keaidang-Degraded-Nodes"] = degraded.join(",")
    return jsonResponse({ items: merged }, 200, headers)
  }

  // 6. Primary Identity Node authoritative endpoints (multi-user, optional 2FA, RBAC, profile, settings)
  const isCrossNodePersonalPath =
    pathname === "/api/me/cleanup" ||
    pathname === "/api/me/rules" ||
    pathname.startsWith("/api/me/rules/") ||
    pathname === "/api/me/blocked-senders" ||
    pathname.startsWith("/api/me/blocked-senders/") ||
    pathname === "/api/me/signatures" ||
    pathname.startsWith("/api/me/signatures/") ||
    pathname.startsWith("/api/me/mailbox-shares") ||
    pathname.startsWith("/api/me/mailboxes/") ||
    pathname.startsWith("/api/me/mailbox-push-requests")

  if (
    !isCrossNodePersonalPath &&
    (pathname === "/api/me" ||
      pathname.startsWith("/api/me/") ||
      pathname.startsWith("/api/admin/users") ||
      pathname.startsWith("/api/admin/permission-groups") ||
      pathname === "/api/admin/permissions" ||
      pathname === "/api/admin/permission-limits/defaults" ||
      pathname.startsWith("/api/admin/registration-invites") ||
      pathname.startsWith("/api/admin/settings") ||
      pathname.startsWith("/api/admin/mail-templates"))
  ) {
    const isAdminUserMutation =
      pathname.startsWith("/api/admin/users/") && (method === "POST" || method === "DELETE")
    const isPasswordReset = isAdminUserMutation && pathname.endsWith("/password")
    const isTwoFactorReset = isAdminUserMutation && pathname.endsWith("/two-factor/reset")
    const targetAdminUserId = isAdminUserMutation ? decodeURIComponent(pathname.split("/")[4] || "") : ""
    let preUser: PrimaryUserMeta | null = null
    if (isAdminUserMutation && targetAdminUserId && (method === "DELETE" || isPasswordReset)) {
      preUser = await lookupPrimaryUserById({
        primaryNode,
        primaryUserId: targetAdminUserId,
        session,
        identityMap,
      })
    }

    const bodyBytes = await readBodyBytes(request)
    const res = await fetchNode({
      node: primaryNode,
      method,
      path: pathname,
      rawQuery: url.search.slice(1),
      bodyBytes,
      contentType: request.headers.get("Content-Type") || undefined,
      session,
      identityMap,
      clientIP,
    })

    if (res.ok && pathname === "/api/me/password" && method === "POST") {
      await revokeAllUserSessions(env, session.email)
      const issuedAtHeader = Number(res.headers.get("X-Keaidang-Session-Issued-At") || 0)
      const nextIssuedAt =
        Number.isFinite(issuedAtHeader) && issuedAtHeader > 0
          ? Math.floor(issuedAtHeader)
          : Date.now()
      await Promise.allSettled(
        activeNodes
          .filter((n) => n.id !== primaryNode.id)
          .map((sec) => {
            const secEmail = resolveAuthorizedActAsEmail(session.email, sec.id, identityMap)
            if (!secEmail) return Promise.resolve()
            return fetchNode({
              node: sec,
              method: "POST",
              path: "/api/internal/users/revoke-sessions",
              bodyBytes: encoder.encode(
                JSON.stringify({ email: secEmail, revokedAfterMs: nextIssuedAt })
              ),
              identityMap,
            })
          })
      )
      const { setCookieHeader } = await createEdgeSession(request, env, {
        id: session.userId,
        email: session.email,
        displayName: session.displayName,
        role: session.role,
        twoFactorEnabled: session.twoFactorEnabled,
        issuedAt: nextIssuedAt,
      })
      return new Response(res.body, {
        status: res.status,
        headers: {
          "Content-Type": res.headers.get("Content-Type") || "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "Set-Cookie": setCookieHeader,
          ...SECURITY_HEADERS,
        },
      })
    }

    // On user disable/update/delete/password-reset, revoke sessions and sync shadow status to secondary nodes
    if (res.ok && isAdminUserMutation) {
      const revokedAtHeader = Number(res.headers.get("X-Keaidang-Session-Issued-At") || 0)
      const revokedAfterMs =
        Number.isFinite(revokedAtHeader) && revokedAtHeader > 0
          ? Math.floor(revokedAtHeader)
          : Date.now()
      const text = await res.text()
      try {
        const parsed = JSON.parse(text) as {
          user?: Partial<PrimaryUserMeta>
          email?: string
          displayName?: string
          role?: string
          disabled?: boolean
        }
        const userObj = parsed.user ?? (parsed.email ? parsed : null)
        const targetEmail = userObj?.email || preUser?.email || ""
        const targetDisplayName = userObj?.displayName || preUser?.displayName || ""
        const targetRole = userObj?.role || preUser?.role || "user"
        const targetDisabled =
          method === "DELETE" ? true : Boolean(userObj?.disabled ?? preUser?.disabled)

        if (targetEmail) {
          if (targetDisabled || isPasswordReset || method === "DELETE") {
            await revokeAllUserSessions(env, targetEmail)
          }
          clearMailboxCaches()
          if (isPasswordReset) {
            await Promise.allSettled(
              activeNodes
                .filter((n) => n.id !== primaryNode.id)
                .map((sec) => {
                  const secEmail = resolveAuthorizedActAsEmail(targetEmail, sec.id, identityMap)
                  if (!secEmail) return Promise.resolve()
                  return fetchNode({
                    node: sec,
                    method: "POST",
                    path: "/api/internal/users/revoke-sessions",
                    bodyBytes: encoder.encode(
                      JSON.stringify({ email: secEmail, revokedAfterMs })
                    ),
                    identityMap,
                  })
                })
            )
          } else if (!isTwoFactorReset) {
            await Promise.allSettled(
              activeNodes
                .filter((n) => n.id !== primaryNode.id)
                .map((sec) => {
                  const secEmail = resolveAuthorizedActAsEmail(targetEmail, sec.id, identityMap)
                  if (!secEmail) return Promise.resolve()
                  const syncPayload = encoder.encode(
                    JSON.stringify({
                      email: secEmail,
                      displayName: targetDisplayName,
                      role: targetRole,
                      disabled: targetDisabled,
                    })
                  )
                  return fetchNode({
                    node: sec,
                    method: "POST",
                    path: "/api/internal/users/sync",
                    bodyBytes: syncPayload,
                    identityMap,
                  })
                })
            )
          }
        }
      } catch {
        // Ignore non-JSON body.
      }
      return new Response(text, {
        status: res.status,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          ...SECURITY_HEADERS,
        },
      })
    }

    return new Response(res.body, {
      status: res.status,
      headers: {
        "Content-Type": res.headers.get("Content-Type") || "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        ...SECURITY_HEADERS,
      },
    })
  }

  // 7. Admin Domain Creation with target Node selection + cross-node duplicate prevention
  if (pathname === "/api/admin/domains" && method === "POST") {
    const denied = await requireFreshAdminSession({ primaryNode, session, identityMap, clientIP })
    if (denied) return denied
    const parsedReq = await parseJsonObject(request)
    if (!parsedReq.ok) return parsedReq.response
    const rawPayload = parsedReq.value as { name?: string; nodeId?: string }
    const domainName = String(rawPayload.name || "").trim().toLowerCase()
    const requestedNodeId = String(rawPayload.nodeId || primaryNode.id).trim()
    const targetNode = nodeById.get(requestedNodeId)
    if (!targetNode) {
      return jsonResponse({ error: `unknown target node: ${requestedNodeId}` }, 400)
    }

    // Live cross-node duplicate check (fail closed when any node is unreachable)
    const { map: existingDomains, failedNodes } = await loadDomainIndexWithStatus(
      env,
      activeNodes,
      session,
      identityMap,
      true
    )
    if (failedNodes.length > 0) {
      return jsonResponse(
        { error: "unable to verify domain uniqueness across all nodes; please retry" },
        503
      )
    }
    if (existingDomains[domainName]) {
      return jsonResponse(
        { error: `domain ${domainName} already exists on node ${existingDomains[domainName]}` },
        400
      )
    }

    // Strip nodeId before forwarding because Go backend uses DisallowUnknownFields()
    const forwardBody = encoder.encode(JSON.stringify({ name: domainName }))
    const res = await fetchNode({
      node: targetNode,
      method: "POST",
      path: "/api/admin/domains",
      bodyBytes: forwardBody,
      session,
      identityMap,
      clientIP,
    })
    if (res.ok) {
      existingDomains[domainName] = targetNode.id
      await updateDomainIndexKV(env, existingDomains)
    }
    return passthroughNodeJson(res, targetNode, true)
  }

  // 8. Admin Mailbox Creation with automatic cross-node shadow user provisioning
  if (pathname === "/api/admin/mailboxes" && method === "POST") {
    if (session.role !== "admin") {
      return jsonResponse({ error: "admin permission required" }, 403)
    }
    const parsedReq = await parseJsonObject(request)
    if (!parsedReq.ok) return parsedReq.response
    const rawPayload = parsedReq.value
    const bodyNodeIds = collectCompositeNodeIdsDeep(rawPayload, knownNodeIds)
    if (bodyNodeIds.size > 1) {
      return jsonResponse({ error: "cross-node resource reference is not allowed" }, 400)
    }
    const domainIdRaw = String(rawPayload.domainId || "")
    const parsedDom = parseCompositeId(domainIdRaw, knownNodeIds)
    const targetNode = parsedDom ? nodeById.get(parsedDom.nodeId) || primaryNode : primaryNode
    const cleaned = stripIdsDeep(rawPayload, knownNodeIds)

    // If deploying mailbox on a secondary node for a user managed by primaryNode, sync shadow user first
    if (targetNode.id !== primaryNode.id && typeof cleaned.userId === "string" && cleaned.userId) {
      const syncedId = await resolveSecondaryNodeUserId({
        primaryNode,
        targetNode,
        primaryUserId: cleaned.userId,
        session,
        identityMap,
      })
      if (!syncedId) {
        return jsonResponse({ error: "failed to sync target user on node" }, 502)
      }
      cleaned.userId = syncedId
    }

    const res = await fetchNode({
      node: targetNode,
      method: "POST",
      path: "/api/admin/mailboxes",
      bodyBytes: encoder.encode(JSON.stringify(cleaned)),
      session,
      identityMap,
      clientIP,
    })
    if (res.ok) {
      clearMailboxCaches()
    }
    return passthroughNodeJson(res, targetNode, true)
  }

  // 9. Admin Overview Aggregation
  if (pathname === "/api/admin/overview" && method === "GET") {
    const degraded: string[] = []
    let primaryAuthDeniedStatus = 0
    const totals = {
      users: 0,
      activeUsers: 0,
      domains: 0,
      mailboxes: 0,
      activeMailboxes: 0,
      aliases: 0,
      messages: 0,
      unreadMessages: 0,
      storageBytes: 0,
    }
    await Promise.all(
      activeNodes.map(async (node) => {
        try {
          const res = await fetchNode({
            node,
            method: "GET",
            path: "/api/admin/overview",
            session,
            identityMap,
          })
          if (node.id === primaryNode.id && (res.status === 401 || res.status === 403)) {
            primaryAuthDeniedStatus = res.status
            return
          }
          if (!res.ok) {
            degraded.push(node.id)
            return
          }
          const d = (await res.json()) as Partial<typeof totals>
          if (node.id === primaryNode.id) {
            totals.users = d.users || 0
            totals.activeUsers = d.activeUsers || 0
          }
          totals.domains += d.domains || 0
          totals.mailboxes += d.mailboxes || 0
          totals.activeMailboxes += d.activeMailboxes || 0
          totals.aliases += d.aliases || 0
          totals.messages += d.messages || 0
          totals.unreadMessages += d.unreadMessages || 0
          totals.storageBytes += d.storageBytes || 0
        } catch {
          degraded.push(node.id)
        }
      })
    )
    if (primaryAuthDeniedStatus) {
      return jsonResponse({ error: "admin access required" }, primaryAuthDeniedStatus)
    }
    const headers: Record<string, string> = {}
    if (degraded.length > 0) headers["X-Keaidang-Degraded-Nodes"] = degraded.join(",")
    return jsonResponse(totals, 200, headers)
  }

  // 10. Admin Fan-out Lists (domains, mailboxes, aliases, delivery-queue, messages)
  if (
    method === "GET" &&
    (pathname === "/api/admin/domains" ||
      pathname === "/api/admin/mailboxes" ||
      pathname === "/api/admin/aliases" ||
      pathname === "/api/admin/delivery-queue" ||
      pathname === "/api/admin/messages" ||
      pathname === "/api/admin/send-audit")
  ) {
    // If filtered by a composite mailboxId / domainId, strip it and route directly to that single node
    const directedQuery = new URLSearchParams(url.searchParams)
    let directedNode: NodeConfig | null = null
    let directedNodeId = ""
    for (const [k, v] of Array.from(directedQuery.entries())) {
      const parsed = parseCompositeId(v, knownNodeIds)
      if (parsed) {
        if (directedNodeId && parsed.nodeId !== directedNodeId) {
          return jsonResponse({ error: "cross-node resource reference is not allowed" }, 400)
        }
        directedNodeId = parsed.nodeId
        directedNode = nodeById.get(parsed.nodeId) || null
        directedQuery.set(k, parsed.rawId)
      }
    }
    if (directedNode) {
      const res = await fetchNode({
        node: directedNode,
        method: "GET",
        path: pathname,
        rawQuery: directedQuery.toString(),
        session,
        identityMap,
        clientIP,
      })
      return passthroughNodeJson(res, directedNode, true)
    }

    const degraded: string[] = []
    let primaryAuthDeniedStatus = 0
    const isAdminCursorPaged =
      pathname === "/api/admin/messages" || pathname === "/api/admin/send-audit"
    const isDeliveryQueue = pathname === "/api/admin/delivery-queue"
    const incomingCursor = url.searchParams.get("cursor") || ""
    const perNodeCursors = isAdminCursorPaged ? decodeMergedCursor(incomingCursor) : {}
    const nextNodeCursors: Record<string, string> = {}
    let anyMore = false
    let totalCountSum = 0
    const entries: Array<{ nodeId: string; rawId: string; receivedAt: string; item: Record<string, unknown> }> = []
    const merged: Array<Record<string, unknown>> = []
    const domainMap: Record<string, string> = {}

    await Promise.all(
      activeNodes.map(async (node) => {
        if (isAdminCursorPaged && incomingCursor && perNodeCursors[node.id] === CURSOR_DONE_SENTINEL) {
          nextNodeCursors[node.id] = CURSOR_DONE_SENTINEL
          return
        }
        try {
          const q = new URLSearchParams(url.searchParams)
          if (isAdminCursorPaged) {
            const nc = perNodeCursors[node.id]
            if (nc && nc !== CURSOR_DONE_SENTINEL) q.set("cursor", nc)
            else q.delete("cursor")
          }
          const res = await fetchNode({
            node,
            method: "GET",
            path: pathname,
            rawQuery: q.toString(),
            session,
            identityMap,
          })
          if (node.id === primaryNode.id && (res.status === 401 || res.status === 403)) {
            primaryAuthDeniedStatus = res.status
            return
          }
          if (!res.ok) {
            degraded.push(node.id)
            return
          }
          const data = (await res.json()) as {
            items?: Array<Record<string, unknown>>
            nextCursor?: string
            totalCount?: number
          }
          if (isDeliveryQueue && typeof data.totalCount === "number") {
            totalCountSum += data.totalCount
          }
          const rawItems = data.items || []
          const prefixed = prefixIdsDeep(rawItems, node.id, node.name, true)
          for (let i = 0; i < prefixed.length; i++) {
            const item = prefixed[i]
            merged.push(item)
            if (isAdminCursorPaged) {
              entries.push({
                nodeId: node.id,
                rawId: String(rawItems[i]?.id || ""),
                receivedAt: String(rawItems[i]?.receivedAt || rawItems[i]?.createdAt || ""),
                item,
              })
            }
            if (pathname === "/api/admin/domains" && typeof item.name === "string") {
              domainMap[item.name.toLowerCase()] = node.id
            }
          }
          if (isAdminCursorPaged) {
            nextNodeCursors[node.id] = data.nextCursor || CURSOR_DONE_SENTINEL
            if (data.nextCursor) anyMore = true
          }
        } catch {
          degraded.push(node.id)
        }
      })
    )
    if (primaryAuthDeniedStatus) {
      return jsonResponse({ error: "admin access required" }, primaryAuthDeniedStatus)
    }
    if (pathname === "/api/admin/domains" && Object.keys(domainMap).length > 0 && degraded.length === 0) {
      await updateDomainIndexKV(env, domainMap)
    }
    const headers: Record<string, string> = {}
    if (degraded.length > 0) headers["X-Keaidang-Degraded-Nodes"] = degraded.join(",")
    if (isAdminCursorPaged) {
      const pageLimit = 50
      entries.sort((a, b) => {
        const diff = itemTimestamp(b.item) - itemTimestamp(a.item)
        if (diff !== 0) return diff
        return String(b.item.id || "").localeCompare(String(a.item.id || ""))
      })
      const sliced = entries.slice(0, pageLimit)
      const countByNode = new Map<string, { count: number; last: (typeof entries)[number] }>()
      for (const e of sliced) {
        const cur = countByNode.get(e.nodeId)
        countByNode.set(e.nodeId, { count: (cur?.count || 0) + 1, last: e })
      }
      const totalByNode = new Map<string, number>()
      for (const e of entries) {
        totalByNode.set(e.nodeId, (totalByNode.get(e.nodeId) || 0) + 1)
      }
      for (const [nodeId, fetched] of totalByNode.entries()) {
        const inc = countByNode.get(nodeId)
        if (inc && inc.count < fetched) {
          anyMore = true
          if (inc.last.receivedAt && inc.last.rawId) {
            nextNodeCursors[nodeId] = encodeBackendMessageCursor(inc.last.receivedAt, inc.last.rawId)
          }
        } else if (!inc && fetched > 0) {
          anyMore = true
          if (perNodeCursors[nodeId] && perNodeCursors[nodeId] !== CURSOR_DONE_SENTINEL) {
            nextNodeCursors[nodeId] = perNodeCursors[nodeId]
          } else {
            delete nextNodeCursors[nodeId]
          }
        }
      }
      const nextCursor = anyMore ? encodeMergedCursor(nextNodeCursors) : ""
      return jsonResponse(
        { items: sliced.map((e) => e.item), ...(nextCursor ? { nextCursor } : {}) },
        200,
        headers
      )
    }
    merged.sort((a, b) => itemTimestamp(b) - itemTimestamp(a))
    if (isDeliveryQueue) {
      const page = Number(url.searchParams.get("page") || 1) || 1
      const limit = Number(url.searchParams.get("limit") || 50) || 50
      return jsonResponse({ items: merged, page, limit, totalCount: totalCountSum }, 200, headers)
    }
    return jsonResponse({ items: merged }, 200, headers)
  }

  // 11. Webmail Unified Mailbox List (fan-out + virtual "all" inbox when spanning 2+ nodes)
  if (pathname === "/api/mail/mailboxes" && method === "GET") {
    const ownedOnly = url.searchParams.get("owned") === "1"
    const rawQuery = url.search.slice(1)
    const degraded: string[] = []
    const allItems: Array<Record<string, unknown>> = []
    const nodesWithMailboxes = new Set<string>()

    await Promise.all(
      activeNodes.map(async (node) => {
        try {
          const res = await fetchNode({
            node,
            method: "GET",
            path: "/api/mail/mailboxes",
            rawQuery,
            session,
            identityMap,
            ensureUser: false,
          })
          if (res.status === 401 || res.status === 403 || res.status === 404) return
          if (!res.ok) {
            degraded.push(node.id)
            return
          }
          const data = (await res.json()) as { items?: Array<Record<string, unknown>> }
          const prefixed = prefixIdsDeep(data.items || [], node.id, node.name, true)
          if (prefixed.length > 0) nodesWithMailboxes.add(node.id)
          allItems.push(...prefixed)
        } catch {
          degraded.push(node.id)
        }
      })
    )

    if (!ownedOnly && nodesWithMailboxes.size > 1) {
      allItems.unshift({
        id: "all",
        userId: session.userId,
        userEmail: session.email,
        domainId: "cluster",
        localPart: "all",
        address: session.email,
        displayName: "All Mailboxes",
        quotaMb: 0,
        status: "active",
        createdAt: new Date(0).toISOString(),
        access: "owner",
        nodeId: "cluster",
        nodeName: "Unified",
      })
    }
    const headers: Record<string, string> = {}
    if (degraded.length > 0) headers["X-Keaidang-Degraded-Nodes"] = degraded.join(",")
    return jsonResponse({ items: allItems }, 200, headers)
  }

  // 12. Webmail Folders / Labels / Messages / Threads / Starred / Scheduled / SendQueue when mailboxId === "all"
  const mbxQuery = url.searchParams.get("mailboxId") || ""
  if (
    method === "GET" &&
    mbxQuery === "all" &&
    (pathname === "/api/mail/folders" ||
      pathname === "/api/mail/labels" ||
      pathname === "/api/mail/messages" ||
      pathname === "/api/mail/threads" ||
      pathname === "/api/mail/starred" ||
      pathname === "/api/mail/scheduled-sends" ||
      pathname === "/api/mail/send-queue")
  ) {
    const labelParam = url.searchParams.get("labelId") || ""
    const parsedLabel = parseCompositeId(labelParam, knownNodeIds)
    const eligibleNodes = parsedLabel
      ? activeNodes.filter((n) => n.id === parsedLabel.nodeId)
      : activeNodes
    const degradedSet = new Set<string>()
    const nativeResults: Array<{
      node: NodeConfig
      data: {
        items?: Array<Record<string, unknown>>
        nextCursor?: string
        totalCount?: number
      }
    }> = []
    const fallbackNodes: NodeConfig[] = []
    const incomingCursor = url.searchParams.get("cursor") || ""
    const perTargetCursors = decodeMergedCursor(incomingCursor)
    const hasIncomingCursor = Boolean(incomingCursor)
    const isListPaged =
      pathname === "/api/mail/messages" ||
      pathname === "/api/mail/starred" ||
      pathname === "/api/mail/send-queue"
    const limit = normalizeMailListLimit(url.searchParams.get("limit"))

    if (pathname !== "/api/mail/threads") {
      await Promise.all(
        eligibleNodes.map(async (node) => {
          if (!canTryNativeAll(node.id)) {
            fallbackNodes.push(node)
            return
          }
          const tKey = `${node.id}:all`
          const prevCursor = perTargetCursors[tKey] || ""
          if (isListPaged && hasIncomingCursor && prevCursor === CURSOR_DONE_SENTINEL) {
            return
          }
          try {
            const q = new URLSearchParams(url.searchParams)
            q.set("mailboxId", "all")
            if (parsedLabel) q.set("labelId", parsedLabel.rawId)
            if (isListPaged) {
              if (prevCursor && prevCursor !== CURSOR_DONE_SENTINEL) q.set("cursor", prevCursor)
              else q.delete("cursor")
              if (pathname === "/api/mail/messages" || pathname === "/api/mail/starred") {
                q.set("limit", String(limit))
              }
            }
            const res = await fetchNode({
              node,
              method: "GET",
              path: pathname,
              rawQuery: q.toString(),
              session,
              identityMap,
            })
            if (res.status === 404) {
              recordNativeAllSupport(node.id, false)
              fallbackNodes.push(node)
              return
            }
            if (res.status === 401 || res.status === 403) return
            if (!res.ok) {
              degradedSet.add(node.id)
              return
            }
            recordNativeAllSupport(node.id, true)
            nativeResults.push({
              node,
              data: (await res.json()) as {
                items?: Array<Record<string, unknown>>
                nextCursor?: string
                totalCount?: number
              },
            })
          } catch {
            degradedSet.add(node.id)
          }
        })
      )
    } else {
      fallbackNodes.push(...eligibleNodes)
    }

    let targets: Array<{ node: NodeConfig; rawMailboxId: string }> = []
    if (fallbackNodes.length > 0) {
      const fb = await listActiveUserMailboxes({
        nodes: fallbackNodes,
        session,
        identityMap,
      })
      targets = parsedLabel ? fb.targets.filter((t) => t.node.id === parsedLabel.nodeId) : fb.targets
      for (const d of fb.degraded) degradedSet.add(d)
    }

    if (pathname === "/api/mail/folders") {
      const folderMap = new Map<string, Record<string, unknown>>()
      const mergeFolderItems = (node: NodeConfig, rawItems: Array<Record<string, unknown>>) => {
        const prefixed = prefixIdsDeep(rawItems, node.id, node.name, false)
        for (const f of prefixed) {
          const roleOrName = String(f.role || f.slug || f.name || "").toLowerCase()
          const isStd =
            roleOrName === "inbox" ||
            roleOrName === "sent" ||
            roleOrName === "drafts" ||
            roleOrName === "archive" ||
            roleOrName === "spam" ||
            roleOrName === "trash"
          const key = isStd ? roleOrName : String(f.id || `${node.id}:${roleOrName}`)
          const existing = folderMap.get(key)
          if (!existing) {
            folderMap.set(key, { ...f })
          } else {
            existing.unreadCount = Number(existing.unreadCount || 0) + Number(f.unreadCount || 0)
            existing.totalCount = Number(existing.totalCount || 0) + Number(f.totalCount || 0)
          }
        }
      }
      for (const nr of nativeResults) mergeFolderItems(nr.node, nr.data.items || [])
      await runWithConcurrency(targets, FANOUT_CONCURRENCY, async ({ node, rawMailboxId }) => {
        try {
          const q = new URLSearchParams(url.searchParams)
          q.set("mailboxId", rawMailboxId)
          const res = await fetchNode({
            node,
            method: "GET",
            path: "/api/mail/folders",
            rawQuery: q.toString(),
            session,
            identityMap,
          })
          if (res.status === 401 || res.status === 403 || res.status === 404) return
          if (!res.ok) {
            degradedSet.add(node.id)
            return
          }
          const data = (await res.json()) as { items?: Array<Record<string, unknown>> }
          mergeFolderItems(node, data.items || [])
        } catch {
          degradedSet.add(node.id)
        }
      })
      const headers: Record<string, string> = {}
      if (degradedSet.size > 0) headers["X-Keaidang-Degraded-Nodes"] = Array.from(degradedSet).join(",")
      return jsonResponse({ items: Array.from(folderMap.values()) }, 200, headers)
    }

    if (pathname === "/api/mail/labels") {
      const labels: Array<Record<string, unknown>> = []
      const seen = new Set<string>()
      const addLabels = (node: NodeConfig, rawItems: Array<Record<string, unknown>>) => {
        const prefixed = prefixIdsDeep(rawItems, node.id, node.name, true)
        for (const item of prefixed) {
          const id = String(item.id || "")
          if (id && !seen.has(id)) {
            seen.add(id)
            labels.push(item)
          }
        }
      }
      for (const nr of nativeResults) addLabels(nr.node, nr.data.items || [])
      await runWithConcurrency(targets, FANOUT_CONCURRENCY, async ({ node, rawMailboxId }) => {
        try {
          const q = new URLSearchParams(url.searchParams)
          q.set("mailboxId", rawMailboxId)
          const res = await fetchNode({
            node,
            method: "GET",
            path: "/api/mail/labels",
            rawQuery: q.toString(),
            session,
            identityMap,
          })
          if (res.status === 401 || res.status === 403 || res.status === 404) return
          if (!res.ok) {
            degradedSet.add(node.id)
            return
          }
          const data = (await res.json()) as { items?: Array<Record<string, unknown>> }
          addLabels(node, data.items || [])
        } catch {
          degradedSet.add(node.id)
        }
      })
      const headers: Record<string, string> = {}
      if (degradedSet.size > 0) headers["X-Keaidang-Degraded-Nodes"] = Array.from(degradedSet).join(",")
      return jsonResponse({ items: labels }, 200, headers)
    }

    interface TargetFetchState {
      tKey: string
      fetchedCount: number
      backendNextCursor: string
      prevCursor: string
      skippedDone: boolean
    }

    const targetStates = new Map<string, TargetFetchState>()
    const merged: Array<{
      tKey: string
      rawId: string
      receivedAt: string
      item: Record<string, unknown>
    }> = []
    let totalCountSum = 0
    let hasTotalCount = false

    for (const nr of nativeResults) {
      const tKey = `${nr.node.id}:all`
      const rawItems = nr.data.items || []
      const prefixed = prefixIdsDeep(rawItems, nr.node.id, nr.node.name, true)
      if (typeof nr.data.totalCount === "number") {
        totalCountSum += nr.data.totalCount
        hasTotalCount = true
      }
      for (let i = 0; i < prefixed.length; i++) {
        merged.push({
          tKey,
          rawId: String(rawItems[i]?.id || ""),
          receivedAt: String(rawItems[i]?.receivedAt || rawItems[i]?.createdAt || ""),
          item: prefixed[i],
        })
      }
      targetStates.set(tKey, {
        tKey,
        fetchedCount: prefixed.length,
        backendNextCursor: nr.data.nextCursor || "",
        prevCursor: perTargetCursors[tKey] || "",
        skippedDone: false,
      })
    }

    await runWithConcurrency(targets, FANOUT_CONCURRENCY, async ({ node, rawMailboxId }) => {
      const tKey = `${node.id}:${rawMailboxId}`
      const prevCursor = perTargetCursors[tKey] || ""
      if (hasIncomingCursor && prevCursor === CURSOR_DONE_SENTINEL) {
        targetStates.set(tKey, {
          tKey,
          fetchedCount: 0,
          backendNextCursor: "",
          prevCursor,
          skippedDone: true,
        })
        return
      }
      try {
        const q = new URLSearchParams(url.searchParams)
        q.set("mailboxId", rawMailboxId)
        if (parsedLabel) q.set("labelId", parsedLabel.rawId)
        if (prevCursor && prevCursor !== CURSOR_DONE_SENTINEL) q.set("cursor", prevCursor)
        else q.delete("cursor")
        if (pathname === "/api/mail/messages" || pathname === "/api/mail/starred") {
          q.set("limit", String(limit))
        }
        const res = await fetchNode({
          node,
          method: "GET",
          path: pathname,
          rawQuery: q.toString(),
          session,
          identityMap,
        })
        if (res.status === 401 || res.status === 403 || res.status === 404) return
        if (!res.ok) {
          degradedSet.add(node.id)
          return
        }
        const data = (await res.json()) as {
          items?: Array<Record<string, unknown>>
          nextCursor?: string
          totalCount?: number
        }
        if (typeof data.totalCount === "number") {
          totalCountSum += data.totalCount
          hasTotalCount = true
        }
        const rawItems = data.items || []
        const prefixed = prefixIdsDeep(rawItems, node.id, node.name, true)
        for (let i = 0; i < prefixed.length; i++) {
          merged.push({
            tKey,
            rawId: String(rawItems[i]?.id || ""),
            receivedAt: String(rawItems[i]?.receivedAt || rawItems[i]?.createdAt || ""),
            item: prefixed[i],
          })
        }
        targetStates.set(tKey, {
          tKey,
          fetchedCount: prefixed.length,
          backendNextCursor: data.nextCursor || "",
          prevCursor,
          skippedDone: false,
        })
      } catch {
        degradedSet.add(node.id)
      }
    })

    if (pathname === "/api/mail/scheduled-sends") {
      merged.sort((a, b) => {
        const at = typeof a.item.sendAt === "string" ? Date.parse(a.item.sendAt) : 0
        const bt = typeof b.item.sendAt === "string" ? Date.parse(b.item.sendAt) : 0
        const diff = (Number.isFinite(at) ? at : 0) - (Number.isFinite(bt) ? bt : 0)
        if (diff !== 0) return diff
        return itemTimestamp(b.item) - itemTimestamp(a.item)
      })
    } else {
      merged.sort((a, b) => {
        const diff = itemTimestamp(b.item) - itemTimestamp(a.item)
        if (diff !== 0) return diff
        return String(b.item.id || "").localeCompare(String(a.item.id || ""))
      })
    }

    const pageEntries =
      pathname === "/api/mail/scheduled-sends" ? merged : merged.slice(0, limit)
    const pageItems = pageEntries.map((e) => e.item)

    const includedByTarget = new Map<string, { count: number; last: (typeof pageEntries)[number] }>()
    for (const entry of pageEntries) {
      const cur = includedByTarget.get(entry.tKey)
      includedByTarget.set(entry.tKey, { count: (cur?.count || 0) + 1, last: entry })
    }

    const nextCursors: Record<string, string> = {}
    let anyMore = false
    const supportsExactCursor = pathname === "/api/mail/messages" || pathname === "/api/mail/starred"

    for (const [tKey, st] of targetStates.entries()) {
      if (st.skippedDone) {
        nextCursors[tKey] = CURSOR_DONE_SENTINEL
        continue
      }
      const inc = includedByTarget.get(tKey)
      if (inc && inc.count > 0) {
        const hasRemainingInBatch = inc.count < st.fetchedCount
        if (hasRemainingInBatch || st.backendNextCursor) {
          anyMore = true
          if (supportsExactCursor && inc.last.receivedAt && inc.last.rawId) {
            nextCursors[tKey] = encodeBackendMessageCursor(inc.last.receivedAt, inc.last.rawId)
          } else if (st.backendNextCursor) {
            nextCursors[tKey] = st.backendNextCursor
          } else {
            nextCursors[tKey] = CURSOR_DONE_SENTINEL
          }
        } else {
          nextCursors[tKey] = CURSOR_DONE_SENTINEL
        }
      } else if (st.fetchedCount > 0) {
        anyMore = true
        if (st.prevCursor) nextCursors[tKey] = st.prevCursor
      } else {
        nextCursors[tKey] = CURSOR_DONE_SENTINEL
      }
    }

    const nextCursor = anyMore ? encodeMergedCursor(nextCursors) : ""
    const headers: Record<string, string> = {}
    if (degradedSet.size > 0) headers["X-Keaidang-Degraded-Nodes"] = Array.from(degradedSet).join(",")
    return jsonResponse(
      {
        items: pageItems,
        ...(nextCursor ? { nextCursor } : {}),
        ...(hasTotalCount ? { totalCount: totalCountSum } : {}),
      },
      200,
      headers
    )
  }

  // 13. O(1) Composite-ID Directed Routing (path param, query param, or JSON body)
  let targetNode: NodeConfig = primaryNode
  let forwardPath = pathname
  const forwardQuery = new URLSearchParams(url.searchParams)

  const pathMatch = extractCompositePathParam(pathname, knownNodeIds)
  if (pathMatch?.conflict) {
    return jsonResponse({ error: "cross-node resource reference is not allowed" }, 400)
  }
  if (pathMatch) {
    targetNode = nodeById.get(pathMatch.nodeId) || primaryNode
    forwardPath = pathMatch.strippedPath
  }

  let queryNodeId = ""
  for (const [k, v] of Array.from(forwardQuery.entries())) {
    const parsed = parseCompositeId(v, knownNodeIds)
    if (parsed) {
      if (
        (pathMatch && parsed.nodeId !== pathMatch.nodeId) ||
        (queryNodeId && parsed.nodeId !== queryNodeId)
      ) {
        return jsonResponse({ error: "cross-node resource reference is not allowed" }, 400)
      }
      queryNodeId = parsed.nodeId
      if (!pathMatch) targetNode = nodeById.get(parsed.nodeId) || primaryNode
      forwardQuery.set(k, parsed.rawId)
    } else if (k === "mailboxId" && v === "all") {
      if (method !== "GET" && method !== "HEAD") {
        const resolvedId = await resolveDefaultPrimaryMailboxId({
          primaryNode,
          session,
          identityMap,
        })
        if (resolvedId) forwardQuery.set(k, resolvedId)
        else forwardQuery.delete(k)
      } else {
        forwardQuery.delete(k)
      }
    }
  }

  let bodyBytes = await readBodyBytes(request)
  const contentType = request.headers.get("Content-Type") || ""
  if (bodyBytes.length > 0 && contentType.includes("application/json")) {
    try {
      const parsedBody = JSON.parse(new TextDecoder().decode(bodyBytes)) as Record<string, unknown>
      const bodyNodeIds = collectCompositeNodeIdsDeep(parsedBody, knownNodeIds)
      if (bodyNodeIds.size > 1) {
        return jsonResponse({ error: "cross-node resource reference is not allowed" }, 400)
      }
      const hasDirectedNode = Boolean(pathMatch || queryNodeId)
      if (bodyNodeIds.size === 1) {
        const onlyBodyNodeId = bodyNodeIds.values().next().value as string
        if (hasDirectedNode && onlyBodyNodeId !== targetNode.id) {
          return jsonResponse({ error: "cross-node resource reference is not allowed" }, 400)
        }
        if (!hasDirectedNode) {
          targetNode = nodeById.get(onlyBodyNodeId) || primaryNode
        }
      }
      if (parsedBody.mailboxId === "all") {
        const resolvedId = await resolveDefaultPrimaryMailboxId({
          primaryNode,
          session,
          identityMap,
        })
        if (resolvedId) parsedBody.mailboxId = resolvedId
      }
      const strippedBody = stripIdsDeep(parsedBody, knownNodeIds)

      // Map primary userId on admin mailbox edit and toUserId on mailbox push requests
      if (
        method === "POST" &&
        targetNode.id !== primaryNode.id &&
        pathname.startsWith("/api/admin/mailboxes/") &&
        typeof strippedBody.userId === "string" &&
        strippedBody.userId
      ) {
        const syncedId = await resolveSecondaryNodeUserId({
          primaryNode,
          targetNode,
          primaryUserId: strippedBody.userId,
          session,
          identityMap,
        })
        if (!syncedId) {
          return jsonResponse({ error: "failed to sync target user on node" }, 502)
        }
        strippedBody.userId = syncedId
      }
      if (
        method === "POST" &&
        targetNode.id !== primaryNode.id &&
        pathname.startsWith("/api/me/mailboxes/") &&
        pathname.endsWith("/push-requests") &&
        typeof strippedBody.toUserId === "string" &&
        strippedBody.toUserId
      ) {
        const syncedId = await resolveSecondaryNodeUserId({
          primaryNode,
          targetNode,
          primaryUserId: strippedBody.toUserId,
          session,
          identityMap,
        })
        if (!syncedId) {
          return jsonResponse({ error: "failed to sync target user on node" }, 502)
        }
        strippedBody.toUserId = syncedId
      }

      bodyBytes = encoder.encode(JSON.stringify(strippedBody))
    } catch {
      // Pass raw bytes if not valid JSON.
    }
  }

  const res = await fetchNode({
    node: targetNode,
    method,
    path: forwardPath,
    rawQuery: forwardQuery.toString(),
    bodyBytes,
    contentType: contentType || undefined,
    session,
    identityMap,
    clientIP,
  })
  if (res.ok && method === "DELETE" && pathname.startsWith("/api/admin/domains/")) {
    cachedDomainMap.expiresAt = 0
  }
  if (
    res.ok &&
    (method === "POST" || method === "DELETE") &&
    pathname.startsWith("/api/admin/mailboxes")
  ) {
    clearMailboxCaches()
  }
  return passthroughNodeJson(res, targetNode, true)
}
