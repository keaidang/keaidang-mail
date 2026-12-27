import {
  encodeCompositeId,
  parseCompositeId,
  prefixIdsDeep,
  stripIdsDeep,
} from "./composite-id.ts"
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
  getKV,
  loadNodesFromEnv,
  loadUserIdentityMap,
  resolveActAsEmail,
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

const cachedUserMailboxes = new Map<
  string,
  { expiresAt: number; targets: Array<{ nodeId: string; rawMailboxId: string }> }
>()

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
        if (res.status === 401 || res.status === 404) return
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
  return (exact?.id || items[0]?.id || "").trim()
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
  const actAs = params.session
    ? resolveActAsEmail(params.session.email, params.node.id, params.identityMap)
    : ""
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

async function loadDomainIndex(
  env: EdgeEnv,
  nodes: NodeConfig[],
  session: EdgeSession,
  identityMap: UserIdentityMap,
  forceRefresh = false
): Promise<Record<string, string>> {
  if (!forceRefresh && Date.now() < cachedDomainMap.expiresAt && Object.keys(cachedDomainMap.map).length > 0) {
    return cachedDomainMap.map
  }
  const kv = getKV(env)
  if (!forceRefresh && kv) {
    const raw = await kv.get("route:domains:index")
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Record<string, string>
        cachedDomainMap = { expiresAt: Date.now() + 30_000, map: parsed }
        return parsed
      } catch {
        // Rebuild below.
      }
    }
  }

  const map: Record<string, string> = {}
  const settled = await Promise.allSettled(
    nodes
      .filter((n) => n.enabled)
      .map(async (node) => {
        const res = await fetchNode({
          node,
          method: "GET",
          path: "/api/admin/domains",
          session,
          identityMap,
        })
        if (!res.ok) return
        const data = (await res.json()) as { items?: Array<{ name?: string }> }
        for (const d of data.items || []) {
          if (d.name) map[d.name.toLowerCase()] = node.id
        }
      })
  )
  void settled
  await updateDomainIndexKV(env, map)
  return map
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
    return new Response(res.body, {
      status: res.status,
      headers: {
        "Content-Type": contentType || "application/octet-stream",
        "Cache-Control": "no-store",
        ...SECURITY_HEADERS,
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
        "Cache-Control": pathname === "/api/favicon.ico" ? "public, max-age=3600" : "no-store",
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
        const { setCookieHeader } = await createEdgeSession(request, env, parsed.user)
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
  if (pathname === "/api/gateway/nodes" && method === "GET") {
    if (session.role !== "admin") {
      return jsonResponse({ error: "admin access required" }, 403)
    }
    const settled = await Promise.all(
      activeNodes.map(async (node) => {
        try {
          const res = await fetchNode({
            node,
            method: "GET",
            path: "/api/internal/node-info",
            identityMap,
            timeoutMs: 4500,
          })
          if (!res.ok) throw new Error(`status ${res.status}`)
          const info = (await res.json()) as {
            domainCount?: number
            mailboxCount?: number
            backup?: { lastSnapshotAt: string | null; status: string }
          }
          return {
            id: node.id,
            name: node.name,
            region: node.region,
            mxHost: node.mxHost,
            enabled: node.enabled,
            healthy: true,
            domainCount: info.domainCount ?? 0,
            mailboxCount: info.mailboxCount ?? 0,
            backup: info.backup ?? { lastSnapshotAt: null, status: "unconfigured" },
          }
        } catch {
          return {
            id: node.id,
            name: node.name,
            region: node.region,
            mxHost: node.mxHost,
            enabled: node.enabled,
            healthy: false,
            backup: { lastSnapshotAt: null, status: "unconfigured" },
          }
        }
      })
    )
    return jsonResponse({ items: settled })
  }

  if (pathname === "/api/gateway/export-topology" && method === "GET") {
    if (session.role !== "admin") {
      return jsonResponse({ error: "admin access required" }, 403)
    }
    const domains = await loadDomainIndex(env, activeNodes, session, identityMap, true)
    return jsonResponse({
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
    })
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
    const reqBody = (await request.json()) as {
      mailboxId?: string
      kind?: "send" | "draft" | "draft_update" | "schedule_send"
      draftId?: string
    }
    let targetNode = primaryNode
    let rawMailboxId = reqBody.mailboxId || ""
    let rawDraftId = reqBody.draftId || ""

    const parsedMbx = parseCompositeId(rawMailboxId, knownNodeIds)
    if (parsedMbx) {
      targetNode = nodeById.get(parsedMbx.nodeId) || primaryNode
      rawMailboxId = parsedMbx.rawId
    } else if (rawMailboxId === "all" || !rawMailboxId) {
      rawMailboxId = await resolveDefaultPrimaryMailboxId({
        primaryNode,
        session,
        identityMap,
      })
    }
    const parsedDraft = parseCompositeId(rawDraftId, knownNodeIds)
    if (parsedDraft) rawDraftId = parsedDraft.rawId

    const uid = resolveActAsEmail(session.email, targetNode.id, identityMap)
    const signedUrl = await signPresignedSendURL({
      originUrl: targetNode.originUrl,
      presignSecret: targetNode.presignSecret,
      rawMailboxId,
      kind: reqBody.kind || "send",
      draftId: rawDraftId,
      uid,
      ttlSeconds: 90,
    })
    return jsonResponse({
      url: signedUrl,
      nodeId: targetNode.id,
      payloadMailboxId: rawMailboxId,
      ...(rawDraftId ? { payloadDraftId: rawDraftId } : {}),
    })
  }

  // 5. Attachment download -> 302 presigned direct-to-origin link (no edge buffering!)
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
    const uid = resolveActAsEmail(session.email, targetNode.id, identityMap)
    const signedUrl = await signPresignedAttachmentURL({
      originUrl: targetNode.originUrl,
      presignSecret: targetNode.presignSecret,
      rawAttachmentId: rawAttId,
      uid,
      adminFlag: isAdmin ? "1" : "0",
      ttlSeconds: 90,
    })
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
      const { targets, degraded: listDegraded } = await listActiveUserMailboxes({
        nodes: activeNodes,
        session,
        identityMap,
      })
      const degradedSet = new Set<string>(listDegraded)
      const totals: Record<string, number> = {
        totalMessages: 0,
        unreadMessages: 0,
        sentMessages: 0,
        receivedMessages: 0,
        starredMessages: 0,
        draftMessages: 0,
        attachmentCount: 0,
        attachmentBytes: 0,
        storageBytes: 0,
        quotaBytes: 0,
      }
      const byFolderMap = new Map<
        string,
        { folder: string; role: string; count: number; unread: number; bytes: number }
      >()
      const extraBase: Record<string, unknown> = {}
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
          if (res.status === 401 || res.status === 404) return
          if (!res.ok) {
            degradedSet.add(node.id)
            return
          }
          const d = (await res.json()) as Record<string, unknown>
          for (const [k, v] of Object.entries(d)) {
            if (typeof v === "number") {
              totals[k] = (totals[k] || 0) + v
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
            } else if (!(k in extraBase)) {
              extraBase[k] = v
            }
          }
        } catch {
          degradedSet.add(node.id)
        }
      })
      const headers: Record<string, string> = {}
      if (degradedSet.size > 0) headers["X-Keaidang-Degraded-Nodes"] = Array.from(degradedSet).join(",")
      const mergedStats: Record<string, unknown> = { ...extraBase, ...totals }
      if (byFolderMap.size > 0) mergedStats.byFolder = Array.from(byFolderMap.values())
      return jsonResponse(mergedStats, 200, headers)
    }
  }

  if (pathname === "/api/me/signatures/default" && method === "GET") {
    const q = new URLSearchParams(url.searchParams)
    const sigMbx = q.get("mailboxId") || ""
    const parsedSigMbx = parseCompositeId(sigMbx, knownNodeIds)
    if (sigMbx === "all" || (parsedSigMbx && parsedSigMbx.nodeId !== primaryNode.id)) {
      q.delete("mailboxId")
    } else if (parsedSigMbx) {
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

  // 6. Primary Identity Node authoritative endpoints (multi-user, optional 2FA, RBAC, profile, settings)
  const meHasCompositeTarget =
    ((pathname.startsWith("/api/me/mailbox-shares") ||
      pathname.startsWith("/api/me/mailboxes/") ||
      pathname.startsWith("/api/me/mailbox-push-requests")) &&
      (Boolean(extractCompositePathParam(pathname, knownNodeIds)) ||
        Boolean(parseCompositeId(url.searchParams.get("mailboxId") || "", knownNodeIds)))) ||
    (pathname === "/api/me/mailbox-shares" && method === "POST")

  if (
    !meHasCompositeTarget &&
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

    // On user disable/update/delete/password-reset, revoke KV sessions and sync shadow status to secondary nodes
    if (
      res.ok &&
      pathname.startsWith("/api/admin/users/") &&
      (method === "POST" || method === "DELETE")
    ) {
      const text = await res.text()
      try {
        const parsed = JSON.parse(text) as {
          user?: { email?: string; displayName?: string; role?: string; disabled?: boolean }
        }
        const targetEmail = parsed.user?.email
        if (targetEmail) {
          if (parsed.user?.disabled || pathname.endsWith("/password") || method === "DELETE") {
            await revokeAllUserSessions(env, targetEmail)
          }
          await Promise.allSettled(
            activeNodes
              .filter((n) => n.id !== primaryNode.id)
              .map((sec) => {
                const secEmail = resolveActAsEmail(targetEmail, sec.id, identityMap)
                const syncPayload = encoder.encode(
                  JSON.stringify({
                    email: secEmail,
                    displayName: parsed.user?.displayName || "",
                    role: parsed.user?.role || "user",
                    disabled: method === "DELETE" ? true : Boolean(parsed.user?.disabled),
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
    if (session.role !== "admin") {
      return jsonResponse({ error: "admin permission required" }, 403)
    }
    const rawPayload = (await request.json()) as { name?: string; nodeId?: string }
    const domainName = String(rawPayload.name || "").trim().toLowerCase()
    const requestedNodeId = String(rawPayload.nodeId || primaryNode.id).trim()
    const targetNode = nodeById.get(requestedNodeId)
    if (!targetNode) {
      return jsonResponse({ error: `unknown target node: ${requestedNodeId}` }, 400)
    }

    // Live cross-node duplicate check
    const existingDomains = await loadDomainIndex(env, activeNodes, session, identityMap, true)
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
    const rawPayload = (await request.json()) as Record<string, unknown>
    const domainIdRaw = String(rawPayload.domainId || "")
    const parsedDom = parseCompositeId(domainIdRaw, knownNodeIds)
    const targetNode = parsedDom ? nodeById.get(parsedDom.nodeId) || primaryNode : primaryNode
    const cleaned = stripIdsDeep(rawPayload, knownNodeIds)

    // If deploying mailbox on a secondary node for a user managed by primaryNode, sync shadow user first
    if (targetNode.id !== primaryNode.id && typeof cleaned.userId === "string" && cleaned.userId) {
      const usersRes = await fetchNode({
        node: primaryNode,
        method: "GET",
        path: "/api/admin/users",
        rawQuery: "limit=200",
        session,
        identityMap,
      })
      if (usersRes.ok) {
        const usersData = (await usersRes.json()) as {
          items?: Array<{ id: string; email: string; displayName: string; role: string; disabled: boolean }>
        }
        const owner = usersData.items?.find((u) => u.id === cleaned.userId)
        if (owner) {
          const targetEmail = resolveActAsEmail(owner.email, targetNode.id, identityMap)
          const syncRes = await fetchNode({
            node: targetNode,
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
            identityMap,
          })
          if (syncRes.ok) {
            const synced = (await syncRes.json()) as { user?: { id: string } }
            if (synced.user?.id) {
              cleaned.userId = synced.user.id
            }
          }
        }
      }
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
      cachedUserMailboxes.clear()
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
    for (const [k, v] of Array.from(directedQuery.entries())) {
      const parsed = parseCompositeId(v, knownNodeIds)
      if (parsed) {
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
    const merged: Array<Record<string, unknown>> = []
    const domainMap: Record<string, string> = {}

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
          if (node.id === primaryNode.id && (res.status === 401 || res.status === 403)) {
            primaryAuthDeniedStatus = res.status
            return
          }
          if (!res.ok) {
            degraded.push(node.id)
            return
          }
          const data = (await res.json()) as { items?: Array<Record<string, unknown>> }
          const prefixed = prefixIdsDeep(data.items || [], node.id, node.name, true)
          for (const item of prefixed) {
            merged.push(item)
            if (pathname === "/api/admin/domains" && typeof item.name === "string") {
              domainMap[item.name.toLowerCase()] = node.id
            }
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
    merged.sort((a, b) => itemTimestamp(b) - itemTimestamp(a))
    const headers: Record<string, string> = {}
    if (degraded.length > 0) headers["X-Keaidang-Degraded-Nodes"] = degraded.join(",")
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
          if (res.status === 401 || res.status === 404) return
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
    const { targets: allTargets, degraded: listDegraded } = await listActiveUserMailboxes({
      nodes: activeNodes,
      session,
      identityMap,
    })
    const degradedSet = new Set<string>(listDegraded)
    const labelParam = url.searchParams.get("labelId") || ""
    const parsedLabel = parseCompositeId(labelParam, knownNodeIds)
    const targets = parsedLabel
      ? allTargets.filter((t) => t.node.id === parsedLabel.nodeId)
      : allTargets

    if (pathname === "/api/mail/folders") {
      const folderMap = new Map<string, Record<string, unknown>>()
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
          if (res.status === 401 || res.status === 404) return
          if (!res.ok) {
            degradedSet.add(node.id)
            return
          }
          const data = (await res.json()) as { items?: Array<Record<string, unknown>> }
          for (const f of data.items || []) {
            const key = String(f.role || f.slug || f.name || f.id).toLowerCase()
            const existing = folderMap.get(key)
            if (!existing) {
              folderMap.set(key, { ...f })
            } else {
              existing.unreadCount = Number(existing.unreadCount || 0) + Number(f.unreadCount || 0)
              existing.totalCount = Number(existing.totalCount || 0) + Number(f.totalCount || 0)
            }
          }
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
          if (res.status === 401 || res.status === 404) return
          if (!res.ok) {
            degradedSet.add(node.id)
            return
          }
          const data = (await res.json()) as { items?: Array<Record<string, unknown>> }
          const prefixed = prefixIdsDeep(data.items || [], node.id, node.name, true)
          for (const item of prefixed) {
            const id = String(item.id || "")
            if (id && !seen.has(id)) {
              seen.add(id)
              labels.push(item)
            }
          }
        } catch {
          degradedSet.add(node.id)
        }
      })
      const headers: Record<string, string> = {}
      if (degradedSet.size > 0) headers["X-Keaidang-Degraded-Nodes"] = Array.from(degradedSet).join(",")
      return jsonResponse({ items: labels }, 200, headers)
    }

    const limit = normalizeMailListLimit(url.searchParams.get("limit"))
    const perTargetCursors = decodeMergedCursor(url.searchParams.get("cursor") || "")
    const hasIncomingCursor = Boolean(url.searchParams.get("cursor"))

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
        if (
          pathname === "/api/mail/messages" ||
          pathname === "/api/mail/starred"
        ) {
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
        if (res.status === 401 || res.status === 404) return
        if (!res.ok) {
          degradedSet.add(node.id)
          return
        }
        const data = (await res.json()) as {
          items?: Array<Record<string, unknown>>
          nextCursor?: string
        }
        const rawItems = data.items || []
        const prefixed = prefixIdsDeep(rawItems, node.id, node.name, true)
        for (let i = 0; i < prefixed.length; i++) {
          merged.push({
            tKey,
            rawId: String(rawItems[i]?.id || ""),
            receivedAt: String(rawItems[i]?.receivedAt || ""),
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

    merged.sort((a, b) => {
      const diff = itemTimestamp(b.item) - itemTimestamp(a.item)
      if (diff !== 0) return diff
      return String(b.item.id || "").localeCompare(String(a.item.id || ""))
    })

    const pageEntries = merged.slice(0, limit)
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
        // All fetched items for this mailbox were older than this page; keep its previous cursor.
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
      { items: pageItems, ...(nextCursor ? { nextCursor } : {}) },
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

  for (const [k, v] of Array.from(forwardQuery.entries())) {
    const parsed = parseCompositeId(v, knownNodeIds)
    if (parsed) {
      if (!pathMatch) targetNode = nodeById.get(parsed.nodeId) || primaryNode
      forwardQuery.set(k, parsed.rawId)
    } else if (k === "mailboxId" && v === "all") {
      forwardQuery.delete(k)
    }
  }

  let bodyBytes = await readBodyBytes(request)
  const contentType = request.headers.get("Content-Type") || ""
  if (bodyBytes.length > 0 && contentType.includes("application/json")) {
    try {
      const parsedBody = JSON.parse(new TextDecoder().decode(bodyBytes)) as Record<string, unknown>
      if (!pathMatch) {
        for (const candidateKey of ["mailboxId", "domainId", "folderId", "messageId", "id"]) {
          const val = parsedBody[candidateKey]
          if (typeof val === "string") {
            const parsed = parseCompositeId(val, knownNodeIds)
            if (parsed) {
              targetNode = nodeById.get(parsed.nodeId) || primaryNode
              break
            }
          }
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
    cachedUserMailboxes.clear()
  }
  return passthroughNodeJson(res, targetNode, true)
}
