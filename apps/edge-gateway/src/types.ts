export interface KVNamespaceLike {
  get(key: string): Promise<string | null>
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>
  delete(key: string): Promise<void>
}

export interface EdgeEnv {
  KEAIDANG_ROUTING_KV?: KVNamespaceLike
  KV?: KVNamespaceLike
  KEAIDANG_NODES_JSON?: string
  NODE_US_ORIGIN_URL?: string
  NODE_US_GATEWAY_SECRET?: string
  NODE_US_NAME?: string
  NODE_US_REGION?: string
  NODE_US_MX_HOST?: string
  NODE_SG_ORIGIN_URL?: string
  NODE_SG_GATEWAY_SECRET?: string
  NODE_SG_NAME?: string
  NODE_SG_REGION?: string
  NODE_SG_MX_HOST?: string
  PRIMARY_AUTH_NODE?: string
  USER_IDENTITY_MAP?: string
  EDGE_SESSION_SECRET?: string
  PRESIGN_HMAC_KEY?: string
  SESSION_TTL_SECONDS?: string
  ALLOW_INSECURE_HTTP?: string
  [key: string]: unknown
}

export interface EdgeContext {
  request: Request
  env: EdgeEnv
  params?: Record<string, string | string[]>
  waitUntil?: (promise: Promise<unknown>) => void
}

export interface NodeConfig {
  id: string
  name: string
  region: string
  mxHost: string
  originUrl: string
  gatewaySecret: string
  presignSecret: string
  enabled: boolean
}

export interface EdgeSession {
  sid: string
  userId: string
  email: string
  displayName: string
  role: "admin" | "user"
  twoFactorEnabled: boolean
  createdAt?: number
  issuedAt?: number
  expiresAt: number
}

export type UserIdentityMap = Record<string, Record<string, string>>

export function getKV(env: EdgeEnv): KVNamespaceLike | null {
  const kv = env.KEAIDANG_ROUTING_KV || env.KV
  if (
    kv &&
    typeof kv.get === "function" &&
    typeof kv.put === "function" &&
    typeof kv.delete === "function"
  ) {
    return kv
  }
  return null
}

function normalizeNodeLabel(raw: string | undefined, fallback: string): string {
  const trimmed = String(raw || "").trim()
  if (!trimmed || /[^\x20-\x7E]/.test(trimmed)) return fallback
  return trimmed
}

function isAllowedOriginUrl(rawUrl: string, allowInsecureHttp: boolean): boolean {
  try {
    const parsed = new URL(rawUrl)
    if (parsed.username || parsed.password) return false
    if (parsed.protocol === "https:") return true
    if (parsed.protocol !== "http:") return false
    if (allowInsecureHttp) return true
    const host = parsed.hostname.toLowerCase()
    return host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]"
  } catch {
    return false
  }
}

export function loadNodesFromEnv(env: EdgeEnv): NodeConfig[] {
  const globalPresign = String(env.PRESIGN_HMAC_KEY || "").trim()
  const allowInsecureHttp = String(env.ALLOW_INSECURE_HTTP || "").trim().toLowerCase() === "true"
  if (env.KEAIDANG_NODES_JSON) {
    try {
      const parsed = JSON.parse(String(env.KEAIDANG_NODES_JSON)) as Array<Partial<NodeConfig>>
      if (Array.isArray(parsed) && parsed.length > 0) {
        const nodes: NodeConfig[] = []
        for (const n of parsed) {
          if (!n || !n.id || !n.originUrl || !n.gatewaySecret) continue
          const id = String(n.id).trim()
          const originUrl = String(n.originUrl).trim().replace(/\/+$/, "")
          if (!isAllowedOriginUrl(originUrl, allowInsecureHttp)) {
            console.warn(`[edge-gateway] rejected node ${id}: insecure or invalid originUrl`)
            continue
          }
          const presignSecret = String(n.presignSecret || globalPresign).trim()
          if (!presignSecret) {
            console.warn(`[edge-gateway] node ${id} missing PRESIGN_HMAC_KEY; presigned routes will return 503`)
          }
          nodes.push({
            id,
            name: normalizeNodeLabel(
              n.name,
              id === "sg" ? "SGP" : id === "us" ? "BUF" : id
            ),
            region: String(n.region || "").trim(),
            mxHost: String(n.mxHost || "").trim(),
            originUrl,
            gatewaySecret: String(n.gatewaySecret).trim(),
            presignSecret,
            enabled: n.enabled !== false,
          })
        }
        return nodes
      }
    } catch {
      // Fall back to individual NODE_* variables below.
    }
  }

  const nodes: NodeConfig[] = []
  if (env.NODE_SG_ORIGIN_URL && env.NODE_SG_GATEWAY_SECRET) {
    const originUrl = String(env.NODE_SG_ORIGIN_URL).trim().replace(/\/+$/, "")
    if (!isAllowedOriginUrl(originUrl, allowInsecureHttp)) {
      console.warn("[edge-gateway] rejected node sg: insecure or invalid originUrl")
    } else {
      if (!globalPresign) {
        console.warn("[edge-gateway] node sg missing PRESIGN_HMAC_KEY; presigned routes will return 503")
      }
      nodes.push({
        id: "sg",
        name: normalizeNodeLabel(env.NODE_SG_NAME, "SGP"),
        region: String(env.NODE_SG_REGION || "SGP"),
        mxHost: String(env.NODE_SG_MX_HOST || ""),
        originUrl,
        gatewaySecret: String(env.NODE_SG_GATEWAY_SECRET).trim(),
        presignSecret: globalPresign,
        enabled: true,
      })
    }
  }
  if (env.NODE_US_ORIGIN_URL && env.NODE_US_GATEWAY_SECRET) {
    const originUrl = String(env.NODE_US_ORIGIN_URL).trim().replace(/\/+$/, "")
    if (!isAllowedOriginUrl(originUrl, allowInsecureHttp)) {
      console.warn("[edge-gateway] rejected node us: insecure or invalid originUrl")
    } else {
      if (!globalPresign) {
        console.warn("[edge-gateway] node us missing PRESIGN_HMAC_KEY; presigned routes will return 503")
      }
      nodes.push({
        id: "us",
        name: normalizeNodeLabel(env.NODE_US_NAME, "BUF"),
        region: String(env.NODE_US_REGION || "BUF"),
        mxHost: String(env.NODE_US_MX_HOST || ""),
        originUrl,
        gatewaySecret: String(env.NODE_US_GATEWAY_SECRET).trim(),
        presignSecret: globalPresign,
        enabled: true,
      })
    }
  }
  return nodes
}

export function loadUserIdentityMapWithStatus(env: EdgeEnv): {
  map: UserIdentityMap
  malformed: boolean
} {
  const raw = env.USER_IDENTITY_MAP
  if (!raw || !String(raw).trim()) {
    return { map: {}, malformed: false }
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(String(raw))
  } catch {
    console.error("[edge-gateway] invalid USER_IDENTITY_MAP JSON")
    return { map: {}, malformed: true }
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    console.error("[edge-gateway] USER_IDENTITY_MAP must be a JSON object")
    return { map: {}, malformed: true }
  }

  let malformed = false
  const normalized: UserIdentityMap = {}
  const claimedTargets = new Map<string, string>()
  const blockedTargets = new Set<string>()

  for (const [rawPrimary, rawNodeMap] of Object.entries(parsed as Record<string, unknown>)) {
    const primary = rawPrimary.trim().toLowerCase()
    if (!primary || !rawNodeMap || typeof rawNodeMap !== "object" || Array.isArray(rawNodeMap)) {
      console.error("[edge-gateway] invalid USER_IDENTITY_MAP entry for", rawPrimary)
      malformed = true
      continue
    }
    const inner: Record<string, string> = normalized[primary] ? { ...normalized[primary] } : {}
    for (const [rawNodeId, rawTarget] of Object.entries(rawNodeMap as Record<string, unknown>)) {
      const nodeId = rawNodeId.trim()
      if (typeof rawTarget !== "string") {
        console.error("[edge-gateway] non-string USER_IDENTITY_MAP target for", primary, nodeId)
        malformed = true
        continue
      }
      const target = rawTarget.trim().toLowerCase()
      if (!nodeId || !target) continue
      const pairKey = `${nodeId}\0${target}`
      const existingOwner = claimedTargets.get(pairKey)
      if (existingOwner && existingOwner !== primary) {
        console.error(
          "[edge-gateway] duplicate USER_IDENTITY_MAP target collision for",
          nodeId,
          target
        )
        malformed = true
        blockedTargets.add(pairKey)
        if (normalized[existingOwner]) {
          delete normalized[existingOwner][nodeId]
          if (Object.keys(normalized[existingOwner]).length === 0) {
            delete normalized[existingOwner]
          }
        }
        delete inner[nodeId]
        continue
      }
      if (blockedTargets.has(pairKey)) {
        continue
      }
      claimedTargets.set(pairKey, primary)
      inner[nodeId] = target
    }
    if (Object.keys(inner).length > 0) {
      normalized[primary] = inner
    }
  }
  return { map: normalized, malformed }
}

export function isIdentityMapMalformed(env: EdgeEnv): boolean {
  return loadUserIdentityMapWithStatus(env).malformed
}

export function loadUserIdentityMap(env: EdgeEnv): UserIdentityMap {
  return loadUserIdentityMapWithStatus(env).map
}

export function getClaimingPrimaryEmail(
  targetEmail: string,
  nodeId: string,
  identityMap: UserIdentityMap
): string | null {
  const normalizedTarget = targetEmail.trim().toLowerCase()
  for (const [primaryEmail, nodeMap] of Object.entries(identityMap)) {
    const mapped = nodeMap?.[nodeId]?.trim().toLowerCase()
    if (mapped && mapped === normalizedTarget) {
      return primaryEmail.trim().toLowerCase()
    }
  }
  return null
}

export function resolveAuthorizedActAsEmail(
  sessionEmail: string,
  nodeId: string,
  identityMap: UserIdentityMap
): string | null {
  const normalized = sessionEmail.trim().toLowerCase()
  const mapped = identityMap[normalized]?.[nodeId]?.trim().toLowerCase()
  if (mapped) return mapped
  const claimer = getClaimingPrimaryEmail(normalized, nodeId, identityMap)
  if (claimer && claimer !== normalized) {
    return null
  }
  return normalized
}

export function getAllMappedTargetEmails(identityMap: UserIdentityMap): Set<string> {
  const targets = new Set<string>()
  for (const [primaryEmail, nodeMap] of Object.entries(identityMap)) {
    const normPrimary = primaryEmail.trim().toLowerCase()
    for (const mappedRaw of Object.values(nodeMap || {})) {
      const mapped = String(mappedRaw || "").trim().toLowerCase()
      if (mapped && mapped !== normPrimary) {
        targets.add(mapped)
      }
    }
  }
  return targets
}
