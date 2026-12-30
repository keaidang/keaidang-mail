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
  issuedAt?: number
  expiresAt: number
}

export type UserIdentityMap = Record<string, Record<string, string>>

export function getKV(env: EdgeEnv): KVNamespaceLike | null {
  const kv = env.KEAIDANG_ROUTING_KV || env.KV
  if (kv && typeof kv.get === "function" && typeof kv.put === "function") {
    return kv
  }
  return null
}

function normalizeNodeLabel(raw: string | undefined, fallback: string): string {
  const trimmed = String(raw || "").trim()
  if (!trimmed || /[^\x20-\x7E]/.test(trimmed)) return fallback
  return trimmed
}

export function loadNodesFromEnv(env: EdgeEnv): NodeConfig[] {
  const globalPresign = String(env.PRESIGN_HMAC_KEY || "").trim()
  if (env.KEAIDANG_NODES_JSON) {
    try {
      const parsed = JSON.parse(String(env.KEAIDANG_NODES_JSON)) as Array<Partial<NodeConfig>>
      if (Array.isArray(parsed) && parsed.length > 0) {
        return parsed
          .filter((n) => n && n.id && n.originUrl && n.gatewaySecret)
          .map((n) => ({
            id: String(n.id).trim(),
            name: normalizeNodeLabel(
              n.name,
              n.id === "sg" ? "SGP" : n.id === "us" ? "BUF" : String(n.id).trim()
            ),
            region: String(n.region || "").trim(),
            mxHost: String(n.mxHost || "").trim(),
            originUrl: String(n.originUrl).replace(/\/+$/, ""),
            gatewaySecret: String(n.gatewaySecret).trim(),
            presignSecret: String(n.presignSecret || globalPresign || n.gatewaySecret).trim(),
            enabled: n.enabled !== false,
          }))
      }
    } catch {
      // Fall back to individual NODE_* variables below.
    }
  }

  const nodes: NodeConfig[] = []
  if (env.NODE_SG_ORIGIN_URL && env.NODE_SG_GATEWAY_SECRET) {
    nodes.push({
      id: "sg",
      name: normalizeNodeLabel(env.NODE_SG_NAME, "SGP"),
      region: String(env.NODE_SG_REGION || "SGP"),
      mxHost: String(env.NODE_SG_MX_HOST || ""),
      originUrl: String(env.NODE_SG_ORIGIN_URL).replace(/\/+$/, ""),
      gatewaySecret: String(env.NODE_SG_GATEWAY_SECRET).trim(),
      presignSecret: globalPresign || String(env.NODE_SG_GATEWAY_SECRET).trim(),
      enabled: true,
    })
  }
  if (env.NODE_US_ORIGIN_URL && env.NODE_US_GATEWAY_SECRET) {
    nodes.push({
      id: "us",
      name: normalizeNodeLabel(env.NODE_US_NAME, "BUF"),
      region: String(env.NODE_US_REGION || "BUF"),
      mxHost: String(env.NODE_US_MX_HOST || ""),
      originUrl: String(env.NODE_US_ORIGIN_URL).replace(/\/+$/, ""),
      gatewaySecret: String(env.NODE_US_GATEWAY_SECRET).trim(),
      presignSecret: globalPresign || String(env.NODE_US_GATEWAY_SECRET).trim(),
      enabled: true,
    })
  }
  return nodes
}

export function loadUserIdentityMap(env: EdgeEnv): UserIdentityMap {
  if (!env.USER_IDENTITY_MAP) return {}
  try {
    const parsed = JSON.parse(String(env.USER_IDENTITY_MAP))
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as UserIdentityMap
    }
  } catch {
    // Ignore invalid JSON.
  }
  return {}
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

export function resolveActAsEmail(
  sessionEmail: string,
  nodeId: string,
  identityMap: UserIdentityMap
): string {
  return resolveAuthorizedActAsEmail(sessionEmail, nodeId, identityMap) ?? sessionEmail.trim().toLowerCase()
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
