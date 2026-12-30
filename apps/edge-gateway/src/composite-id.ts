export const COMPOSITE_DELIM = "~"

const ID_FIELDS = new Set([
  "id",
  "userId",
  "domainId",
  "mailboxId",
  "targetMailboxId",
  "folderId",
  "labelId",
  "attachmentId",
  "messageId",
  "threadId",
  "draftId",
  "aliasId",
  "shareId",
  "queueId",
  "sourceJobId",
  "jobId",
  "lastJobId",
  "planId",
  "destinationId",
  "destination_id",
  "originalDestinationId",
  "artifactId",
  "scheduleId",
  "runId",
])

const ID_FIELDS_LOWER = new Set(Array.from(ID_FIELDS, (k) => k.toLowerCase()))

export const BACKUP_EXTERNAL_ID_FIELDS: ReadonlySet<string> = new Set(["folderId"])
export const BACKUP_MAP_KEY_FIELDS: ReadonlySet<string> = new Set(["transfers", "pruned"])

export interface PrefixIdsOptions {
  skipFields?: ReadonlySet<string>
  prefixMapKeyFields?: ReadonlySet<string>
}

const ID_ARRAY_FIELDS = new Set([
  "folderIds",
  "labelIds",
  "attachmentIds",
  "domainIds",
  "destinationIds",
  "permissionGroupIds",
])
const ID_ARRAY_FIELDS_LOWER = new Set(Array.from(ID_ARRAY_FIELDS, (k) => k.toLowerCase()))

export function encodeCompositeId(nodeId: string, rawId: string): string {
  if (!rawId) return rawId
  if (rawId === "all") return rawId
  if (rawId.includes(COMPOSITE_DELIM)) return rawId
  return `${nodeId}${COMPOSITE_DELIM}${rawId}`
}

export function parseCompositeId(
  value: string,
  knownNodeIds: ReadonlySet<string>
): { nodeId: string; rawId: string } | null {
  if (!value) return null
  const idx = value.indexOf(COMPOSITE_DELIM)
  if (idx <= 0) return null
  const nodeId = value.slice(0, idx)
  const rawId = value.slice(idx + 1)
  if (!rawId || !knownNodeIds.has(nodeId)) return null
  return { nodeId, rawId }
}

export function prefixIdsDeep<T>(
  value: T,
  nodeId: string,
  nodeName?: string,
  annotateTopItems = false,
  options?: PrefixIdsOptions
): T {
  const skipFields = options?.skipFields
  const prefixMapKeyFields = options?.prefixMapKeyFields
  const walk = (v: unknown, attachNodeMeta: boolean): unknown => {
    if (Array.isArray(v)) {
      return v.map((item) => walk(item, attachNodeMeta))
    }
    if (!v || typeof v !== "object") return v
    const obj = v as Record<string, unknown>
    const out: Record<string, unknown> = {}
    for (const [k, val] of Object.entries(obj)) {
      if (skipFields?.has(k)) {
        out[k] = val
      } else if (
        prefixMapKeyFields?.has(k) &&
        val &&
        typeof val === "object" &&
        !Array.isArray(val)
      ) {
        const mapped: Record<string, unknown> = {}
        for (const [mk, mv] of Object.entries(val as Record<string, unknown>)) {
          const nextKey = mk.includes("_") ? encodeCompositeId(nodeId, mk) : mk
          mapped[nextKey] = walk(mv, false)
        }
        out[k] = mapped
      } else if (ID_FIELDS.has(k) && typeof val === "string" && val.length > 0) {
        // Keep well-known virtual folder/system slugs unprefixed if not resource IDs,
        // while resource IDs always contain "_" (e.g. dom_xxx, mbx_xxx, msg_xxx).
        out[k] = val.includes("_") ? encodeCompositeId(nodeId, val) : val
      } else if (ID_ARRAY_FIELDS.has(k) && Array.isArray(val)) {
        out[k] = val.map((item) =>
          typeof item === "string" && item.includes("_") ? encodeCompositeId(nodeId, item) : item
        )
      } else if (k === "items" && Array.isArray(val)) {
        out[k] = val.map((item) => walk(item, true))
      } else {
        out[k] = walk(val, false)
      }
    }
    if (attachNodeMeta && typeof out.id === "string") {
      if (!out.nodeId) out.nodeId = nodeId
      if (nodeName && !out.nodeName) out.nodeName = nodeName
    }
    return out
  }
  return walk(value, annotateTopItems) as T
}

export function stripIdsDeep<T>(value: T, knownNodeIds: ReadonlySet<string>): T {
  const walk = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(walk)
    if (!v || typeof v !== "object") return v
    const obj = v as Record<string, unknown>
    const out: Record<string, unknown> = {}
    for (const [k, val] of Object.entries(obj)) {
      const lowerKey = k.toLowerCase()
      if (ID_FIELDS_LOWER.has(lowerKey) && typeof val === "string") {
        const parsed = parseCompositeId(val, knownNodeIds)
        out[k] = parsed ? parsed.rawId : val
      } else if (ID_ARRAY_FIELDS_LOWER.has(lowerKey) && Array.isArray(val)) {
        out[k] = val.map((item) => {
          if (typeof item === "string") {
            const parsed = parseCompositeId(item, knownNodeIds)
            return parsed ? parsed.rawId : item
          }
          return walk(item)
        })
      } else if (Array.isArray(val) || (val && typeof val === "object")) {
        out[k] = walk(val)
      } else {
        out[k] = val
      }
    }
    return out
  }
  return walk(value) as T
}

export function collectCompositeNodeIdsDeep(
  value: unknown,
  knownNodeIds: ReadonlySet<string>
): Set<string> {
  const found = new Set<string>()
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) {
      for (const item of v) walk(item)
      return
    }
    if (!v || typeof v !== "object") return
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      const lowerKey = k.toLowerCase()
      if (ID_FIELDS_LOWER.has(lowerKey) && typeof val === "string") {
        const parsed = parseCompositeId(val, knownNodeIds)
        if (parsed) found.add(parsed.nodeId)
      } else if (ID_ARRAY_FIELDS_LOWER.has(lowerKey) && Array.isArray(val)) {
        for (const item of val) {
          if (typeof item === "string") {
            const parsed = parseCompositeId(item, knownNodeIds)
            if (parsed) found.add(parsed.nodeId)
          } else {
            walk(item)
          }
        }
      } else if (val && typeof val === "object") {
        walk(val)
      }
    }
  }
  walk(value)
  return found
}
