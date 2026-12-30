import { getInitialLanguage, type Language } from "@/lib/language"
import { type ClassValue, clsx } from "clsx"
import { twMerge } from "tailwind-merge"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export function createRequestId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID()
  }
  const bytes = crypto.getRandomValues(new Uint8Array(16))
  bytes[6] = (bytes[6] & 0x0f) | 0x40
  bytes[8] = (bytes[8] & 0x3f) | 0x80
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join("-")
}

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return true
  }
  return false
}

export function safeRedirectUrl(raw?: string): string | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!trimmed || hasControlChar(trimmed)) return null
  if (trimmed.startsWith("//") || trimmed.startsWith("/\\") || trimmed.startsWith("\\")) {
    return null
  }
  const beforeQuery = trimmed.split(/[?#]/, 1)[0]
  if (beforeQuery.includes("\\")) return null
  if (trimmed.startsWith("/")) {
    if (typeof window === "undefined") return trimmed
    try {
      const parsed = new URL(trimmed, window.location.origin)
      if (parsed.origin !== window.location.origin) return null
      if (parsed.username || parsed.password) return null
      return `${parsed.pathname}${parsed.search}${parsed.hash}`
    } catch {
      return null
    }
  }
  try {
    const origin = typeof window !== "undefined" ? window.location.origin : ""
    const parsed = origin ? new URL(trimmed, origin) : new URL(trimmed)
    if (parsed.username || parsed.password) return null
    if (parsed.protocol === "https:") return parsed.href
    if (origin && parsed.protocol === "http:" && parsed.origin === origin) return parsed.href
    return null
  } catch {
    return null
  }
}

export function formatDate(value: string, language: Language = getInitialLanguage()) {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return ""
  return new Intl.DateTimeFormat(language, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date)
}

export function formatDateTime(value: string, language: Language = getInitialLanguage()) {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return ""
  return new Intl.DateTimeFormat(language, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date)
}

export function formatBytes(bytes: number) {
  if (!bytes) return "0 B"
  const units = ["B", "KB", "MB", "GB"]
  let size = bytes
  let idx = 0
  while (size >= 1024 && idx < units.length - 1) {
    size /= 1024
    idx++
  }
  return `${new Intl.NumberFormat(getInitialLanguage(), { minimumFractionDigits: idx === 0 ? 0 : 1, maximumFractionDigits: idx === 0 ? 0 : 1 }).format(size)} ${units[idx]}`
}

/**
 * Normalize charset aliases to canonical names supported by the browser's TextDecoder.
 * Only contains aliases that differ from their canonical name — standard names like
 * "gb18030", "big5", "euc-kr" are passed through directly to TextDecoder.
 */
function normalizeCharset(charset: string): string {
  const c = charset.toLowerCase().trim()
  const aliases: Record<string, string> = {
    gb2312: "gbk",
    "x-gbk": "gbk",
    "euc-cn": "gbk",
    "hz-gb-2312": "gbk",
    "shift-jis": "shift_jis",
    sjis: "shift_jis",
    "windows-31j": "shift_jis",
    "ks_c_5601-1987": "euc-kr",
    ksc5601: "euc-kr",
    "windows-949": "euc-kr",
    "iso-8859-1": "windows-1252",
  }
  const mapped = aliases[c]
  if (mapped) return mapped
  // cpXXX / cpXXX windows code pages: cp936→windows-936, cp943→windows-943, etc.
  if (/^cp\d+$/.test(c)) return "windows-" + c.slice(2)
  return c
}

/**
 * Decode RFC 2047 encoded words in mail headers (e.g. =?UTF-8?B?5byA5ZSu?=).
 * Handles Base64 (B) and Quoted-Printable (Q) encoding.
 * Supports non-UTF-8 charsets (e.g. GBK, GB2312, Shift_JIS) via charset alias normalization.
 * Per RFC 2047 §6.2, linear whitespace between adjacent encoded words is stripped.
 * Returns the original string unchanged if no encoded words are found or on error.
 */
export function decodeMimeHeader(value: string): string {
  if (!value || !value.includes("=?")) return value
  // RFC 2047 §6.2: ignore whitespace between adjacent encoded words.
  const collapsed = value.replace(/(\?=)\s+(=\?)/g, "$1$2")
  return collapsed.replace(
    /=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g,
    (_match, charset, encoding, encoded) => {
      try {
        const lowerEncoding = String(encoding).toLowerCase()
        let decoded: string
        if (lowerEncoding === "b") {
          const sanitized = encoded.replace(/\s+/g, "")
          const padded = sanitized + "=".repeat((4 - (sanitized.length % 4)) % 4)
          decoded = atob(padded)
        } else {
          decoded = encoded
            .replace(/_/g, " ")
            .replace(/=([0-9a-fA-F]{2})/g, (_m: string, hex: string) =>
              String.fromCharCode(parseInt(hex, 16))
            )
        }
        const bytes = new Uint8Array(Array.from(decoded, (ch) => ch.charCodeAt(0)))
        const normalized = normalizeCharset(charset) || "utf-8"
        const decoder = new TextDecoder(normalized)
        return decoder.decode(bytes)
      } catch {
        return _match
      }
    }
  )
}

export interface LabelColorStyle {
  /** CSS background-color value (HSL string) */
  backgroundColor: string
  /** CSS color value for text — always high contrast against the background */
  color: string
}

/**
 * Generate a deterministic, high-contrast color pair for a label name.
 * Uses FNV-1a hash with position-dependent mixing → HSL mapping.
 * Text is always white (lightness 45 % guarantees dark-enough background).
 */
export function generateLabelColor(name: string): LabelColorStyle {
  // FNV-1a with 32-bit offset basis and prime
  let h = 0x811c9dc5
  for (let i = 0; i < name.length; i++) {
    h ^= name.charCodeAt(i) + i * 0x01000193 // position-dependent seed
    h = Math.imul(h, 0x01000193)
    h ^= h >>> 16
  }
  const hue = (((h >>> 0) % 360) + 360) % 360
  return { backgroundColor: `hsl(${hue}, 70%, 45%)`, color: "#ffffff" }
}
