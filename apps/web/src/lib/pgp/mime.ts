import type { PGPDecryptedAttachment } from "./types"

const encoder = new TextEncoder()
const decoder = new TextDecoder("utf-8", { fatal: false })

export function normalizeCRLF(input: string): string {
  return input.replace(/\r\n/g, "\n").replace(/\r/g, "\n").replace(/\n/g, "\r\n")
}

export function formatFingerprint(fp: string): string {
  const clean = fp.replace(/\s+/g, "").toUpperCase()
  return clean.replace(/(.{4})/g, "$1 ").trim()
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = ""
  const chunk = 0x8000
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk))
  }
  return btoa(binary)
}

export function base64ToBytes(b64: string): Uint8Array {
  const cleaned = b64.replace(/\s+/g, "")
  const binary = atob(cleaned)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

function wrapBase64(b64: string): string {
  const lines: string[] = []
  for (let i = 0; i < b64.length; i += 76) {
    lines.push(b64.slice(i, i + 76))
  }
  return lines.join("\r\n")
}

function encodeRFC2047(value: string): string {
  if (/^[\x20-\x7e]*$/.test(value)) return value
  const b64 = bytesToBase64(encoder.encode(value))
  return `=?UTF-8?B?${b64}?=`
}

function decodeRFC2047(value: string): string {
  return value.replace(
    /=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g,
    (match, charset: string, enc: string, text: string) => {
      try {
        const lowerCharset = charset.toLowerCase()
        const targetDecoder =
          lowerCharset === "utf-8" || lowerCharset === "us-ascii"
            ? decoder
            : new TextDecoder(lowerCharset, { fatal: false })
        if (enc.toUpperCase() === "B") {
          return targetDecoder.decode(base64ToBytes(text))
        }
        const bytes: number[] = []
        for (let i = 0; i < text.length; i++) {
          const ch = text[i]
          if (ch === "_") {
            bytes.push(0x20)
          } else if (ch === "=" && i + 2 < text.length) {
            const hex = text.slice(i + 1, i + 3)
            if (/^[0-9a-fA-F]{2}$/.test(hex)) {
              bytes.push(parseInt(hex, 16))
              i += 2
              continue
            }
            bytes.push(ch.charCodeAt(0))
          } else {
            bytes.push(ch.charCodeAt(0))
          }
        }
        return targetDecoder.decode(new Uint8Array(bytes))
      } catch {
        return match
      }
    }
  )
}

function escapeQuoted(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')
}

function makeBoundary(prefix: string): string {
  const buf = new Uint8Array(12)
  crypto.getRandomValues(buf)
  const hex = Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("")
  return `----=${prefix}_${hex}`
}

export function buildInnerMIME(params: {
  subject: string
  text: string
  html: string
  attachments: PGPDecryptedAttachment[]
  protectSubject: boolean
  publicKeyAttachment?: { armored: string; filename: string }
}): { contentType: string; rawBytes: Uint8Array } {
  const mixedBoundary = makeBoundary("pgp_mixed")
  const altBoundary = makeBoundary("pgp_alt")
  const parts: string[] = []
  const headerLines: string[] = []
  if (params.protectSubject) {
    headerLines.push(
      `Content-Type: multipart/mixed; boundary="${mixedBoundary}"; protected-headers="v1"`
    )
    headerLines.push(`Subject: ${encodeRFC2047(params.subject || "(no subject)")}`)
  } else {
    headerLines.push(`Content-Type: multipart/mixed; boundary="${mixedBoundary}"`)
  }

  const textPart = [
    `--${altBoundary}`,
    `Content-Type: text/plain; charset="utf-8"`,
    `Content-Transfer-Encoding: base64`,
    ``,
    wrapBase64(bytesToBase64(encoder.encode(params.text || ""))),
  ].join("\r\n")

  const htmlPart = [
    `--${altBoundary}`,
    `Content-Type: text/html; charset="utf-8"`,
    `Content-Transfer-Encoding: base64`,
    ``,
    wrapBase64(bytesToBase64(encoder.encode(params.html || ""))),
  ].join("\r\n")

  const altBlock = [
    `--${mixedBoundary}`,
    `Content-Type: multipart/alternative; boundary="${altBoundary}"`,
    ``,
    textPart,
    htmlPart,
    `--${altBoundary}--`,
  ].join("\r\n")
  parts.push(altBlock)

  for (const att of params.attachments) {
    const safeName = escapeQuoted(encodeRFC2047(att.filename || "attachment.bin"))
    const ctype = (att.contentType || "application/octet-stream").split(";")[0].trim()
    parts.push(
      [
        `--${mixedBoundary}`,
        `Content-Type: ${ctype}; name="${safeName}"`,
        `Content-Disposition: attachment; filename="${safeName}"`,
        `Content-Transfer-Encoding: base64`,
        ``,
        wrapBase64(bytesToBase64(att.data)),
      ].join("\r\n")
    )
  }

  if (params.publicKeyAttachment) {
    const keyBytes = encoder.encode(normalizeCRLF(params.publicKeyAttachment.armored))
    const keyName = escapeQuoted(params.publicKeyAttachment.filename || "publickey.asc")
    parts.push(
      [
        `--${mixedBoundary}`,
        `Content-Type: application/pgp-keys; name="${keyName}"`,
        `Content-Disposition: attachment; filename="${keyName}"`,
        `Content-Transfer-Encoding: base64`,
        ``,
        wrapBase64(bytesToBase64(keyBytes)),
      ].join("\r\n")
    )
  }

  const full = `${headerLines.join("\r\n")}\r\n\r\n${parts.join("\r\n")}\r\n--${mixedBoundary}--\r\n`
  return {
    contentType: headerLines[0].slice("Content-Type: ".length),
    rawBytes: encoder.encode(full),
  }
}

export function wrapPGPMIMEEncrypted(armoredMessage: string): {
  contentType: string
  rawBody: string
} {
  const boundary = makeBoundary("pgp_enc")
  const normalizedArmor = normalizeCRLF(armoredMessage.trim())
  const rawBody = [
    `--${boundary}`,
    `Content-Type: application/pgp-encrypted`,
    `Content-Description: PGP/MIME version identification`,
    ``,
    `Version: 1`,
    ``,
    `--${boundary}`,
    `Content-Type: application/octet-stream; name="encrypted.asc"`,
    `Content-Description: OpenPGP encrypted message`,
    `Content-Disposition: inline; filename="encrypted.asc"`,
    ``,
    normalizedArmor,
    `--${boundary}--`,
    ``,
  ].join("\r\n")
  return {
    contentType: `multipart/encrypted; protocol="application/pgp-encrypted"; boundary="${boundary}"`,
    rawBody,
  }
}

export function wrapPGPMIMESigned(
  innerRawBytes: Uint8Array,
  detachedSignatureArmored: string
): { contentType: string; rawBody: string } {
  const boundary = makeBoundary("pgp_sig")
  const innerStr = normalizeCRLF(decoder.decode(innerRawBytes)).replace(/\r\n$/, "")
  const sigArmor = normalizeCRLF(detachedSignatureArmored.trim())
  const rawBody = [
    `--${boundary}`,
    innerStr,
    `--${boundary}`,
    `Content-Type: application/pgp-signature; name="signature.asc"`,
    `Content-Description: OpenPGP digital signature`,
    `Content-Disposition: attachment; filename="signature.asc"`,
    ``,
    sigArmor,
    `--${boundary}--`,
    ``,
  ].join("\r\n")
  return {
    contentType: `multipart/signed; micalg=pgp-sha256; protocol="application/pgp-signature"; boundary="${boundary}"`,
    rawBody,
  }
}

export function buildAutocryptHeader(email: string, publicKeyArmored: string): string {
  const lines = publicKeyArmored.replace(/\r\n/g, "\n").split("\n")
  let inBody = false
  const bodyParts: string[] = []
  for (const line of lines) {
    const trimmed = line.trim()
    if (!inBody) {
      if (trimmed === "") inBody = true
      continue
    }
    if (!trimmed || trimmed.startsWith("=") || trimmed.startsWith("-----END")) break
    bodyParts.push(trimmed)
  }
  const keydata = bodyParts.join("")
  if (!keydata || keydata.length > 14_000) return ""
  return `addr=${email.trim().toLowerCase()}; prefer-encrypt=mutual; keydata=${keydata}`
}

export function parseAutocryptHeader(headerValue: string): {
  email: string
  keyDataBase64: string
} | null {
  if (!headerValue) return null
  const fields: Record<string, string> = {}
  for (const part of headerValue.split(";")) {
    const idx = part.indexOf("=")
    if (idx <= 0) continue
    const k = part.slice(0, idx).trim().toLowerCase()
    const v = part.slice(idx + 1).trim()
    fields[k] = k === "keydata" ? v.replace(/\s+/g, "") : v
  }
  if (!fields.addr || !fields.keydata) return null
  return { email: fields.addr.toLowerCase(), keyDataBase64: fields.keydata }
}

export function base64KeyDataToArmor(b64: string): string {
  const clean = b64.replace(/\s+/g, "")
  const wrapped = clean.match(/.{1,64}/g)?.join("\n") || clean
  return `-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n${wrapped}\n-----END PGP PUBLIC KEY BLOCK-----`
}

function parseMediaType(value: string): { mediaType: string; params: Record<string, string> } {
  const params: Record<string, string> = {}
  if (!value) return { mediaType: "text/plain", params }
  const segments: string[] = []
  let cur = ""
  let inQuote = false
  for (let i = 0; i < value.length; i++) {
    const ch = value[i]
    if (ch === "\\" && inQuote && i + 1 < value.length) {
      cur += value[i + 1]
      i++
      continue
    }
    if (ch === '"') {
      inQuote = !inQuote
      continue
    }
    if (ch === ";" && !inQuote) {
      segments.push(cur)
      cur = ""
      continue
    }
    cur += ch
  }
  segments.push(cur)
  const mediaType = (segments[0] || "text/plain").trim().toLowerCase()
  for (let i = 1; i < segments.length; i++) {
    const eq = segments[i].indexOf("=")
    if (eq <= 0) continue
    const k = segments[i].slice(0, eq).trim().toLowerCase()
    const v = segments[i].slice(eq + 1).trim()
    params[k] = v
  }
  return { mediaType, params }
}

function splitHeadersAndBody(raw: Uint8Array): {
  headers: Record<string, string[]>
  body: Uint8Array
} {
  let sepIndex = -1
  let sepLen = 0
  for (let i = 0; i < raw.length - 1; i++) {
    if (raw[i] === 0x0d && raw[i + 1] === 0x0a && raw[i + 2] === 0x0d && raw[i + 3] === 0x0a) {
      sepIndex = i
      sepLen = 4
      break
    }
    if (raw[i] === 0x0a && raw[i + 1] === 0x0a) {
      sepIndex = i
      sepLen = 2
      break
    }
  }
  if (sepIndex < 0) return { headers: {}, body: raw }
  const headerText = decoder.decode(raw.subarray(0, sepIndex))
  const body = raw.subarray(sepIndex + sepLen)
  const rawLines = headerText.replace(/\r\n/g, "\n").split("\n")
  const unfolded: string[] = []
  for (const line of rawLines) {
    if ((line.startsWith(" ") || line.startsWith("\t")) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += " " + line.trim()
    } else {
      unfolded.push(line)
    }
  }
  const headers: Record<string, string[]> = {}
  for (const line of unfolded) {
    const colon = line.indexOf(":")
    if (colon <= 0) continue
    const name = line.slice(0, colon).trim().toLowerCase()
    const val = line.slice(colon + 1).trim()
    if (!headers[name]) headers[name] = []
    headers[name].push(val)
  }
  return { headers, body }
}

function getHeader(headers: Record<string, string[]>, name: string): string {
  const list = headers[name.toLowerCase()]
  return list && list.length > 0 ? list[0] : ""
}

function decodeQuotedPrintable(bytes: Uint8Array): Uint8Array {
  const text = decoder.decode(bytes)
  const out: number[] = []
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (ch === "=") {
      if (text[i + 1] === "\r" && text[i + 2] === "\n") {
        i += 2
        continue
      }
      if (text[i + 1] === "\n") {
        i += 1
        continue
      }
      const hex = text.slice(i + 1, i + 3)
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        out.push(parseInt(hex, 16))
        i += 2
        continue
      }
    }
    out.push(ch.charCodeAt(0) & 0xff)
  }
  return new Uint8Array(out)
}

function decodeTransferEncoding(body: Uint8Array, encoding: string): Uint8Array {
  const enc = encoding.trim().toLowerCase()
  if (enc === "base64") {
    try {
      return base64ToBytes(decoder.decode(body))
    } catch {
      return body
    }
  }
  if (enc === "quoted-printable") {
    return decodeQuotedPrintable(body)
  }
  return body
}

function decodeTextWithCharset(bytes: Uint8Array, charset?: string): string {
  const cs = (charset || "utf-8").trim().toLowerCase()
  if (!cs || cs === "utf-8" || cs === "us-ascii") return decoder.decode(bytes)
  try {
    return new TextDecoder(cs, { fatal: false }).decode(bytes)
  } catch {
    return decoder.decode(bytes)
  }
}

function splitMultipartBytes(body: Uint8Array, boundary: string): Uint8Array[] {
  const marker = `--${boundary}`
  const parts: Uint8Array[] = []
  const latinParts: string[] = []
  const chunk = 0x8000
  for (let i = 0; i < body.length; i += chunk) {
    latinParts.push(String.fromCharCode(...body.subarray(i, i + chunk)))
  }
  const latinText = latinParts.join("")
  const binIndexes: number[] = []
  let p = 0
  while (p < latinText.length) {
    const idx = latinText.indexOf(marker, p)
    if (idx < 0) break
    const atLineStart = idx === 0 || latinText[idx - 1] === "\n"
    if (atLineStart) {
      const after = latinText.slice(idx + marker.length, idx + marker.length + 2)
      if (after === "--") {
        binIndexes.push(idx)
        break
      }
      if (after.startsWith("\r\n") || after.startsWith("\n")) {
        binIndexes.push(idx)
      }
    }
    p = idx + marker.length
  }
  for (let i = 0; i < binIndexes.length - 1; i++) {
    let start = binIndexes[i] + marker.length
    if (body[start] === 0x0d && body[start + 1] === 0x0a) start += 2
    else if (body[start] === 0x0a) start += 1
    let end = binIndexes[i + 1]
    if (end >= 2 && body[end - 2] === 0x0d && body[end - 1] === 0x0a) end -= 2
    else if (end >= 1 && body[end - 1] === 0x0a) end -= 1
    if (end >= start) parts.push(body.subarray(start, end))
  }
  return parts
}

export type ParsedRawMIME = {
  headers: Record<string, string[]>
  mediaType: string
  params: Record<string, string>
  protectedSubject?: string
  bodyText: string
  bodyHtml: string
  attachments: PGPDecryptedAttachment[]
  pgpKeyAttachments: string[]
  encryptedArmor?: string
  signedPartBytes?: Uint8Array
  detachedSignatureArmor?: string
  autocryptHeader?: string
}

export function parseRawMIME(rawBytes: Uint8Array): ParsedRawMIME {
  const { headers, body } = splitHeadersAndBody(rawBytes)
  const { mediaType, params } = parseMediaType(getHeader(headers, "content-type"))
  const result: ParsedRawMIME = {
    headers,
    mediaType,
    params,
    bodyText: "",
    bodyHtml: "",
    attachments: [],
    pgpKeyAttachments: [],
    autocryptHeader: getHeader(headers, "autocrypt") || undefined,
  }

  const protectedHdr = params["protected-headers"]
  const subjectHdr = getHeader(headers, "subject")
  if (protectedHdr === "v1" && subjectHdr) {
    result.protectedSubject = decodeRFC2047(subjectHdr)
  }

  if (
    mediaType === "multipart/encrypted" &&
    params.protocol?.toLowerCase() === "application/pgp-encrypted" &&
    params.boundary
  ) {
    const parts = splitMultipartBytes(body, params.boundary)
    for (const part of parts) {
      const p = splitHeadersAndBody(part)
      const pt = parseMediaType(getHeader(p.headers, "content-type")).mediaType
      if (pt === "application/octet-stream" || pt === "text/plain") {
        const decoded = decoder.decode(
          decodeTransferEncoding(p.body, getHeader(p.headers, "content-transfer-encoding"))
        )
        if (decoded.includes("-----BEGIN PGP MESSAGE-----")) {
          result.encryptedArmor = decoded.trim()
          break
        }
      }
    }
    return result
  }

  if (
    mediaType === "multipart/signed" &&
    params.protocol?.toLowerCase() === "application/pgp-signature" &&
    params.boundary
  ) {
    const parts = splitMultipartBytes(body, params.boundary)
    if (parts.length >= 2) {
      result.signedPartBytes = parts[0]
      const sigPart = splitHeadersAndBody(parts[1])
      const sigText = decoder.decode(
        decodeTransferEncoding(
          sigPart.body,
          getHeader(sigPart.headers, "content-transfer-encoding")
        )
      )
      if (sigText.includes("-----BEGIN PGP SIGNATURE-----")) {
        result.detachedSignatureArmor = sigText.trim()
      }
      const inner = parseRawMIME(parts[0])
      result.bodyText = inner.bodyText
      result.bodyHtml = inner.bodyHtml
      result.attachments = inner.attachments
      result.pgpKeyAttachments = inner.pgpKeyAttachments
      if (inner.protectedSubject) result.protectedSubject = inner.protectedSubject
      return result
    }
  }

  const collectPart = (partBytes: Uint8Array) => {
    const parsed = parseRawMIME(partBytes)
    if (parsed.protectedSubject && !result.protectedSubject) {
      result.protectedSubject = parsed.protectedSubject
    }
    if (!result.bodyText && parsed.bodyText) result.bodyText = parsed.bodyText
    if (!result.bodyHtml && parsed.bodyHtml) result.bodyHtml = parsed.bodyHtml
    result.attachments.push(...parsed.attachments)
    result.pgpKeyAttachments.push(...parsed.pgpKeyAttachments)
  }

  if (mediaType.startsWith("multipart/") && params.boundary) {
    for (const part of splitMultipartBytes(body, params.boundary)) {
      collectPart(part)
    }
    return result
  }

  const decoded = decodeTransferEncoding(body, getHeader(headers, "content-transfer-encoding"))
  const disp = parseMediaType(getHeader(headers, "content-disposition"))
  const filenameRaw = disp.params.filename || params.name || ""
  const filename = filenameRaw ? decodeRFC2047(filenameRaw) : ""

  if (mediaType === "application/pgp-keys") {
    const armored = decoder.decode(decoded).trim()
    if (armored.includes("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
      result.pgpKeyAttachments.push(armored)
    }
    return result
  }

  if (filename || !mediaType.startsWith("text/")) {
    if (decoded.length > 0 || filename) {
      result.attachments.push({
        filename: filename || "attachment.bin",
        contentType: mediaType,
        data: decoded,
        sizeBytes: decoded.length,
      })
    }
    return result
  }

  const text = decodeTextWithCharset(decoded, params.charset)
  if (mediaType === "text/html") {
    result.bodyHtml = text
  } else {
    result.bodyText = text
  }
  return result
}
