import {
  base64KeyDataToArmor,
  buildAutocryptHeader,
  buildInnerMIME,
  parseAutocryptHeader,
  parseRawMIME,
  wrapPGPMIMEEncrypted,
  wrapPGPMIMESigned,
} from "./mime"
import { getAutoLockMinutes } from "./vault"
import type {
  PGPComposeMode,
  PGPDecryptedAttachment,
  PGPDecryptResult,
  PGPDiscoveredPublicKey,
  PGPGeneratedKeyPair,
  PGPKeyAlgorithm,
  PGPKeyKDF,
  PGPKeyMetadata,
  PGPLookupEntry,
  PGPReencryptKeyResult,
  PGPSignatureStatus,
  PGPWorkerResponse,
} from "./types"

type PendingCall = {
  resolve: (value: unknown) => void
  reject: (err: Error) => void
  timer: number
}

let workerInstance: Worker | null = null
let nextCallId = 1
const pendingCalls = new Map<number, PendingCall>()
let unlockedFingerprints = new Set<string>()
let autoLockTimer: number | null = null
const listeners = new Set<() => void>()
const workerErrorListeners = new Set<(message: string) => void>()

function emitChange() {
  for (const listener of listeners) listener()
}

function emitWorkerError(message: string) {
  for (const listener of workerErrorListeners) listener(message)
}

export function subscribePGPUnlocked(listener: () => void): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

export function subscribePGPWorkerError(listener: (message: string) => void): () => void {
  workerErrorListeners.add(listener)
  return () => workerErrorListeners.delete(listener)
}

export function getUnlockedFingerprints(): string[] {
  return Array.from(unlockedFingerprints)
}

export function isFingerprintUnlocked(fp?: string): boolean {
  if (!fp) return false
  return unlockedFingerprints.has(fp.toUpperCase())
}

function resetAutoLockTimer() {
  if (autoLockTimer !== null) {
    window.clearTimeout(autoLockTimer)
    autoLockTimer = null
  }
  if (unlockedFingerprints.size === 0) return
  const minutes = getAutoLockMinutes()
  if (minutes > 0) {
    autoLockTimer = window.setTimeout(() => {
      void lockAllPGPKeys()
    }, minutes * 60_000)
  }
}

function getWorker(): Worker {
  if (!workerInstance) {
    workerInstance = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" })
    workerInstance.onmessage = (event: MessageEvent<PGPWorkerResponse>) => {
      const msg = event.data
      const pending = pendingCalls.get(msg.id)
      if (!pending) return
      window.clearTimeout(pending.timer)
      pendingCalls.delete(msg.id)
      if (msg.ok) {
        pending.resolve(msg.result)
      } else {
        const err = new Error(msg.error)
        if (msg.code) (err as Error & { code?: string }).code = msg.code
        pending.reject(err)
      }
    }
    workerInstance.onerror = (event) => {
      const err = new Error(event.message || "PGP worker error")
      if (autoLockTimer !== null) {
        window.clearTimeout(autoLockTimer)
        autoLockTimer = null
      }
      if (workerInstance) {
        workerInstance.terminate()
        workerInstance = null
      }
      for (const [, p] of pendingCalls) {
        window.clearTimeout(p.timer)
        p.reject(err)
      }
      pendingCalls.clear()
      if (unlockedFingerprints.size > 0) {
        unlockedFingerprints = new Set()
        emitChange()
      }
      emitWorkerError(err.message)
    }
  }
  return workerInstance
}

function callWorker<T>(type: string, payload?: unknown, timeoutMs = 45_000): Promise<T> {
  const id = nextCallId++
  const worker = getWorker()
  return new Promise<T>((resolve, reject) => {
    const timer = window.setTimeout(() => {
      pendingCalls.delete(id)
      reject(new Error("PGP operation timed out"))
    }, timeoutMs)
    pendingCalls.set(id, { resolve: resolve as (v: unknown) => void, reject, timer })
    worker.postMessage(payload !== undefined ? { id, type, payload } : { id, type })
  })
}

export function evaluatePassphraseStrength(passphrase: string): number {
  let score = 0
  if (passphrase.length >= 8) score++
  if (passphrase.length >= 12) score++
  if (/[a-z]/.test(passphrase) && /[A-Z]/.test(passphrase)) score++
  if (/\d/.test(passphrase) && /[^A-Za-z0-9]/.test(passphrase)) score++
  return Math.min(score, 4)
}

export async function generatePGPKeyPair(params: {
  name: string
  email: string
  passphrase: string
  algorithm: PGPKeyAlgorithm
  expiryDays: number
  kdf?: PGPKeyKDF
}): Promise<PGPGeneratedKeyPair> {
  const timeoutMs = params.algorithm === "rsa_4096" ? 120_000 : 60_000
  return callWorker<PGPGeneratedKeyPair>(
    "generateKey",
    {
      name: params.name,
      email: params.email,
      passphrase: params.passphrase,
      algorithm: params.algorithm,
      expirySeconds: params.expiryDays > 0 ? params.expiryDays * 86_400 : 0,
      kdf: params.kdf || "argon2",
    },
    timeoutMs
  )
}

export async function reencryptPGPPrivateKey(params: {
  armoredPrivateKey: string
  currentPassphrase: string
  newPassphrase: string
  kdf?: PGPKeyKDF
}): Promise<PGPReencryptKeyResult> {
  return callWorker<PGPReencryptKeyResult>(
    "reencryptKey",
    {
      armoredPrivateKey: params.armoredPrivateKey,
      currentPassphrase: params.currentPassphrase,
      newPassphrase: params.newPassphrase,
      kdf: params.kdf || "argon2",
    },
    60_000
  )
}

export async function inspectPGPKey(armoredKey: string): Promise<PGPKeyMetadata> {
  return callWorker<PGPKeyMetadata>("inspectKey", { armoredKey })
}

export async function inspectPGPPublicKeyBundle(input: {
  armoredKeys?: string
  keyDataBase64?: string
}): Promise<Array<PGPKeyMetadata & { armored: string }>> {
  return callWorker<Array<PGPKeyMetadata & { armored: string }>>("inspectKeys", input)
}

export async function unlockPGPPrivateKey(
  armoredPrivateKey: string,
  passphrase: string
): Promise<{ fingerprint: string; keyId: string }> {
  const result = await callWorker<{ fingerprint: string; keyId: string }>("unlockKey", {
    armoredPrivateKey,
    passphrase,
  })
  unlockedFingerprints = new Set([...unlockedFingerprints, result.fingerprint.toUpperCase()])
  resetAutoLockTimer()
  emitChange()
  return result
}

export async function lockPGPKey(fingerprint: string): Promise<void> {
  const fp = fingerprint.toUpperCase()
  if (workerInstance) {
    await callWorker("lockKey", { fingerprint: fp }).catch(() => undefined)
  }
  const next = new Set(unlockedFingerprints)
  next.delete(fp)
  unlockedFingerprints = next
  resetAutoLockTimer()
  emitChange()
}

export async function lockAllPGPKeys(): Promise<void> {
  if (autoLockTimer !== null) {
    window.clearTimeout(autoLockTimer)
    autoLockTimer = null
  }
  if (workerInstance) {
    workerInstance.terminate()
    workerInstance = null
  }
  for (const [, p] of pendingCalls) {
    window.clearTimeout(p.timer)
    p.reject(new Error("PGP locked"))
  }
  pendingCalls.clear()
  if (unlockedFingerprints.size > 0) {
    unlockedFingerprints = new Set()
    emitChange()
  }
}

export async function revokePGPPublicKey(params: {
  publicKeyArmored: string
  revocationCertificate?: string
  privateKeyFingerprint?: string
}): Promise<{ publicKeyArmored: string }> {
  const res = await callWorker<{ publicKeyArmored: string }>("revokeKey", params)
  if (params.privateKeyFingerprint) {
    const next = new Set(unlockedFingerprints)
    next.delete(params.privateKeyFingerprint.toUpperCase())
    unlockedFingerprints = next
    resetAutoLockTimer()
    emitChange()
  }
  return res
}

function refineSignatureTrust(
  rawStatus: PGPSignatureStatus,
  signerFingerprint: string | undefined,
  keys: PGPLookupEntry[]
): PGPSignatureStatus {
  if (rawStatus !== "valid_verified" || !signerFingerprint) return rawStatus
  const matched = keys.find((k) => k.fingerprint.toUpperCase() === signerFingerprint.toUpperCase())
  if (matched && matched.trustStatus === "verified") return "valid_verified"
  return "valid_unverified"
}

export async function encryptOutgoingMail(params: {
  mode: Exclude<PGPComposeMode, "none">
  subject: string
  text: string
  html: string
  attachments: PGPDecryptedAttachment[]
  protectSubject: boolean
  sign: boolean
  attachPublicKey: boolean
  hideKeyIds: boolean
  senderEmail: string
  senderPublicKeyArmored?: string
  senderFingerprint?: string
  recipientPublicKeys: string[]
}): Promise<{
  pgpMode: Exclude<PGPComposeMode, "none">
  pgpContentType: string
  rawPgpBody: string
  outerSubject: string
  autocrypt?: string
}> {
  const autocrypt = params.senderPublicKeyArmored
    ? buildAutocryptHeader(params.senderEmail, params.senderPublicKeyArmored) || undefined
    : undefined

  if (params.mode === "inline_encrypted") {
    const armored = await callWorker<string>("encryptText", {
      text: params.text || "",
      recipientPublicKeys: params.recipientPublicKeys,
      senderFingerprint: params.senderFingerprint,
      sign: params.sign,
      hideKeyIds: params.hideKeyIds,
    })
    resetAutoLockTimer()
    return {
      pgpMode: "inline_encrypted",
      pgpContentType: 'text/plain; charset="utf-8"',
      rawPgpBody: armored.replace(/\r?\n/g, "\r\n"),
      outerSubject: params.protectSubject ? "..." : params.subject,
      autocrypt,
    }
  }

  if (params.mode === "inline_signed") {
    if (!params.senderFingerprint) throw new Error("KEY_LOCKED")
    const signed = await callWorker<string>("signCleartext", {
      text: params.text || "",
      senderFingerprint: params.senderFingerprint,
    })
    resetAutoLockTimer()
    return {
      pgpMode: "inline_signed",
      pgpContentType: 'text/plain; charset="utf-8"',
      rawPgpBody: signed.replace(/\r?\n/g, "\r\n"),
      outerSubject: params.subject,
      autocrypt,
    }
  }

  const inner = buildInnerMIME({
    subject: params.subject,
    text: params.text,
    html: params.html,
    attachments: params.attachments,
    protectSubject: params.mode === "mime_encrypted" && params.protectSubject,
    publicKeyAttachment:
      params.attachPublicKey && params.senderPublicKeyArmored
        ? {
            armored: params.senderPublicKeyArmored,
            filename: `publickey-${params.senderEmail.replace(/[^a-zA-Z0-9._@-]/g, "_")}.asc`,
          }
        : undefined,
  })

  if (params.mode === "mime_encrypted") {
    const armored = await callWorker<string>("encrypt", {
      data: inner.rawBytes,
      recipientPublicKeys: params.recipientPublicKeys,
      senderFingerprint: params.senderFingerprint,
      sign: params.sign,
      hideKeyIds: params.hideKeyIds,
    })
    const wrapped = wrapPGPMIMEEncrypted(armored)
    resetAutoLockTimer()
    return {
      pgpMode: "mime_encrypted",
      pgpContentType: wrapped.contentType,
      rawPgpBody: wrapped.rawBody,
      outerSubject: params.protectSubject ? "..." : params.subject,
      autocrypt,
    }
  }

  if (!params.senderFingerprint) throw new Error("KEY_LOCKED")
  const detachedSig = await callWorker<string>("signDetached", {
    data: inner.rawBytes,
    senderFingerprint: params.senderFingerprint,
  })
  const wrapped = wrapPGPMIMESigned(inner.rawBytes, detachedSig)
  resetAutoLockTimer()
  return {
    pgpMode: "mime_signed",
    pgpContentType: wrapped.contentType,
    rawPgpBody: wrapped.rawBody,
    outerSubject: params.subject,
    autocrypt,
  }
}

async function discoverKeys(
  armoredKeys: string[],
  autocryptHeader: string | undefined
): Promise<PGPDiscoveredPublicKey[]> {
  const out: PGPDiscoveredPublicKey[] = []
  const seen = new Set<string>()
  for (const armored of armoredKeys) {
    try {
      const meta = await inspectPGPKey(armored)
      if (!seen.has(meta.fingerprint)) {
        seen.add(meta.fingerprint)
        out.push({
          armored,
          fingerprint: meta.fingerprint,
          keyId: meta.keyId,
          emails: meta.emails,
          algorithm: meta.algorithm,
          source: "attachment",
        })
      }
    } catch {
      // ignore invalid key attachment
    }
  }
  if (autocryptHeader) {
    const parsed = parseAutocryptHeader(autocryptHeader)
    if (parsed) {
      const armored = base64KeyDataToArmor(parsed.keyDataBase64)
      try {
        const meta = await inspectPGPKey(armored)
        if (!seen.has(meta.fingerprint)) {
          seen.add(meta.fingerprint)
          out.push({
            armored,
            fingerprint: meta.fingerprint,
            keyId: meta.keyId,
            emails: meta.emails.length > 0 ? meta.emails : [parsed.email],
            algorithm: meta.algorithm,
            source: "autocrypt",
          })
        }
      } catch {
        // ignore invalid autocrypt key
      }
    }
  }
  return out
}

export async function decryptIncomingRawMail(
  rawBytes: Uint8Array,
  verificationEntries: PGPLookupEntry[],
  senderEmail?: string
): Promise<PGPDecryptResult> {
  const parsed = parseRawMIME(rawBytes)
  const verificationKeys = verificationEntries.map((k) => k.publicKeyArmored)

  // 1. RFC 3156 PGP/MIME encrypted
  if (parsed.encryptedArmor) {
    if (unlockedFingerprints.size === 0) {
      return {
        isEncrypted: true,
        isSigned: false,
        bodyText: "",
        bodyHtml: "",
        attachments: [],
        signatureStatus: "none",
        autocryptHeader: parsed.autocryptHeader,
        discoveredKeys: await discoverKeys([], parsed.autocryptHeader),
        error: "locked",
      }
    }
    try {
      const dec = await callWorker<{
        data: Uint8Array
        decryptedByKeyId?: string
        decryptedByFingerprint?: string
        signatureStatus: PGPSignatureStatus
        signerKeyId?: string
        signerFingerprint?: string
      }>("decrypt", {
        armoredMessage: parsed.encryptedArmor,
        verificationKeys,
      })
      resetAutoLockTimer()
      const inner = parseRawMIME(dec.data)
      const isSigned = dec.signatureStatus !== "none"
      const refined = refineSignatureTrust(
        dec.signatureStatus,
        dec.signerFingerprint,
        verificationEntries
      )
      const discoveredKeys = await discoverKeys(
        inner.pgpKeyAttachments,
        parsed.autocryptHeader || inner.autocryptHeader
      )
      return {
        isEncrypted: true,
        isSigned,
        decryptedByKeyId: dec.decryptedByKeyId,
        decryptedByFingerprint: dec.decryptedByFingerprint,
        subject: inner.protectedSubject,
        bodyText: inner.bodyText,
        bodyHtml: inner.bodyHtml,
        attachments: inner.attachments,
        signatureStatus: refined,
        signerKeyId: dec.signerKeyId,
        signerFingerprint: dec.signerFingerprint,
        signerEmail: senderEmail,
        autocryptHeader: parsed.autocryptHeader,
        discoveredKeys,
      }
    } catch (err) {
      const code = (err as Error & { code?: string })?.code
      return {
        isEncrypted: true,
        isSigned: false,
        bodyText: "",
        bodyHtml: "",
        attachments: [],
        signatureStatus: "none",
        autocryptHeader: parsed.autocryptHeader,
        discoveredKeys: await discoverKeys([], parsed.autocryptHeader),
        error: code === "KEY_LOCKED" ? "locked" : "wrong_key",
      }
    }
  }

  // 2. RFC 3156 PGP/MIME signed
  if (parsed.signedPartBytes && parsed.detachedSignatureArmor) {
    const ver = await callWorker<{
      signatureStatus: PGPSignatureStatus
      signerKeyId?: string
      signerFingerprint?: string
    }>("verifyDetached", {
      data: parsed.signedPartBytes,
      armoredSignature: parsed.detachedSignatureArmor,
      verificationKeys,
    })
    const refined = refineSignatureTrust(
      ver.signatureStatus,
      ver.signerFingerprint,
      verificationEntries
    )
    const discoveredKeys = await discoverKeys(parsed.pgpKeyAttachments, parsed.autocryptHeader)
    return {
      isEncrypted: false,
      isSigned: true,
      subject: parsed.protectedSubject,
      bodyText: parsed.bodyText,
      bodyHtml: parsed.bodyHtml,
      attachments: parsed.attachments,
      signatureStatus: refined,
      signerKeyId: ver.signerKeyId,
      signerFingerprint: ver.signerFingerprint,
      signerEmail: senderEmail,
      autocryptHeader: parsed.autocryptHeader,
      discoveredKeys,
    }
  }

  // 3. Inline PGP encrypted
  if (
    parsed.bodyText.includes("-----BEGIN PGP MESSAGE-----") &&
    parsed.bodyText.includes("-----END PGP MESSAGE-----")
  ) {
    const match = parsed.bodyText.match(
      /-----BEGIN PGP MESSAGE-----[\s\S]+?-----END PGP MESSAGE-----/
    )
    if (match) {
      if (unlockedFingerprints.size === 0) {
        return {
          isEncrypted: true,
          isSigned: false,
          bodyText: "",
          bodyHtml: "",
          attachments: parsed.attachments,
          signatureStatus: "none",
          autocryptHeader: parsed.autocryptHeader,
          discoveredKeys: await discoverKeys(parsed.pgpKeyAttachments, parsed.autocryptHeader),
          error: "locked",
        }
      }
      try {
        const dec = await callWorker<{
          data: Uint8Array
          decryptedByKeyId?: string
          decryptedByFingerprint?: string
          signatureStatus: PGPSignatureStatus
          signerKeyId?: string
          signerFingerprint?: string
        }>("decrypt", {
          armoredMessage: match[0],
          verificationKeys,
        })
        resetAutoLockTimer()
        const text = new TextDecoder().decode(dec.data)
        const refined = refineSignatureTrust(
          dec.signatureStatus,
          dec.signerFingerprint,
          verificationEntries
        )
        return {
          isEncrypted: true,
          isSigned: dec.signatureStatus !== "none",
          decryptedByKeyId: dec.decryptedByKeyId,
          decryptedByFingerprint: dec.decryptedByFingerprint,
          bodyText: text,
          bodyHtml: "",
          attachments: parsed.attachments,
          signatureStatus: refined,
          signerKeyId: dec.signerKeyId,
          signerFingerprint: dec.signerFingerprint,
          signerEmail: senderEmail,
          autocryptHeader: parsed.autocryptHeader,
          discoveredKeys: await discoverKeys(parsed.pgpKeyAttachments, parsed.autocryptHeader),
        }
      } catch {
        return {
          isEncrypted: true,
          isSigned: false,
          bodyText: "",
          bodyHtml: "",
          attachments: parsed.attachments,
          signatureStatus: "none",
          autocryptHeader: parsed.autocryptHeader,
          discoveredKeys: await discoverKeys(parsed.pgpKeyAttachments, parsed.autocryptHeader),
          error: "wrong_key",
        }
      }
    }
  }

  // 4. Inline PGP signed
  if (
    parsed.bodyText.includes("-----BEGIN PGP SIGNED MESSAGE-----") &&
    parsed.bodyText.includes("-----END PGP SIGNATURE-----")
  ) {
    const match = parsed.bodyText.match(
      /-----BEGIN PGP SIGNED MESSAGE-----[\s\S]+?-----END PGP SIGNATURE-----/
    )
    if (match) {
      const ver = await callWorker<{
        text: string
        signatureStatus: PGPSignatureStatus
        signerKeyId?: string
        signerFingerprint?: string
      }>("verifyCleartext", {
        cleartextMessage: match[0],
        verificationKeys,
      })
      const refined = refineSignatureTrust(
        ver.signatureStatus,
        ver.signerFingerprint,
        verificationEntries
      )
      return {
        isEncrypted: false,
        isSigned: true,
        bodyText: ver.text,
        bodyHtml: "",
        attachments: parsed.attachments,
        signatureStatus: refined,
        signerKeyId: ver.signerKeyId,
        signerFingerprint: ver.signerFingerprint,
        signerEmail: senderEmail,
        autocryptHeader: parsed.autocryptHeader,
        discoveredKeys: await discoverKeys(parsed.pgpKeyAttachments, parsed.autocryptHeader),
      }
    }
  }

  return {
    isEncrypted: false,
    isSigned: false,
    bodyText: parsed.bodyText,
    bodyHtml: parsed.bodyHtml,
    attachments: parsed.attachments,
    signatureStatus: "none",
    autocryptHeader: parsed.autocryptHeader,
    discoveredKeys: await discoverKeys(parsed.pgpKeyAttachments, parsed.autocryptHeader),
  }
}
