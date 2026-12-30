import * as openpgp from "openpgp"
import type { PGPKeyKDF, PGPKeyMetadata, PGPWorkerRequest, PGPWorkerResponse } from "./types"

const unlockedPrivateKeys = new Map<string, openpgp.PrivateKey>()

const MAX_DECRYPT_BYTES = 25 * 1024 * 1024

function buildS2KConfig(kdf: PGPKeyKDF = "argon2"): openpgp.PartialConfig {
  if (kdf === "iterated_compat") {
    return {
      aeadProtect: false,
      s2kType: openpgp.enums.s2k.iterated,
      s2kIterationCountByte: 255,
    }
  }
  return {
    aeadProtect: true,
    s2kType: openpgp.enums.s2k.argon2,
    s2kArgon2Params: {
      passes: 3,
      parallelism: 4,
      memoryExponent: 16,
    },
  }
}

function base64ToUint8Array(b64: string): Uint8Array {
  const cleaned = b64.replace(/\s+/g, "")
  const binary = atob(cleaned)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

type KeyS2KInfo = Pick<PGPKeyMetadata, "s2kType" | "s2kMemoryMiB" | "s2kIterationByte">

function inspectKeyS2K(key: openpgp.Key): KeyS2KInfo {
  if (!key.isPrivate()) return {}
  const priv = key as openpgp.PrivateKey
  if (priv.isDecrypted()) return { s2kType: "none" }
  const pkt = priv.keyPacket as unknown as {
    s2k?: { type?: string; memoryExponent?: number; c?: number }
  }
  const s2k = pkt?.s2k
  if (s2k?.type === "argon2") {
    const exp = typeof s2k.memoryExponent === "number" ? s2k.memoryExponent : 16
    return { s2kType: "argon2", s2kMemoryMiB: Math.max(1, Math.round(2 ** (exp - 10))) }
  }
  if (s2k?.type === "iterated") {
    return { s2kType: "iterated", s2kIterationByte: s2k.c }
  }
  return { s2kType: "unknown" }
}

function formatAlgo(key: openpgp.Key): string {
  const info = key.getAlgorithmInfo()
  if (info.curve) return `${info.algorithm}_${info.curve}`
  if (info.bits) return `${info.algorithm}_${info.bits}`
  return info.algorithm
}

function parseEmailFromUserID(uid: string): string {
  const match = uid.match(/<([^>]+)>/)
  if (match && match[1]) return match[1].trim().toLowerCase()
  if (uid.includes("@")) return uid.trim().toLowerCase()
  return ""
}

function parseNameFromUserID(uid: string): string {
  const match = uid.match(/^(.*?)\s*<[^>]+>/)
  return match && match[1] ? match[1].trim() : ""
}

async function readMetadata(key: openpgp.Key): Promise<PGPKeyMetadata> {
  const fp = key.getFingerprint().toUpperCase()
  const keyId = key.getKeyID().toHex().toUpperCase()
  const userIDs = key.getUserIDs()
  const emails = userIDs.map(parseEmailFromUserID).filter(Boolean)
  const name = userIDs.length > 0 ? parseNameFromUserID(userIDs[0]) : ""
  const exp = await key.getExpirationTime()
  const expiresAt = exp instanceof Date && Number.isFinite(exp.getTime()) ? exp.toISOString() : null
  const isPrivate = key.isPrivate()
  const isEncryptedPrivate = isPrivate ? !key.isDecrypted() : false
  let isRevoked = false
  try {
    isRevoked = await key.isRevoked()
  } catch {
    isRevoked = false
  }
  return {
    fingerprint: fp,
    keyId,
    algorithm: formatAlgo(key),
    emails: Array.from(new Set(emails)),
    name,
    expiresAt,
    isPrivate,
    isEncryptedPrivate,
    isRevoked,
    ...inspectKeyS2K(key),
  }
}

async function verifySignatureResults(
  signatures: Array<{ keyID: openpgp.KeyID; verified: Promise<true> }>,
  verificationKeys: openpgp.PublicKey[]
): Promise<{
  signatureStatus: "none" | "valid_verified" | "valid_unverified" | "invalid" | "unknown_key"
  signerKeyId?: string
  signerFingerprint?: string
}> {
  if (!signatures || signatures.length === 0) {
    return { signatureStatus: "none" }
  }
  const first = signatures[0]
  const signerKeyId = first.keyID.toHex().toUpperCase()
  const matchedKey = verificationKeys.find((k) =>
    k.getKeyIDs().some((id) => id.equals(first.keyID))
  )
  const signerFingerprint = matchedKey?.getFingerprint().toUpperCase()
  if (!matchedKey) {
    return { signatureStatus: "unknown_key", signerKeyId }
  }
  try {
    await first.verified
    return {
      signatureStatus: "valid_verified",
      signerKeyId,
      signerFingerprint,
    }
  } catch {
    return {
      signatureStatus: "invalid",
      signerKeyId,
      signerFingerprint,
    }
  }
}

async function handleRequest(req: PGPWorkerRequest): Promise<unknown> {
  switch (req.type) {
    case "generateKey": {
      const { name, email, passphrase, algorithm, expirySeconds, kdf } = req.payload
      if (!passphrase || passphrase.length < 8) {
        throw new Error("passphrase must be at least 8 characters")
      }
      const config = buildS2KConfig(kdf)
      const keyOptions =
        algorithm === "rsa_4096"
          ? {
              type: "rsa" as const,
              rsaBits: 4096,
              userIDs: [{ name: name || email, email }],
              passphrase,
              keyExpirationTime: expirySeconds > 0 ? expirySeconds : 0,
              format: "armored" as const,
              config,
            }
          : {
              type: "ecc" as const,
              curve: "curve25519Legacy" as const,
              userIDs: [{ name: name || email, email }],
              passphrase,
              keyExpirationTime: expirySeconds > 0 ? expirySeconds : 0,
              format: "armored" as const,
              config,
            }
      const generated = await openpgp.generateKey(keyOptions)
      const parsedPub = await openpgp.readKey({ armoredKey: generated.publicKey })
      const meta = await readMetadata(parsedPub)
      return {
        publicKeyArmored: generated.publicKey,
        encryptedPrivateKeyArmored: generated.privateKey,
        revocationCertificate: generated.revocationCertificate,
        fingerprint: meta.fingerprint,
        keyId: meta.keyId,
        algorithm: algorithm === "rsa_4096" ? "rsa_4096" : "ecc_curve25519",
        expiresAt: meta.expiresAt,
      }
    }

    case "reencryptKey": {
      const { armoredPrivateKey, currentPassphrase, newPassphrase, kdf } = req.payload
      if (!newPassphrase || newPassphrase.length < 8) {
        throw new Error("passphrase must be at least 8 characters")
      }
      const priv = await openpgp.readPrivateKey({ armoredKey: armoredPrivateKey })
      const decrypted = priv.isDecrypted()
        ? priv
        : await openpgp.decryptKey({ privateKey: priv, passphrase: currentPassphrase })
      const reencrypted = await openpgp.encryptKey({
        privateKey: decrypted,
        passphrase: newPassphrase,
        config: buildS2KConfig(kdf),
      })
      const fp = decrypted.getFingerprint().toUpperCase()
      if (unlockedPrivateKeys.has(fp)) {
        unlockedPrivateKeys.set(fp, decrypted)
      }
      return {
        encryptedPrivateKeyArmored: reencrypted.armor(),
        s2kType: kdf === "iterated_compat" ? "iterated" : "argon2",
        s2kMemoryMiB: kdf === "iterated_compat" ? undefined : 64,
      }
    }

    case "inspectKey": {
      const armored = req.payload.armoredKey.trim()
      if (armored.includes("BEGIN PGP PRIVATE KEY BLOCK")) {
        const priv = await openpgp.readPrivateKey({ armoredKey: armored })
        const meta = await readMetadata(priv)
        return { ...meta, publicKeyArmored: priv.toPublic().armor() }
      }
      const pub = await openpgp.readKey({ armoredKey: armored })
      return readMetadata(pub)
    }

    case "inspectKeys": {
      const keys = req.payload.keyDataBase64
        ? await openpgp.readKeys({ binaryKeys: base64ToUint8Array(req.payload.keyDataBase64) })
        : req.payload.armoredKeys
          ? await openpgp.readKeys({ armoredKeys: req.payload.armoredKeys })
          : []
      const results: Array<PGPKeyMetadata & { armored: string }> = []
      for (const key of keys) {
        if (key.isPrivate()) continue
        const meta = await readMetadata(key)
        results.push({ ...meta, armored: key.armor() })
      }
      return results
    }

    case "unlockKey": {
      const priv = await openpgp.readPrivateKey({ armoredKey: req.payload.armoredPrivateKey })
      const decrypted = priv.isDecrypted()
        ? priv
        : await openpgp.decryptKey({ privateKey: priv, passphrase: req.payload.passphrase })
      const fp = decrypted.getFingerprint().toUpperCase()
      unlockedPrivateKeys.set(fp, decrypted)
      return {
        fingerprint: fp,
        keyId: decrypted.getKeyID().toHex().toUpperCase(),
      }
    }

    case "lockKey": {
      unlockedPrivateKeys.delete(req.payload.fingerprint.toUpperCase())
      return { ok: true }
    }

    case "lockAll": {
      unlockedPrivateKeys.clear()
      return { ok: true }
    }

    case "listUnlocked": {
      return Array.from(unlockedPrivateKeys.keys())
    }

    case "revokeKey": {
      if (req.payload.revocationCertificate) {
        const pub = await openpgp.readKey({ armoredKey: req.payload.publicKeyArmored })
        const revoked = await openpgp.revokeKey({
          key: pub,
          revocationCertificate: req.payload.revocationCertificate,
          format: "armored",
        })
        if (req.payload.privateKeyFingerprint) {
          unlockedPrivateKeys.delete(req.payload.privateKeyFingerprint.toUpperCase())
        }
        return { publicKeyArmored: revoked.publicKey }
      }
      if (req.payload.privateKeyFingerprint) {
        const priv = unlockedPrivateKeys.get(req.payload.privateKeyFingerprint.toUpperCase())
        if (!priv) throw new Error("KEY_LOCKED")
        const revoked = await openpgp.revokeKey({
          key: priv,
          format: "armored",
        })
        unlockedPrivateKeys.delete(req.payload.privateKeyFingerprint.toUpperCase())
        return { publicKeyArmored: revoked.publicKey }
      }
      throw new Error("revocation certificate or unlocked private key required")
    }

    case "encrypt": {
      const encryptionKeys = await Promise.all(
        req.payload.recipientPublicKeys.map((armored) => openpgp.readKey({ armoredKey: armored }))
      )
      let signingKeys: openpgp.PrivateKey[] | undefined
      if (req.payload.sign && req.payload.senderFingerprint) {
        const priv = unlockedPrivateKeys.get(req.payload.senderFingerprint.toUpperCase())
        if (!priv) throw new Error("KEY_LOCKED")
        signingKeys = [priv]
      }
      const message = await openpgp.createMessage({ binary: req.payload.data })
      const armored = await openpgp.encrypt({
        message,
        encryptionKeys,
        signingKeys,
        wildcard: req.payload.hideKeyIds,
        format: "armored",
      })
      return armored
    }

    case "encryptText": {
      const encryptionKeys = await Promise.all(
        req.payload.recipientPublicKeys.map((armored) => openpgp.readKey({ armoredKey: armored }))
      )
      let signingKeys: openpgp.PrivateKey[] | undefined
      if (req.payload.sign && req.payload.senderFingerprint) {
        const priv = unlockedPrivateKeys.get(req.payload.senderFingerprint.toUpperCase())
        if (!priv) throw new Error("KEY_LOCKED")
        signingKeys = [priv]
      }
      const message = await openpgp.createMessage({ text: req.payload.text })
      const armored = await openpgp.encrypt({
        message,
        encryptionKeys,
        signingKeys,
        wildcard: req.payload.hideKeyIds,
        format: "armored",
      })
      return armored
    }

    case "signDetached": {
      const priv = unlockedPrivateKeys.get(req.payload.senderFingerprint.toUpperCase())
      if (!priv) throw new Error("KEY_LOCKED")
      const message = await openpgp.createMessage({ binary: req.payload.data })
      return openpgp.sign({
        message,
        signingKeys: priv,
        detached: true,
        format: "armored",
      })
    }

    case "signCleartext": {
      const priv = unlockedPrivateKeys.get(req.payload.senderFingerprint.toUpperCase())
      if (!priv) throw new Error("KEY_LOCKED")
      const message = await openpgp.createCleartextMessage({ text: req.payload.text })
      return openpgp.sign({
        message,
        signingKeys: priv,
        format: "armored",
      })
    }

    case "decrypt": {
      const candidates = req.payload.fingerprint
        ? (() => {
            const k = unlockedPrivateKeys.get(req.payload.fingerprint.toUpperCase())
            return k ? [k] : []
          })()
        : Array.from(unlockedPrivateKeys.values())
      if (candidates.length === 0) throw new Error("KEY_LOCKED")

      const message = await openpgp.readMessage({ armoredMessage: req.payload.armoredMessage })
      const verificationKeys = await Promise.all(
        req.payload.verificationKeys.map((armored) => openpgp.readKey({ armoredKey: armored }))
      )
      const encKeyIDs = message.getEncryptionKeyIDs()
      const exactMatches = candidates.filter((priv) => {
        const ids = priv.getKeyIDs()
        return encKeyIDs.some(
          (target) =>
            target.toHex() !== "0000000000000000" && ids.some((id) => id.equals(target, false))
        )
      })
      const keysToTry = exactMatches.length > 0 ? exactMatches : candidates
      let matchedPriv: openpgp.PrivateKey | undefined
      let result:
        | {
            data: Uint8Array
            signatures: Array<{ keyID: openpgp.KeyID; verified: Promise<true> }>
          }
        | undefined
      let lastError: unknown
      for (const priv of keysToTry) {
        try {
          result = await openpgp.decrypt({
            message,
            decryptionKeys: [priv],
            verificationKeys,
            format: "binary",
          })
          matchedPriv = priv
          break
        } catch (err) {
          lastError = err
        }
      }
      if (!result) throw lastError || new Error("Decryption failed")
      if (result.data.byteLength > MAX_DECRYPT_BYTES) {
        throw new Error("DECRYPTED_TOO_LARGE")
      }
      const sigInfo = await verifySignatureResults(result.signatures, verificationKeys)
      return {
        data: result.data,
        decryptedByKeyId: matchedPriv?.getKeyID().toHex().toUpperCase(),
        decryptedByFingerprint: matchedPriv?.getFingerprint().toUpperCase(),
        ...sigInfo,
      }
    }

    case "verifyDetached": {
      const message = await openpgp.createMessage({ binary: req.payload.data })
      const signature = await openpgp.readSignature({
        armoredSignature: req.payload.armoredSignature,
      })
      const verificationKeys = await Promise.all(
        req.payload.verificationKeys.map((armored) => openpgp.readKey({ armoredKey: armored }))
      )
      if (verificationKeys.length === 0) {
        const ids = signature.getSigningKeyIDs()
        return {
          signatureStatus: "unknown_key",
          signerKeyId: ids[0]?.toHex().toUpperCase(),
        }
      }
      const verified = await openpgp.verify({
        message,
        signature,
        verificationKeys,
      })
      return verifySignatureResults(verified.signatures, verificationKeys)
    }

    case "verifyCleartext": {
      const message = await openpgp.readCleartextMessage({
        cleartextMessage: req.payload.cleartextMessage,
      })
      const verificationKeys = await Promise.all(
        req.payload.verificationKeys.map((armored) => openpgp.readKey({ armoredKey: armored }))
      )
      const text = message.getText()
      if (verificationKeys.length === 0) {
        const ids = message.getSigningKeyIDs()
        return {
          text,
          signatureStatus: "unknown_key",
          signerKeyId: ids[0]?.toHex().toUpperCase(),
        }
      }
      const verified = await openpgp.verify({
        message,
        verificationKeys,
      })
      const sigInfo = await verifySignatureResults(verified.signatures, verificationKeys)
      return { text, ...sigInfo }
    }
  }
}

self.onmessage = async (event: MessageEvent<PGPWorkerRequest>) => {
  const req = event.data
  try {
    const result = await handleRequest(req)
    const response: PGPWorkerResponse = { id: req.id, ok: true, result }
    self.postMessage(response)
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    const code = message === "KEY_LOCKED" ? "KEY_LOCKED" : undefined
    const response: PGPWorkerResponse = { id: req.id, ok: false, error: message, code }
    self.postMessage(response)
  }
}
