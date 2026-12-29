export type PGPKeyAlgorithm = "ecc_curve25519" | "rsa_4096"
export type PGPTrustStatus = "unverified" | "verified" | "revoked"
export type PGPKeySource = "manual" | "attachment" | "autocrypt"
export type PGPComposeMode =
  | "none"
  | "mime_encrypted"
  | "mime_signed"
  | "inline_encrypted"
  | "inline_signed"
export type PGPSignatureStatus =
  | "none"
  | "valid_verified"
  | "valid_unverified"
  | "invalid"
  | "unknown_key"

export type PGPUserKey = {
  id: string
  userId: string
  mailboxAddress: string
  fingerprint: string
  keyId: string
  algorithm: string
  publicKeyArmored: string
  encryptedPrivateKeyArmored?: string
  hasPrivateKeyBackup: boolean
  isDefault: boolean
  expiresAt?: string
  revokedAt?: string
  createdAt: string
  updatedAt: string
}

export type PGPContactKey = {
  id: string
  ownerUserId: string
  email: string
  displayName: string
  fingerprint: string
  keyId: string
  algorithm: string
  publicKeyArmored: string
  trustStatus: PGPTrustStatus
  source: PGPKeySource
  expiresAt?: string
  createdAt: string
  updatedAt: string
}

export type PGPLookupEntry = {
  email: string
  displayName?: string
  fingerprint: string
  keyId: string
  algorithm: string
  publicKeyArmored: string
  trustStatus: PGPTrustStatus
  source: PGPKeySource
  expiresAt?: string
  isOwnKey?: boolean
}

export type PGPKeyMetadata = {
  fingerprint: string
  keyId: string
  algorithm: string
  emails: string[]
  name: string
  expiresAt: string | null
  isPrivate: boolean
  isEncryptedPrivate: boolean
  isRevoked: boolean
}

export type PGPGeneratedKeyPair = {
  publicKeyArmored: string
  encryptedPrivateKeyArmored: string
  revocationCertificate: string
  fingerprint: string
  keyId: string
  algorithm: string
  expiresAt: string | null
}

export type PGPDecryptedAttachment = {
  filename: string
  contentType: string
  data: Uint8Array
  sizeBytes: number
}

export type PGPDiscoveredPublicKey = {
  armored: string
  fingerprint: string
  keyId: string
  emails: string[]
  algorithm: string
  source: "attachment" | "autocrypt"
}

export type PGPDecryptResult = {
  isEncrypted: boolean
  isSigned: boolean
  decryptedByKeyId?: string
  decryptedByFingerprint?: string
  subject?: string
  bodyText: string
  bodyHtml: string
  attachments: PGPDecryptedAttachment[]
  signatureStatus: PGPSignatureStatus
  signerKeyId?: string
  signerFingerprint?: string
  signerEmail?: string
  autocryptHeader?: string
  discoveredKeys: PGPDiscoveredPublicKey[]
  error?: "locked" | "wrong_key" | "corrupt"
}

export type PGPAutoLockMinutes = 15 | 60 | 0

export type PGPWorkerRequest =
  | {
      id: number
      type: "generateKey"
      payload: {
        name: string
        email: string
        passphrase: string
        algorithm: PGPKeyAlgorithm
        expirySeconds: number
      }
    }
  | {
      id: number
      type: "inspectKey"
      payload: { armoredKey: string }
    }
  | {
      id: number
      type: "unlockKey"
      payload: { armoredPrivateKey: string; passphrase: string }
    }
  | {
      id: number
      type: "lockKey"
      payload: { fingerprint: string }
    }
  | {
      id: number
      type: "lockAll"
    }
  | {
      id: number
      type: "listUnlocked"
    }
  | {
      id: number
      type: "revokeKey"
      payload: {
        publicKeyArmored: string
        revocationCertificate?: string
        privateKeyFingerprint?: string
      }
    }
  | {
      id: number
      type: "encrypt"
      payload: {
        data: Uint8Array
        recipientPublicKeys: string[]
        senderFingerprint?: string
        sign: boolean
        hideKeyIds: boolean
      }
    }
  | {
      id: number
      type: "encryptText"
      payload: {
        text: string
        recipientPublicKeys: string[]
        senderFingerprint?: string
        sign: boolean
        hideKeyIds: boolean
      }
    }
  | {
      id: number
      type: "signDetached"
      payload: {
        data: Uint8Array
        senderFingerprint: string
      }
    }
  | {
      id: number
      type: "signCleartext"
      payload: {
        text: string
        senderFingerprint: string
      }
    }
  | {
      id: number
      type: "decrypt"
      payload: {
        armoredMessage: string
        verificationKeys: string[]
        fingerprint?: string
      }
    }
  | {
      id: number
      type: "verifyDetached"
      payload: {
        data: Uint8Array
        armoredSignature: string
        verificationKeys: string[]
      }
    }
  | {
      id: number
      type: "verifyCleartext"
      payload: {
        cleartextMessage: string
        verificationKeys: string[]
      }
    }

export type PGPWorkerResponse =
  | { id: number; ok: true; result: unknown }
  | { id: number; ok: false; error: string; code?: string }
