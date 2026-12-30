export type PGPKeyAlgorithm = "ecc_curve25519" | "rsa_4096"
export type PGPKeyKDF = "argon2" | "iterated_compat"
export type PGPTrustStatus = "unverified" | "verified" | "revoked"
export type PGPDiscoverSource = "wkd" | "openpgp" | "hkp" | "dane"
export type PGPKeySource = "manual" | "attachment" | "autocrypt"
export type PGPComposeMode =
  "none" | "mime_encrypted" | "mime_signed" | "inline_encrypted" | "inline_signed"
export type PGPSignatureStatus =
  "none" | "valid_verified" | "valid_unverified" | "invalid" | "unknown_key"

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
  publicKeyArmored?: string
  s2kType?: "argon2" | "iterated" | "none" | "unknown"
  s2kMemoryMiB?: number
  s2kIterationByte?: number
}

export type PGPDiscoveredRemoteKey = {
  armored: string
  fingerprint: string
  keyId: string
  algorithm: string
  emails: string[]
  name: string
  expiresAt: string | null
  isRevoked: boolean
  sources: PGPDiscoverSource[]
}

export type PGPDiscoverApiResponse = {
  query: string
  queryType: "email" | "fingerprint" | "keyid"
  items: Array<{
    source: PGPDiscoverSource
    publicKeyArmored?: string
    keyDataBase64?: string
  }>
  errors: Array<{ source: PGPDiscoverSource; reason: string }>
}

export type PGPPublishApiResponse = {
  keyFpr: string
  status: Record<string, string>
  verificationRequested: boolean
  requestedAddresses: string[]
  verifyError?: string
  manageUrl: string
}

export type PGPReencryptKeyResult = {
  encryptedPrivateKeyArmored: string
  s2kType: "argon2" | "iterated"
  s2kMemoryMiB?: number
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
        kdf?: PGPKeyKDF
      }
    }
  | {
      id: number
      type: "reencryptKey"
      payload: {
        armoredPrivateKey: string
        currentPassphrase: string
        newPassphrase: string
        kdf: PGPKeyKDF
      }
    }
  | {
      id: number
      type: "inspectKey"
      payload: { armoredKey: string }
    }
  | {
      id: number
      type: "inspectKeys"
      payload: { armoredKeys?: string; keyDataBase64?: string }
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
