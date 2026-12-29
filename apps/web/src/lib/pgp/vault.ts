const DB_NAME = "keaidang_pgp_vault"
const DB_VERSION = 1
const STORE_NAME = "private_keys"
const AUTOLOCK_KEY = "keaidang:pgp:autolock-minutes"
const STORAGE_MODE_KEY = "keaidang:pgp:default-storage-mode"

export type LocalVaultRecord = {
  key: string
  userId: string
  mailboxAddress: string
  fingerprint: string
  encryptedPrivateKeyArmored: string
  updatedAt: string
}

function openVaultDB(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION)
    req.onupgradeneeded = () => {
      const db = req.result
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: "key" })
      }
    }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error || new Error("failed to open indexeddb vault"))
  })
}

function vaultKey(userId: string, mailboxAddress: string, fingerprint: string): string {
  return `${userId}:${mailboxAddress.trim().toLowerCase()}:${fingerprint.trim().toUpperCase()}`
}

export async function saveLocalEncryptedPrivateKey(params: {
  userId: string
  mailboxAddress: string
  fingerprint: string
  encryptedPrivateKeyArmored: string
}): Promise<void> {
  const db = await openVaultDB()
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite")
    const store = tx.objectStore(STORE_NAME)
    const record: LocalVaultRecord = {
      key: vaultKey(params.userId, params.mailboxAddress, params.fingerprint),
      userId: params.userId,
      mailboxAddress: params.mailboxAddress.trim().toLowerCase(),
      fingerprint: params.fingerprint.trim().toUpperCase(),
      encryptedPrivateKeyArmored: params.encryptedPrivateKeyArmored,
      updatedAt: new Date().toISOString(),
    }
    store.put(record)
    tx.oncomplete = () => resolve()
    tx.onerror = () => reject(tx.error || new Error("failed to write local pgp key"))
  })
  db.close()
}

export async function getLocalEncryptedPrivateKey(
  userId: string,
  mailboxAddress: string,
  fingerprint: string
): Promise<string | null> {
  const db = await openVaultDB()
  const record = await new Promise<LocalVaultRecord | undefined>((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readonly")
    const store = tx.objectStore(STORE_NAME)
    const req = store.get(vaultKey(userId, mailboxAddress, fingerprint))
    req.onsuccess = () => resolve(req.result as LocalVaultRecord | undefined)
    req.onerror = () => reject(req.error || new Error("failed to read local pgp key"))
  })
  db.close()
  return record?.encryptedPrivateKeyArmored || null
}

export async function deleteLocalEncryptedPrivateKey(
  userId: string,
  mailboxAddress: string,
  fingerprint: string
): Promise<void> {
  const db = await openVaultDB()
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite")
    const store = tx.objectStore(STORE_NAME)
    store.delete(vaultKey(userId, mailboxAddress, fingerprint))
    tx.oncomplete = () => resolve()
    tx.onerror = () => reject(tx.error || new Error("failed to delete local pgp key"))
  })
  db.close()
}

export async function listLocalPrivateKeyFingerprints(userId: string): Promise<Set<string>> {
  const db = await openVaultDB()
  const items = await new Promise<LocalVaultRecord[]>((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readonly")
    const store = tx.objectStore(STORE_NAME)
    const req = store.getAll()
    req.onsuccess = () => resolve((req.result as LocalVaultRecord[]) || [])
    req.onerror = () => reject(req.error || new Error("failed to list local pgp keys"))
  })
  db.close()
  const out = new Set<string>()
  for (const item of items) {
    if (item.userId === userId) out.add(item.fingerprint.toUpperCase())
  }
  return out
}

export function getAutoLockMinutes(): 15 | 60 | 0 {
  try {
    const raw = localStorage.getItem(AUTOLOCK_KEY)
    if (raw === "60") return 60
    if (raw === "0") return 0
    return 15
  } catch {
    return 15
  }
}

export function setAutoLockMinutes(minutes: 15 | 60 | 0): void {
  try {
    localStorage.setItem(AUTOLOCK_KEY, String(minutes))
  } catch {
    // ignore storage errors
  }
}

export function getDefaultStorageMode(): "cloud" | "local" {
  try {
    return localStorage.getItem(STORAGE_MODE_KEY) === "local" ? "local" : "cloud"
  } catch {
    return "cloud"
  }
}

export function setDefaultStorageMode(mode: "cloud" | "local"): void {
  try {
    localStorage.setItem(STORAGE_MODE_KEY, mode)
  } catch {
    // ignore storage errors
  }
}
