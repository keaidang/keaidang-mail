import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { QRCodeSVG } from "qrcode.react"
import {
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  KeyRound,
  Loader2,
  Lock,
  LockOpen,
  Plus,
  QrCode,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react"
import { PGPKeySearchDialog } from "@/components/pgp-key-search-dialog"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { PasswordInput } from "@/components/ui/password-input"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Separator } from "@/components/ui/separator"
import { Textarea } from "@/components/ui/textarea"
import {
  api,
  type Mailbox,
  type PGPContactKey,
  type PGPPublishApiResponse,
  type PGPUserKey,
  type User,
} from "@/lib/api"
import { uiMessage, uiText, useLanguage as useUiLanguage } from "@/lib/language"
import {
  evaluatePassphraseStrength,
  generatePGPKeyPair,
  getUnlockedFingerprints,
  inspectPGPKey,
  lockAllPGPKeys,
  lockPGPKey,
  reencryptPGPPrivateKey,
  revokePGPPublicKey,
  subscribePGPUnlocked,
  subscribePGPWorkerError,
  unlockPGPPrivateKey,
} from "@/lib/pgp/client"
import { formatFingerprint } from "@/lib/pgp/mime"
import type { PGPAutoLockMinutes, PGPGeneratedKeyPair, PGPKeyAlgorithm } from "@/lib/pgp/types"
import {
  deleteLocalEncryptedPrivateKey,
  getAutoLockMinutes,
  getDefaultStorageMode,
  getLocalEncryptedPrivateKey,
  listLocalPrivateKeyFingerprints,
  saveLocalEncryptedPrivateKey,
  setAutoLockMinutes,
  setDefaultStorageMode,
} from "@/lib/pgp/vault"
import { errorMessage } from "@/lib/ui-errors"
import { safeRedirectUrl } from "@/lib/utils"
import { useToast } from "@/hooks/use-toast"

function downloadTextFile(filename: string, content: string) {
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" })
  const url = URL.createObjectURL(blob)
  const link = document.createElement("a")
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 60_000)
}

function algoLabel(algo: string) {
  const lower = algo.toLowerCase()
  if (lower.includes("4096")) return "RSA-4096"
  if (lower.includes("rsa")) return algo.toUpperCase()
  if (lower.includes("25519") || lower.includes("eddsa")) return "ECC Curve25519"
  return algo || "OpenPGP"
}

type PublishKeyStatusValue = "published" | "pending" | "unpublished" | "revoked"

type PublishKeyState = {
  state: PublishKeyStatusValue
  updatedAt: number
  checkedAt?: number
  manageUrl?: string
}

const PUBLISH_STATUS_PREFIX = "keaidang:pgp-publish-status:"
const PUBLISH_NEGATIVE_CHECK_PREFIX = "keaidang:pgp-publish-missing:"
const PUBLISH_SYNC_TTL_MS = 10 * 60 * 1000
const PUBLISH_PENDING_TTL_MS = 60 * 1000
const PUBLISH_RECENT_GRACE_MS = 2 * 60 * 1000
const DEFAULT_OPENPGP_MANAGE_URL = "https://keys.openpgp.org/manage"
const negativePublishCheckFallback = new Map<string, number>()

function negativeCheckKey(userId: string, fingerprint: string) {
  return `${PUBLISH_NEGATIVE_CHECK_PREFIX}${userId}:${fingerprint.toUpperCase()}`
}

function readNegativePublishCheck(userId: string, fingerprint: string): number | undefined {
  if (!userId) return undefined
  const key = negativeCheckKey(userId, fingerprint)
  try {
    const raw = window.sessionStorage.getItem(key)
    if (raw) {
      const ts = Number(raw)
      if (Number.isFinite(ts) && ts > 0) return ts
    }
  } catch {
    // fall through to in-memory cache
  }
  return negativePublishCheckFallback.get(key)
}

function writeNegativePublishCheck(userId: string, fingerprint: string, checkedAt: number | null) {
  if (!userId) return
  const key = negativeCheckKey(userId, fingerprint)
  if (checkedAt === null) {
    negativePublishCheckFallback.delete(key)
  } else {
    negativePublishCheckFallback.set(key, checkedAt)
  }
  try {
    if (checkedAt === null) {
      window.sessionStorage.removeItem(key)
    } else {
      window.sessionStorage.setItem(key, String(checkedAt))
    }
  } catch {
    // ignore storage quota or privacy errors
  }
}
const PUBLISHED_BADGE_CLASS =
  "border-transparent bg-emerald-100 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300"
const PENDING_BADGE_CLASS =
  "border-transparent bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300"
const PUBLISHED_ICON_CLASS = "h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400"

function isPublishStateValue(value: unknown): value is PublishKeyStatusValue {
  return (
    value === "published" || value === "pending" || value === "unpublished" || value === "revoked"
  )
}

function readPublishStates(userId: string): Record<string, PublishKeyState> {
  if (!userId) return {}
  try {
    const raw = window.localStorage.getItem(`${PUBLISH_STATUS_PREFIX}${userId}`)
    if (!raw) return {}
    const parsed = JSON.parse(raw) as unknown
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {}
    const out: Record<string, PublishKeyState> = {}
    for (const [k, v] of Object.entries(parsed)) {
      if (!v || typeof v !== "object" || Array.isArray(v)) continue
      const rec = v as Record<string, unknown>
      if (!isPublishStateValue(rec.state) || typeof rec.updatedAt !== "number") continue
      out[k.toUpperCase()] = {
        state: rec.state,
        updatedAt: rec.updatedAt,
        checkedAt: typeof rec.checkedAt === "number" ? rec.checkedAt : undefined,
        manageUrl: typeof rec.manageUrl === "string" ? rec.manageUrl : undefined,
      }
    }
    return out
  } catch {
    return {}
  }
}

function writePublishStates(userId: string, next: Record<string, PublishKeyState>) {
  if (!userId) return
  try {
    window.localStorage.setItem(`${PUBLISH_STATUS_PREFIX}${userId}`, JSON.stringify(next))
  } catch {
    // ignore storage quota or privacy errors
  }
}

function renderPublishButtonContent(item: PGPUserKey, pubState?: PublishKeyState) {
  if (item.revokedAt) {
    if (pubState?.state === "revoked") {
      return (
        <>
          <CheckCircle2 className="h-3.5 w-3.5" />
          {uiText("吊销已同步")}
        </>
      )
    }
    return (
      <>
        <Upload className="h-3.5 w-3.5" />
        {uiText("同步吊销")}
      </>
    )
  }
  if (pubState?.state === "published") {
    return (
      <>
        <CheckCircle2 className={PUBLISHED_ICON_CLASS} />
        {uiText("已上传")}
      </>
    )
  }
  if (pubState?.state === "pending") {
    return (
      <>
        <Upload className="h-3.5 w-3.5" />
        {uiText("已上传 · 待验证")}
      </>
    )
  }
  if (pubState?.state === "unpublished") {
    return (
      <>
        <Upload className="h-3.5 w-3.5" />
        {uiText("已上传 · 去验证")}
      </>
    )
  }
  return (
    <>
      <Upload className="h-3.5 w-3.5" />
      {uiText("上传公钥")}
    </>
  )
}

function existingPublishNotice(state: PublishKeyStatusValue) {
  if (state === "published") {
    return {
      variant: "outline" as const,
      className: PUBLISHED_BADGE_CLASS,
      badge: uiText("已验证公开"),
      message: uiText("该公钥已上传并完成邮箱验证，他人可通过邮箱搜索到你。"),
      actionLabel: uiText("重新上传"),
      actionVariant: "outline" as const,
      sendVerify: false,
    }
  }
  if (state === "pending") {
    return {
      variant: "outline" as const,
      className: PENDING_BADGE_CLASS,
      badge: uiText("待验证邮箱"),
      message: uiText("公钥已上传，验证邮件已发送，请查收收件箱并点击确认链接。"),
      actionLabel: uiText("重发验证邮件"),
      actionVariant: "default" as const,
      sendVerify: true,
    }
  }
  if (state === "revoked") {
    return {
      variant: "destructive" as const,
      className: undefined,
      badge: uiText("吊销已同步"),
      message: uiText("该密钥的吊销状态已同步到 keys.openpgp.org。"),
      actionLabel: uiText("重新同步吊销"),
      actionVariant: "outline" as const,
      sendVerify: false,
    }
  }
  return {
    variant: "secondary" as const,
    className: undefined,
    badge: uiText("已上传（未验证）"),
    message: uiText("公钥已上传，但尚未完成邮箱验证；完成验证后他人才能按邮箱搜到你。"),
    actionLabel: uiText("发送验证邮件"),
    actionVariant: "default" as const,
    sendVerify: true,
  }
}

export function PGPSection({ mailboxes, user }: { mailboxes: Mailbox[]; user: User }) {
  useUiLanguage()
  const qc = useQueryClient()
  const { toast } = useToast()

  const ownedMailboxes = React.useMemo(
    () => mailboxes.filter((m) => m.id !== "all" && m.access !== "read"),
    [mailboxes]
  )

  const [unlocked, setUnlocked] = React.useState<string[]>(() => getUnlockedFingerprints())
  const [localFps, setLocalFps] = React.useState<Set<string>>(() => new Set())
  const [autoLock, setAutoLock] = React.useState<PGPAutoLockMinutes>(() => getAutoLockMinutes())
  const [storageMode, setStorageMode] = React.useState<"cloud" | "local">(() =>
    getDefaultStorageMode()
  )
  const [publishStates, setPublishStates] = React.useState<Record<string, PublishKeyState>>(() =>
    readPublishStates(user.id)
  )
  const syncedKeyCheckRef = React.useRef<Set<string>>(new Set())
  const publishVersionRef = React.useRef<Map<string, number>>(new Map())

  const [genOpen, setGenOpen] = React.useState(false)
  const [generatedBackup, setGeneratedBackup] = React.useState<{
    pair: PGPGeneratedKeyPair
    mailboxAddress: string
  } | null>(null)
  const [importKeyOpen, setImportKeyOpen] = React.useState(false)
  const [searchContactOpen, setSearchContactOpen] = React.useState(false)
  const [contactFilter, setContactFilter] = React.useState("")
  const [reencryptTarget, setReencryptTarget] = React.useState<PGPUserKey | null>(null)
  const [publishTarget, setPublishTarget] = React.useState<PGPUserKey | null>(null)
  const [unlockTarget, setUnlockTarget] = React.useState<PGPUserKey | null>(null)
  const [unlockPassphrase, setUnlockPassphrase] = React.useState("")
  const [qrKey, setQrKey] = React.useState<{
    title: string
    fingerprint: string
    armored: string
  } | null>(null)
  const [revokeTarget, setRevokeTarget] = React.useState<PGPUserKey | null>(null)
  const [revokeCertText, setRevokeCertText] = React.useState("")
  const [revokePending, setRevokePending] = React.useState(false)
  const revokeBusyRef = React.useRef(false)
  const [backupToggleKeyId, setBackupToggleKeyId] = React.useState("")
  const backupToggleBusyRef = React.useRef(false)
  const [deleteTarget, setDeleteTarget] = React.useState<{
    kind: "user" | "contact"
    id: string
    label: string
    mailboxAddress?: string
    fingerprint?: string
  } | null>(null)

  React.useEffect(() => subscribePGPUnlocked(() => setUnlocked(getUnlockedFingerprints())), [])
  React.useEffect(
    () =>
      subscribePGPWorkerError(() => {
        toast({ title: uiText("PGP 后台解密进程异常，已自动锁定所有私钥") })
      }),
    [toast]
  )

  const refreshLocalKeys = React.useCallback(async () => {
    try {
      setLocalFps(await listLocalPrivateKeyFingerprints(user.id))
    } catch {
      setLocalFps(new Set())
    }
  }, [user.id])

  React.useEffect(() => {
    void refreshLocalKeys()
  }, [refreshLocalKeys])

  const userKeys = useQuery({
    queryKey: ["pgp-user-keys"],
    queryFn: () => api.pgpUserKeys(),
  })
  const contactKeys = useQuery({
    queryKey: ["pgp-contact-keys"],
    queryFn: () => api.pgpContactKeys(),
  })

  React.useEffect(() => {
    setPublishStates(readPublishStates(user.id))
    syncedKeyCheckRef.current = new Set()
    publishVersionRef.current = new Map()
  }, [user.id])

  const setPublishState = React.useCallback(
    (fingerprint: string, nextState: PublishKeyState | null, options?: { fromSync?: boolean }) => {
      const fp = fingerprint.toUpperCase()
      if (!options?.fromSync) {
        publishVersionRef.current.set(fp, (publishVersionRef.current.get(fp) || 0) + 1)
        writeNegativePublishCheck(user.id, fp, null)
      }
      setPublishStates((prev) => {
        const next = { ...prev }
        if (nextState) {
          next[fp] = nextState
        } else {
          delete next[fp]
        }
        writePublishStates(user.id, next)
        return next
      })
    },
    [user.id]
  )

  const userKeyItems = userKeys.data?.items
  React.useEffect(() => {
    if (!userKeyItems || userKeyItems.length === 0) return
    let cancelled = false
    const syncKeys = async () => {
      const current = readPublishStates(user.id)
      const now = Date.now()
      for (const item of userKeyItems) {
        if (cancelled || item.revokedAt) continue
        const fp = item.fingerprint.toUpperCase()
        if (syncedKeyCheckRef.current.has(fp)) continue
        const entry = current[fp]
        const ttl = entry?.state === "pending" ? PUBLISH_PENDING_TTL_MS : PUBLISH_SYNC_TTL_MS
        const negCheckedAt = readNegativePublishCheck(user.id, fp)
        if (
          (entry?.checkedAt && now - entry.checkedAt < ttl) ||
          (!entry && negCheckedAt && now - negCheckedAt < PUBLISH_SYNC_TTL_MS)
        ) {
          syncedKeyCheckRef.current.add(fp)
          continue
        }
        syncedKeyCheckRef.current.add(fp)
        const startVersion = publishVersionRef.current.get(fp) || 0
        try {
          const byFpr = await api.pgpDiscover(fp, ["openpgp"])
          if (cancelled) return
          if ((publishVersionRef.current.get(fp) || 0) !== startVersion) continue
          if (byFpr.errors.length > 0) continue
          if (byFpr.items.length === 0) {
            const latestEntry = readPublishStates(user.id)[fp]
            const checkedAt = Date.now()
            if (latestEntry && checkedAt - latestEntry.updatedAt > PUBLISH_RECENT_GRACE_MS) {
              setPublishState(fp, null, { fromSync: true })
              writeNegativePublishCheck(user.id, fp, checkedAt)
            } else if (!latestEntry) {
              writeNegativePublishCheck(user.id, fp, checkedAt)
            }
            continue
          }
          const byEmail = await api.pgpDiscover(item.mailboxAddress, ["openpgp"])
          if (cancelled) return
          if ((publishVersionRef.current.get(fp) || 0) !== startVersion) continue
          if (byEmail.errors.length > 0) continue
          let verified = false
          for (const found of byEmail.items) {
            if (!found.publicKeyArmored) continue
            try {
              const meta = await inspectPGPKey(found.publicKeyArmored)
              if (cancelled) return
              if ((publishVersionRef.current.get(fp) || 0) !== startVersion) break
              if (meta.fingerprint.toUpperCase() === fp) {
                verified = true
                break
              }
            } catch {
              // ignore unparseable remote key
            }
          }
          if (cancelled) return
          if ((publishVersionRef.current.get(fp) || 0) !== startVersion) continue
          const latestEntry = readPublishStates(user.id)[fp]
          const checkedAt = Date.now()
          const nextState: PublishKeyStatusValue = verified
            ? "published"
            : latestEntry?.state === "pending"
              ? "pending"
              : "unpublished"
          setPublishState(
            fp,
            {
              state: nextState,
              updatedAt: latestEntry?.updatedAt || checkedAt,
              checkedAt,
              manageUrl: latestEntry?.manageUrl || DEFAULT_OPENPGP_MANAGE_URL,
            },
            { fromSync: true }
          )
        } catch {
          // silent background sync failure
        }
      }
    }
    void syncKeys()
    return () => {
      cancelled = true
    }
  }, [user.id, userKeyItems, setPublishState])

  const groupedUserKeys = React.useMemo(() => {
    const map = new Map<string, PGPUserKey[]>()
    for (const k of userKeys.data?.items || []) {
      const list = map.get(k.mailboxAddress) || []
      list.push(k)
      map.set(k.mailboxAddress, list)
    }
    return Array.from(map.entries())
  }, [userKeys.data?.items])

  const contactItems = React.useMemo(() => contactKeys.data?.items || [], [contactKeys.data?.items])
  const existingContactFps = React.useMemo(
    () => new Set(contactItems.map((c) => c.fingerprint.toUpperCase())),
    [contactItems]
  )
  const filteredContactKeys = React.useMemo(() => {
    const q = contactFilter.trim().toLowerCase()
    if (!q) return contactItems
    return contactItems.filter(
      (item) =>
        item.email.toLowerCase().includes(q) ||
        item.displayName.toLowerCase().includes(q) ||
        item.fingerprint.toLowerCase().includes(q) ||
        item.keyId.toLowerCase().includes(q) ||
        item.source.toLowerCase().includes(q)
    )
  }, [contactItems, contactFilter])

  const copyText = (value: string, label: string) => {
    void navigator.clipboard
      .writeText(value)
      .then(() => toast({ title: uiMessage("已复制 {0}", [label]) }))
      .catch(() => toast({ title: uiText("复制失败") }))
  }

  const updateKeyMutation = useMutation({
    mutationFn: ({
      id,
      payload,
    }: {
      id: string
      payload: {
        isDefault?: boolean
        publicKeyArmored?: string
        encryptedPrivateKeyArmored?: string
        revoked?: boolean
      }
    }) => api.updatePGPUserKey(id, payload),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["pgp-user-keys"] }),
    onError: (err) => toast({ title: uiText("操作失败"), description: errorMessage(err) }),
  })

  const deleteUserKeyMutation = useMutation({
    mutationFn: async (target: { id: string; mailboxAddress: string; fingerprint: string }) => {
      await api.deletePGPUserKey(target.id)
      await deleteLocalEncryptedPrivateKey(
        user.id,
        target.mailboxAddress,
        target.fingerprint
      ).catch(() => undefined)
      await lockPGPKey(target.fingerprint)
    },
    onSuccess: (_data, target) => {
      syncedKeyCheckRef.current.delete(target.fingerprint.toUpperCase())
      setPublishState(target.fingerprint, null)
      void refreshLocalKeys()
      qc.invalidateQueries({ queryKey: ["pgp-user-keys"] })
      toast({ title: uiText("已删除密钥") })
    },
    onError: (err) => toast({ title: uiText("删除失败"), description: errorMessage(err) }),
  })

  const updateContactMutation = useMutation({
    mutationFn: ({
      id,
      trustStatus,
    }: {
      id: string
      trustStatus: "unverified" | "verified" | "revoked"
    }) => api.updatePGPContactKey(id, { trustStatus }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["pgp-contact-keys"] }),
    onError: (err) => toast({ title: uiText("操作失败"), description: errorMessage(err) }),
  })

  const deleteContactMutation = useMutation({
    mutationFn: (id: string) => api.deletePGPContactKey(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["pgp-contact-keys"] })
      toast({ title: uiText("已删除联系人公钥") })
    },
    onError: (err) => toast({ title: uiText("删除失败"), description: errorMessage(err) }),
  })

  async function handleUnlockSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!unlockTarget || !unlockPassphrase) return
    try {
      let armored = unlockTarget.encryptedPrivateKeyArmored || ""
      if (!armored) {
        armored =
          (await getLocalEncryptedPrivateKey(
            user.id,
            unlockTarget.mailboxAddress,
            unlockTarget.fingerprint
          )) || ""
      }
      if (!armored) {
        toast({ title: uiText("当前设备未找到加密私钥，请先导入私钥") })
        return
      }
      await unlockPGPPrivateKey(armored, unlockPassphrase)
      setUnlockPassphrase("")
      setUnlockTarget(null)
      toast({ title: uiText("私钥已解锁") })
    } catch {
      toast({ title: uiText("口令错误或私钥损坏") })
    }
  }

  async function handleRevokeSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!revokeTarget || revokeBusyRef.current) return
    const cert = revokeCertText.trim() || undefined
    const isUnlocked = unlocked.includes(revokeTarget.fingerprint.toUpperCase())
    if (!cert && !isUnlocked) {
      toast({ title: uiText("请粘贴吊销证书或先解锁私钥") })
      return
    }
    revokeBusyRef.current = true
    setRevokePending(true)
    try {
      const res = await revokePGPPublicKey({
        publicKeyArmored: revokeTarget.publicKeyArmored,
        revocationCertificate: cert,
        privateKeyFingerprint: revokeTarget.fingerprint,
      })
      await updateKeyMutation.mutateAsync({
        id: revokeTarget.id,
        payload: { publicKeyArmored: res.publicKeyArmored, revoked: true },
      })
      await lockPGPKey(revokeTarget.fingerprint)
      setPublishState(revokeTarget.fingerprint, null)
      setRevokeTarget(null)
      setRevokeCertText("")
      toast({ title: uiText("密钥已吊销") })
    } catch (err) {
      toast({ title: uiText("吊销失败"), description: errorMessage(err) })
    } finally {
      revokeBusyRef.current = false
      setRevokePending(false)
    }
  }

  async function handleToggleCloudBackup(key: PGPUserKey) {
    if (backupToggleBusyRef.current) return
    backupToggleBusyRef.current = true
    setBackupToggleKeyId(key.id)
    try {
      if (key.hasPrivateKeyBackup) {
        const serverArmored = key.encryptedPrivateKeyArmored || ""
        const localArmored = await getLocalEncryptedPrivateKey(
          user.id,
          key.mailboxAddress,
          key.fingerprint
        )
        const armored = serverArmored || localArmored || ""
        if (!armored) {
          toast({ title: uiText("服务端未返回加密私钥且本地无副本，无法转为仅本地存储") })
          return
        }
        if (serverArmored) {
          await saveLocalEncryptedPrivateKey({
            userId: user.id,
            mailboxAddress: key.mailboxAddress,
            fingerprint: key.fingerprint,
            encryptedPrivateKeyArmored: serverArmored,
          })
        }
        await updateKeyMutation.mutateAsync({
          id: key.id,
          payload: { encryptedPrivateKeyArmored: "" },
        })
        await refreshLocalKeys()
        toast({ title: uiText("已切换为仅本地存储，服务端密文备份已清空") })
      } else {
        const localArmored = await getLocalEncryptedPrivateKey(
          user.id,
          key.mailboxAddress,
          key.fingerprint
        )
        if (!localArmored) {
          toast({ title: uiText("当前设备未找到加密私钥，无法开启云同步") })
          return
        }
        await updateKeyMutation.mutateAsync({
          id: key.id,
          payload: { encryptedPrivateKeyArmored: localArmored },
        })
        toast({ title: uiText("已同步加密私钥备份至主控节点") })
      }
    } finally {
      backupToggleBusyRef.current = false
      setBackupToggleKeyId("")
    }
  }

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3">
          <CardTitle className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5" />
            {uiText("端到端加密安全设置")}
          </CardTitle>
          <div className="flex items-center gap-2">
            <Badge variant={unlocked.length > 0 ? "secondary" : "outline"}>
              {unlocked.length > 0
                ? uiText("已解锁 {0} 把私钥", [String(unlocked.length)])
                : uiText("私钥已锁定")}
            </Badge>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={unlocked.length === 0}
              onClick={() => {
                void lockAllPGPKeys()
                toast({ title: uiText("已锁定全部私钥并清空内存缓存") })
              }}
            >
              <Lock className="h-4 w-4" />
              {uiText("立即锁定")}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-2">
            <Label>{uiText("新建密钥默认存储方式")}</Label>
            <Select
              value={storageMode}
              onValueChange={(value: "cloud" | "local") => {
                setStorageMode(value)
                setDefaultStorageMode(value)
              }}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="cloud">
                  {uiText("加密云同步（口令保护，跨设备可用）")}
                </SelectItem>
                <SelectItem value="local">{uiText("仅存当前浏览器（IndexedDB）")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-2">
            <Label>{uiText("私钥自动锁定时间")}</Label>
            <Select
              value={String(autoLock)}
              onValueChange={(value) => {
                const parsed = Number(value) as PGPAutoLockMinutes
                setAutoLock(parsed)
                setAutoLockMinutes(parsed)
              }}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="15">{uiText("15 分钟无操作自动锁定")}</SelectItem>
                <SelectItem value="60">{uiText("1 小时无操作自动锁定")}</SelectItem>
                <SelectItem value="0">{uiText("关闭页面即锁定")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3">
          <CardTitle className="flex items-center gap-2">
            <KeyRound className="h-5 w-5" />
            {uiText("我的密钥对")}
          </CardTitle>
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setImportKeyOpen(true)}
            >
              <Upload className="h-4 w-4" />
              {uiText("导入密钥")}
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={ownedMailboxes.length === 0}
              onClick={() => setGenOpen(true)}
            >
              <Plus className="h-4 w-4" />
              {uiText("生成新密钥对")}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {groupedUserKeys.length === 0 ? (
            <div className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
              {uiText("尚未配置 OpenPGP 密钥对，点击右上角即可在浏览器本地生成。")}
            </div>
          ) : (
            groupedUserKeys.map(([address, keys]) => (
              <div key={address} className="space-y-2 rounded-lg border p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0 break-all text-sm font-medium">{address}</div>
                  <Badge variant="outline" className="shrink-0">
                    {uiText("独立域名密钥")}
                  </Badge>
                </div>
                <Separator />
                <div className="space-y-3">
                  {keys.map((item) => {
                    const fp = item.fingerprint.toUpperCase()
                    const isUnlocked = unlocked.includes(fp)
                    const hasLocal = localFps.has(fp)
                    const pubState = publishStates[fp]
                    const isExpired =
                      item.expiresAt !== undefined &&
                      new Date(item.expiresAt).getTime() < Date.now()
                    return (
                      <div key={item.id} className="space-y-2 rounded-md border bg-muted/20 p-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-xs font-medium">{item.keyId}</span>
                            <Badge variant="outline">{algoLabel(item.algorithm)}</Badge>
                            {item.isDefault && <Badge>{uiText("默认")}</Badge>}
                            {item.revokedAt && (
                              <Badge variant="destructive">{uiText("已吊销")}</Badge>
                            )}
                            {isExpired && !item.revokedAt && (
                              <Badge variant="destructive">{uiText("已过期")}</Badge>
                            )}
                            <Badge variant="secondary">
                              {item.hasPrivateKeyBackup ? uiText("加密云同步") : uiText("仅本地")}
                            </Badge>
                            {!item.revokedAt && pubState?.state === "published" && (
                              <Badge variant="outline" className={PUBLISHED_BADGE_CLASS}>
                                {uiText("已验证公开")}
                              </Badge>
                            )}
                            {!item.revokedAt && pubState?.state === "pending" && (
                              <Badge variant="outline" className={PENDING_BADGE_CLASS}>
                                {uiText("待验证邮箱")}
                              </Badge>
                            )}
                            {!item.revokedAt && pubState?.state === "unpublished" && (
                              <Badge variant="secondary">{uiText("已上传（未验证）")}</Badge>
                            )}
                            {isUnlocked && (
                              <Badge variant="outline">
                                <LockOpen className="mr-1 h-3 w-3" />
                                {uiText("已解锁")}
                              </Badge>
                            )}
                          </div>
                          <div className="flex flex-wrap items-center gap-1">
                            {!item.revokedAt &&
                              (isUnlocked ? (
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  onClick={() => void lockPGPKey(item.fingerprint)}
                                >
                                  <Lock className="h-3.5 w-3.5" />
                                  {uiText("锁定")}
                                </Button>
                              ) : (
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  disabled={!item.hasPrivateKeyBackup && !hasLocal}
                                  onClick={() => {
                                    setUnlockPassphrase("")
                                    setUnlockTarget(item)
                                  }}
                                >
                                  <LockOpen className="h-3.5 w-3.5" />
                                  {uiText("解锁")}
                                </Button>
                              ))}
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon"
                              className="size-8"
                              aria-label={uiText("复制指纹")}
                              title={uiText("复制指纹")}
                              onClick={() => copyText(item.fingerprint, uiText("指纹"))}
                            >
                              <Copy className="h-4 w-4" />
                            </Button>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon"
                              className="size-8"
                              aria-label={uiText("查看二维码")}
                              title={uiText("查看二维码")}
                              onClick={() =>
                                setQrKey({
                                  title: item.mailboxAddress,
                                  fingerprint: item.fingerprint,
                                  armored: item.publicKeyArmored,
                                })
                              }
                            >
                              <QrCode className="h-4 w-4" />
                            </Button>
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              onClick={() =>
                                downloadTextFile(
                                  `publickey-${item.mailboxAddress}-${item.keyId}.asc`,
                                  item.publicKeyArmored
                                )
                              }
                            >
                              <Download className="h-3.5 w-3.5" />
                              {uiText("公钥")}
                            </Button>
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              onClick={() => setPublishTarget(item)}
                            >
                              {renderPublishButtonContent(item, pubState)}
                            </Button>
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              onClick={async () => {
                                const priv =
                                  item.encryptedPrivateKeyArmored ||
                                  (await getLocalEncryptedPrivateKey(
                                    user.id,
                                    item.mailboxAddress,
                                    item.fingerprint
                                  ))
                                if (!priv) {
                                  toast({ title: uiText("当前设备无加密私钥") })
                                  return
                                }
                                downloadTextFile(
                                  `privatekey-encrypted-${item.mailboxAddress}-${item.keyId}.asc`,
                                  priv
                                )
                              }}
                            >
                              <Download className="h-3.5 w-3.5" />
                              {uiText("私钥")}
                            </Button>
                            {!item.isDefault && !item.revokedAt && (
                              <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                onClick={() =>
                                  updateKeyMutation.mutate({
                                    id: item.id,
                                    payload: { isDefault: true },
                                  })
                                }
                              >
                                {uiText("设为默认")}
                              </Button>
                            )}
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              disabled={backupToggleKeyId !== ""}
                              onClick={() => void handleToggleCloudBackup(item)}
                            >
                              {backupToggleKeyId === item.id && (
                                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                              )}
                              {item.hasPrivateKeyBackup
                                ? uiText("转为仅本地")
                                : uiText("开启云同步")}
                            </Button>
                            {!item.revokedAt && (item.hasPrivateKeyBackup || hasLocal) && (
                              <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                onClick={() => setReencryptTarget(item)}
                              >
                                <KeyRound className="h-3.5 w-3.5" />
                                {uiText("改口令")}
                              </Button>
                            )}
                            {!item.revokedAt && (
                              <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                onClick={() => {
                                  setRevokeCertText("")
                                  setRevokeTarget(item)
                                }}
                              >
                                <ShieldAlert className="h-3.5 w-3.5" />
                                {uiText("吊销")}
                              </Button>
                            )}
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon"
                              className="size-8 text-destructive"
                              aria-label={uiText("删除")}
                              title={uiText("删除")}
                              onClick={() =>
                                setDeleteTarget({
                                  kind: "user",
                                  id: item.id,
                                  label: `${item.mailboxAddress} (${item.keyId})`,
                                  mailboxAddress: item.mailboxAddress,
                                  fingerprint: item.fingerprint,
                                })
                              }
                            >
                              <Trash2 className="h-4 w-4" />
                            </Button>
                          </div>
                        </div>
                        <div className="break-all font-mono text-xs text-muted-foreground">
                          {formatFingerprint(item.fingerprint)}
                        </div>
                        {item.expiresAt && (
                          <div className="text-xs text-muted-foreground">
                            {uiText("有效期至：{0}", [
                              new Date(item.expiresAt).toLocaleDateString(),
                            ])}
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3">
          <CardTitle className="flex items-center gap-2">
            <CheckCircle2 className="h-5 w-5" />
            {uiText("联系人公钥簿")}
          </CardTitle>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setSearchContactOpen(true)}
          >
            <Plus className="h-4 w-4" />
            {uiText("添加公钥")}
          </Button>
        </CardHeader>
        <CardContent className="space-y-3">
          {contactItems.length > 0 && (
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                value={contactFilter}
                onChange={(e) => setContactFilter(e.target.value)}
                placeholder={uiText("搜索已导入联系人（邮箱、备注、指纹、Key ID）")}
                className="pl-9"
              />
            </div>
          )}
          {contactItems.length === 0 ? (
            <div className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
              {uiText("尚未导入任何联系人公钥")}
            </div>
          ) : filteredContactKeys.length === 0 ? (
            <div className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
              {uiText("未匹配到符合条件的联系人公钥")}
            </div>
          ) : (
            filteredContactKeys.map((item: PGPContactKey) => (
              <div key={item.id} className="space-y-2 rounded-md border p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium">{item.email}</span>
                    {item.displayName && (
                      <span className="text-xs text-muted-foreground">{item.displayName}</span>
                    )}
                    <span className="font-mono text-xs text-muted-foreground">{item.keyId}</span>
                    <Badge variant="outline">{algoLabel(item.algorithm)}</Badge>
                    <Badge
                      variant={
                        item.trustStatus === "verified"
                          ? "default"
                          : item.trustStatus === "revoked"
                            ? "destructive"
                            : "secondary"
                      }
                    >
                      {item.trustStatus === "verified"
                        ? uiText("已核验")
                        : item.trustStatus === "revoked"
                          ? uiText("已吊销")
                          : uiText("未核验")}
                    </Badge>
                  </div>
                  <div className="flex flex-wrap items-center gap-1">
                    {item.trustStatus !== "verified" && item.trustStatus !== "revoked" && (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() =>
                          updateContactMutation.mutate({ id: item.id, trustStatus: "verified" })
                        }
                      >
                        {uiText("标记已核验")}
                      </Button>
                    )}
                    {item.trustStatus === "verified" && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() =>
                          updateContactMutation.mutate({ id: item.id, trustStatus: "unverified" })
                        }
                      >
                        {uiText("取消核验")}
                      </Button>
                    )}
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      className="size-8"
                      aria-label={uiText("复制指纹")}
                      title={uiText("复制指纹")}
                      onClick={() => copyText(item.fingerprint, uiText("指纹"))}
                    >
                      <Copy className="h-4 w-4" />
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      className="size-8"
                      aria-label={uiText("导出公钥")}
                      title={uiText("导出公钥")}
                      onClick={() =>
                        downloadTextFile(
                          `contact-${item.email}-${item.keyId}.asc`,
                          item.publicKeyArmored
                        )
                      }
                    >
                      <Download className="h-4 w-4" />
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      className="size-8 text-destructive"
                      aria-label={uiText("删除")}
                      title={uiText("删除")}
                      onClick={() =>
                        setDeleteTarget({
                          kind: "contact",
                          id: item.id,
                          label: `${item.email} (${item.keyId})`,
                        })
                      }
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </div>
                </div>
                <div className="break-all font-mono text-xs text-muted-foreground">
                  {formatFingerprint(item.fingerprint)}
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <GenerateKeyDialog
        open={genOpen}
        onOpenChange={setGenOpen}
        mailboxes={ownedMailboxes}
        userId={user.id}
        defaultStorageMode={storageMode}
        onGenerated={(pair, mailboxAddress) => {
          setGenOpen(false)
          setGeneratedBackup({ pair, mailboxAddress })
          void refreshLocalKeys()
          qc.invalidateQueries({ queryKey: ["pgp-user-keys"] })
        }}
      />

      <Dialog open={!!generatedBackup} onOpenChange={(v) => !v && setGeneratedBackup(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{uiText("请立即备份密钥与吊销证书")}</DialogTitle>
          </DialogHeader>
          {generatedBackup && (
            <div className="space-y-3 text-sm">
              <div className="rounded-md border bg-muted/40 p-3 font-mono text-xs break-all">
                {formatFingerprint(generatedBackup.pair.fingerprint)}
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() =>
                    downloadTextFile(
                      `publickey-${generatedBackup.mailboxAddress}-${generatedBackup.pair.keyId}.asc`,
                      generatedBackup.pair.publicKeyArmored
                    )
                  }
                >
                  <Download className="h-4 w-4" />
                  {uiText("下载公钥 (.asc)")}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() =>
                    downloadTextFile(
                      `privatekey-encrypted-${generatedBackup.mailboxAddress}-${generatedBackup.pair.keyId}.asc`,
                      generatedBackup.pair.encryptedPrivateKeyArmored
                    )
                  }
                >
                  <Download className="h-4 w-4" />
                  {uiText("下载加密私钥 (.asc)")}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() =>
                    downloadTextFile(
                      `revocation-${generatedBackup.mailboxAddress}-${generatedBackup.pair.keyId}.rev`,
                      generatedBackup.pair.revocationCertificate
                    )
                  }
                >
                  <Download className="h-4 w-4" />
                  {uiText("下载吊销证书 (.rev)")}
                </Button>
              </div>
            </div>
          )}
          <DialogFooter>
            <Button type="button" onClick={() => setGeneratedBackup(null)}>
              {uiText("我已妥善备份")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ImportUserKeyDialog
        open={importKeyOpen}
        onOpenChange={setImportKeyOpen}
        mailboxes={ownedMailboxes}
        userId={user.id}
        defaultStorageMode={storageMode}
        onImported={() => {
          setImportKeyOpen(false)
          void refreshLocalKeys()
          qc.invalidateQueries({ queryKey: ["pgp-user-keys"] })
        }}
      />

      <PGPKeySearchDialog
        open={searchContactOpen}
        onOpenChange={setSearchContactOpen}
        existingFingerprints={existingContactFps}
        onImported={() => {
          qc.invalidateQueries({ queryKey: ["pgp-contact-keys"] })
        }}
      />

      <ReencryptKeyDialog
        target={reencryptTarget}
        userId={user.id}
        onOpenChange={(next) => {
          if (!next) setReencryptTarget(null)
        }}
        onUpdated={() => {
          setReencryptTarget(null)
          void refreshLocalKeys()
          qc.invalidateQueries({ queryKey: ["pgp-user-keys"] })
        }}
      />

      <PublishKeyDialog
        target={publishTarget}
        existingState={
          publishTarget ? publishStates[publishTarget.fingerprint.toUpperCase()] : undefined
        }
        onPublished={setPublishState}
        onOpenChange={(next) => {
          if (!next) setPublishTarget(null)
        }}
      />

      <Dialog
        open={!!unlockTarget}
        onOpenChange={(v) => {
          if (!v) {
            setUnlockTarget(null)
            setUnlockPassphrase("")
          }
        }}
      >
        <DialogContent className="sm:max-w-md">
          <form className="space-y-4" onSubmit={handleUnlockSubmit}>
            <DialogHeader>
              <DialogTitle>{uiText("解锁 PGP 私钥")}</DialogTitle>
            </DialogHeader>
            <div className="space-y-2">
              <Label>{unlockTarget?.mailboxAddress}</Label>
              <div className="font-mono text-xs text-muted-foreground">{unlockTarget?.keyId}</div>
              <PasswordInput
                value={unlockPassphrase}
                onChange={(e) => setUnlockPassphrase(e.target.value)}
                placeholder={uiText("输入密钥口令")}
                autoFocus
                required
              />
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  setUnlockTarget(null)
                  setUnlockPassphrase("")
                }}
              >
                {uiText("取消")}
              </Button>
              <Button type="submit">{uiText("解锁")}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={!!qrKey} onOpenChange={(v) => !v && setQrKey(null)}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>{qrKey?.title}</DialogTitle>
          </DialogHeader>
          {qrKey && (
            <div className="flex flex-col items-center gap-4">
              <div className="rounded-lg border bg-white p-3">
                <QRCodeSVG value={`OPENPGP4FPR:${qrKey.fingerprint}`} size={180} />
              </div>
              <div className="break-all text-center font-mono text-xs text-muted-foreground">
                {formatFingerprint(qrKey.fingerprint)}
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>

      <Dialog
        open={!!revokeTarget}
        onOpenChange={(v) => {
          if (!v && !revokePending) setRevokeTarget(null)
        }}
      >
        <DialogContent className="sm:max-w-md">
          <form className="space-y-4" onSubmit={handleRevokeSubmit}>
            <DialogHeader>
              <DialogTitle>{uiText("吊销 OpenPGP 密钥")}</DialogTitle>
            </DialogHeader>
            <div className="space-y-2">
              <Label>{uiText("吊销证书（可选；留空则使用已解锁私钥生成）")}</Label>
              <Textarea
                rows={5}
                className="font-mono text-xs"
                value={revokeCertText}
                onChange={(e) => setRevokeCertText(e.target.value)}
                placeholder={"-----BEGIN PGP PUBLIC KEY BLOCK-----"}
              />
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={revokePending}
                onClick={() => setRevokeTarget(null)}
              >
                {uiText("取消")}
              </Button>
              <Button type="submit" variant="destructive" disabled={revokePending}>
                {revokePending && <Loader2 className="h-4 w-4 animate-spin" />}
                {uiText("确认吊销")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={!!deleteTarget} onOpenChange={(v) => !v && setDeleteTarget(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{uiText("确认删除密钥？")}</DialogTitle>
          </DialogHeader>
          <div className="break-all text-sm text-muted-foreground">{deleteTarget?.label}</div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setDeleteTarget(null)}>
              {uiText("取消")}
            </Button>
            <Button
              type="button"
              variant="destructive"
              onClick={() => {
                if (!deleteTarget) return
                if (deleteTarget.kind === "user") {
                  deleteUserKeyMutation.mutate({
                    id: deleteTarget.id,
                    mailboxAddress: deleteTarget.mailboxAddress || "",
                    fingerprint: deleteTarget.fingerprint || "",
                  })
                } else {
                  deleteContactMutation.mutate(deleteTarget.id)
                }
                setDeleteTarget(null)
              }}
            >
              {uiText("删除")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

function GenerateKeyDialog({
  open,
  onOpenChange,
  mailboxes,
  userId,
  defaultStorageMode,
  onGenerated,
}: {
  open: boolean
  onOpenChange: (v: boolean) => void
  mailboxes: Mailbox[]
  userId: string
  defaultStorageMode: "cloud" | "local"
  onGenerated: (pair: PGPGeneratedKeyPair, mailboxAddress: string) => void
}) {
  useUiLanguage()
  const { toast } = useToast()
  const [mailboxAddress, setMailboxAddress] = React.useState("")
  const [displayName, setDisplayName] = React.useState("")
  const [algorithm, setAlgorithm] = React.useState<PGPKeyAlgorithm>("ecc_curve25519")
  const [expiryDays, setExpiryDays] = React.useState("730")
  const [storageMode, setStorageMode] = React.useState<"cloud" | "local">(defaultStorageMode)
  const [passphrase, setPassphrase] = React.useState("")
  const [confirm, setConfirm] = React.useState("")
  const [pending, setPending] = React.useState(false)

  React.useEffect(() => {
    if (open) {
      setMailboxAddress((cur) => cur || mailboxes[0]?.address || "")
      setStorageMode(defaultStorageMode)
      setPassphrase("")
      setConfirm("")
    }
  }, [open, mailboxes, defaultStorageMode])

  const strength = evaluatePassphraseStrength(passphrase)

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!mailboxAddress) return
    if (passphrase.length < 8) {
      toast({ title: uiText("密钥口令至少 8 位") })
      return
    }
    if (passphrase !== confirm) {
      toast({ title: uiText("两次输入的口令不一致") })
      return
    }
    setPending(true)
    try {
      const pair = await generatePGPKeyPair({
        name: displayName.trim() || mailboxAddress.split("@")[0],
        email: mailboxAddress,
        passphrase,
        algorithm,
        expiryDays: Number(expiryDays) || 0,
      })
      if (storageMode === "local") {
        await saveLocalEncryptedPrivateKey({
          userId,
          mailboxAddress,
          fingerprint: pair.fingerprint,
          encryptedPrivateKeyArmored: pair.encryptedPrivateKeyArmored,
        })
      }
      await api.createPGPUserKey({
        mailboxAddress,
        fingerprint: pair.fingerprint,
        keyId: pair.keyId,
        algorithm: pair.algorithm,
        publicKeyArmored: pair.publicKeyArmored,
        encryptedPrivateKeyArmored: storageMode === "cloud" ? pair.encryptedPrivateKeyArmored : "",
        isDefault: true,
        expiresAt: pair.expiresAt || undefined,
      })
      await unlockPGPPrivateKey(pair.encryptedPrivateKeyArmored, passphrase)
      onGenerated(pair, mailboxAddress)
    } catch (err) {
      toast({ title: uiText("生成密钥失败"), description: errorMessage(err) })
    } finally {
      setPending(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <form className="space-y-4" onSubmit={submit}>
          <DialogHeader>
            <DialogTitle>{uiText("生成 OpenPGP 密钥对")}</DialogTitle>
          </DialogHeader>
          <div className="space-y-2">
            <Label>{uiText("绑定邮箱")}</Label>
            <Select value={mailboxAddress} onValueChange={setMailboxAddress}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {mailboxes.map((mb) => (
                  <SelectItem key={mb.id} value={mb.address}>
                    {mb.address}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-2">
              <Label>{uiText("显示名称")}</Label>
              <Input
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Alice"
              />
            </div>
            <div className="space-y-2">
              <Label>{uiText("加密算法")}</Label>
              <Select value={algorithm} onValueChange={(v) => setAlgorithm(v as PGPKeyAlgorithm)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="ecc_curve25519">{"ECC Curve25519"}</SelectItem>
                  <SelectItem value="rsa_4096">{"RSA-4096"}</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-2">
              <Label>{uiText("有效期")}</Label>
              <Select value={expiryDays} onValueChange={setExpiryDays}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="365">{uiText("1 年")}</SelectItem>
                  <SelectItem value="730">{uiText("2 年")}</SelectItem>
                  <SelectItem value="0">{uiText("永久有效")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label>{uiText("私钥存储")}</Label>
              <Select
                value={storageMode}
                onValueChange={(v) => setStorageMode(v as "cloud" | "local")}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="cloud">{uiText("加密云同步")}</SelectItem>
                  <SelectItem value="local">{uiText("仅本地")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="space-y-2">
            <Label>{uiText("密钥口令（不可找回）")}</Label>
            <PasswordInput
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder={uiText("至少 8 位，建议独立强口令")}
              required
            />
            <div className="flex gap-1">
              {[0, 1, 2, 3].map((i) => (
                <div
                  key={i}
                  className={
                    i < strength
                      ? "h-1.5 flex-1 rounded bg-foreground"
                      : "h-1.5 flex-1 rounded bg-muted"
                  }
                />
              ))}
            </div>
          </div>
          <div className="space-y-2">
            <Label>{uiText("确认密钥口令")}</Label>
            <PasswordInput
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              placeholder={uiText("再次输入密钥口令")}
              required
            />
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {uiText("取消")}
            </Button>
            <Button type="submit" disabled={pending}>
              {pending ? uiText("正在浏览器本地生成...") : uiText("生成密钥")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function ImportUserKeyDialog({
  open,
  onOpenChange,
  mailboxes,
  userId,
  defaultStorageMode,
  onImported,
}: {
  open: boolean
  onOpenChange: (v: boolean) => void
  mailboxes: Mailbox[]
  userId: string
  defaultStorageMode: "cloud" | "local"
  onImported: () => void
}) {
  useUiLanguage()
  const { toast } = useToast()
  const [mailboxAddress, setMailboxAddress] = React.useState("")
  const [armored, setArmored] = React.useState("")
  const [storageMode, setStorageMode] = React.useState<"cloud" | "local">(defaultStorageMode)
  const [isPrivateKey, setIsPrivateKey] = React.useState(false)
  const [pending, setPending] = React.useState(false)

  React.useEffect(() => {
    if (open) {
      setMailboxAddress((cur) => cur || mailboxes[0]?.address || "")
      setStorageMode(defaultStorageMode)
      setArmored("")
      setIsPrivateKey(false)
    }
  }, [open, mailboxes, defaultStorageMode])

  React.useEffect(() => {
    const trimmed = armored.trim()
    if (!trimmed || !trimmed.includes("-----END PGP ")) {
      setIsPrivateKey(false)
      return
    }
    let cancelled = false
    inspectPGPKey(trimmed)
      .then((meta) => {
        if (!cancelled) setIsPrivateKey(meta.isPrivate)
      })
      .catch(() => {
        if (!cancelled) setIsPrivateKey(false)
      })
    return () => {
      cancelled = true
    }
  }, [armored])

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const trimmed = armored.trim()
    if (!trimmed || !mailboxAddress) return
    setPending(true)
    try {
      const meta = await inspectPGPKey(trimmed)
      if (meta.isPrivate && !meta.isEncryptedPrivate) {
        toast({ title: uiText("检测到未加密的明文私钥，已拒绝导入") })
        return
      }
      const pubArmored = meta.isPrivate ? meta.publicKeyArmored || "" : trimmed
      if (!pubArmored) {
        toast({ title: uiText("导入失败，无法从私钥提取公钥") })
        return
      }
      await api.createPGPUserKey({
        mailboxAddress,
        fingerprint: meta.fingerprint,
        keyId: meta.keyId,
        algorithm: meta.algorithm,
        publicKeyArmored: pubArmored,
        encryptedPrivateKeyArmored: meta.isPrivate && storageMode === "cloud" ? trimmed : "",
        expiresAt: meta.expiresAt || undefined,
      })
      if (meta.isPrivate && storageMode === "local") {
        await saveLocalEncryptedPrivateKey({
          userId,
          mailboxAddress,
          fingerprint: meta.fingerprint,
          encryptedPrivateKeyArmored: trimmed,
        })
      }
      toast({ title: uiText("密钥已导入") })
      onImported()
    } catch (err) {
      toast({ title: uiText("导入失败"), description: errorMessage(err) })
    } finally {
      setPending(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <form className="space-y-4" onSubmit={submit}>
          <DialogHeader>
            <DialogTitle>{uiText("导入自有密钥 (.asc)")}</DialogTitle>
          </DialogHeader>
          <div className="space-y-2">
            <Label>{uiText("绑定邮箱")}</Label>
            <Select value={mailboxAddress} onValueChange={setMailboxAddress}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {mailboxes.map((mb) => (
                  <SelectItem key={mb.id} value={mb.address}>
                    {mb.address}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-2">
            <Label>{uiText("ASCII Armored 公钥或加密私钥")}</Label>
            <Textarea
              rows={8}
              className="font-mono text-xs"
              value={armored}
              onChange={(e) => setArmored(e.target.value)}
              placeholder={"-----BEGIN PGP PUBLIC KEY BLOCK-----"}
              required
            />
          </div>
          {isPrivateKey && (
            <div className="space-y-2">
              <Label>{uiText("私钥存储")}</Label>
              <Select
                value={storageMode}
                onValueChange={(v) => setStorageMode(v as "cloud" | "local")}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="cloud">{uiText("加密云同步")}</SelectItem>
                  <SelectItem value="local">{uiText("仅本地")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {uiText("取消")}
            </Button>
            <Button type="submit" disabled={pending}>
              {uiText("导入")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function ReencryptKeyDialog({
  target,
  userId,
  onOpenChange,
  onUpdated,
}: {
  target: PGPUserKey | null
  userId: string
  onOpenChange: (open: boolean) => void
  onUpdated: () => void
}) {
  useUiLanguage()
  const { toast } = useToast()
  const [currentPassphrase, setCurrentPassphrase] = React.useState("")
  const [newPassphrase, setNewPassphrase] = React.useState("")
  const [confirm, setConfirm] = React.useState("")
  const [pending, setPending] = React.useState(false)

  React.useEffect(() => {
    if (target) {
      setCurrentPassphrase("")
      setNewPassphrase("")
      setConfirm("")
    }
  }, [target])

  const strength = evaluatePassphraseStrength(newPassphrase)

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!target) return
    if (newPassphrase.length < 8) {
      toast({ title: uiText("新口令至少 8 位") })
      return
    }
    if (newPassphrase !== confirm) {
      toast({ title: uiText("两次输入的新口令不一致") })
      return
    }
    setPending(true)
    try {
      const localArmored = await getLocalEncryptedPrivateKey(
        userId,
        target.mailboxAddress,
        target.fingerprint
      )
      const sourceArmored = target.encryptedPrivateKeyArmored || localArmored || ""
      if (!sourceArmored) {
        toast({ title: uiText("当前设备未找到加密私钥") })
        return
      }
      const res = await reencryptPGPPrivateKey({
        armoredPrivateKey: sourceArmored,
        currentPassphrase,
        newPassphrase,
        kdf: "argon2",
      })
      if (target.hasPrivateKeyBackup) {
        await api.updatePGPUserKey(target.id, {
          encryptedPrivateKeyArmored: res.encryptedPrivateKeyArmored,
        })
      }
      if (localArmored) {
        await saveLocalEncryptedPrivateKey({
          userId,
          mailboxAddress: target.mailboxAddress,
          fingerprint: target.fingerprint,
          encryptedPrivateKeyArmored: res.encryptedPrivateKeyArmored,
        })
      }
      toast({ title: uiText("私钥口令已修改（公钥与指纹不变）") })
      onUpdated()
    } catch (err) {
      const desc =
        err instanceof Error && /passphrase/i.test(err.message)
          ? uiText("当前口令错误")
          : errorMessage(err)
      toast({ title: uiText("修改私钥口令失败"), description: desc })
    } finally {
      setPending(false)
    }
  }

  return (
    <Dialog open={!!target} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <form className="space-y-4" onSubmit={submit}>
          <DialogHeader>
            <DialogTitle>{uiText("修改私钥口令")}</DialogTitle>
          </DialogHeader>
          {target && (
            <div className="min-w-0 space-y-1 text-xs text-muted-foreground">
              <div className="break-all font-medium text-foreground">{target.mailboxAddress}</div>
              <div className="break-all font-mono">{formatFingerprint(target.fingerprint)}</div>
            </div>
          )}
          <div className="space-y-2">
            <Label>{uiText("当前口令")}</Label>
            <PasswordInput
              value={currentPassphrase}
              onChange={(e) => setCurrentPassphrase(e.target.value)}
              placeholder={uiText("输入当前私钥口令")}
              required
            />
          </div>
          <div className="space-y-2">
            <Label>{uiText("新口令（不可找回）")}</Label>
            <PasswordInput
              value={newPassphrase}
              onChange={(e) => setNewPassphrase(e.target.value)}
              placeholder={uiText("至少 8 位，建议独立强口令")}
              required
            />
            <div className="flex gap-1">
              {[0, 1, 2, 3].map((i) => (
                <div
                  key={i}
                  className={
                    i < strength
                      ? "h-1.5 flex-1 rounded bg-foreground"
                      : "h-1.5 flex-1 rounded bg-muted"
                  }
                />
              ))}
            </div>
          </div>
          <div className="space-y-2">
            <Label>{uiText("确认新口令")}</Label>
            <PasswordInput
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              placeholder={uiText("再次输入新口令")}
              required
            />
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {uiText("取消")}
            </Button>
            <Button type="submit" disabled={pending}>
              {pending ? uiText("正在保存...") : uiText("保存口令")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function PublishKeyDialog({
  target,
  existingState,
  onPublished,
  onOpenChange,
}: {
  target: PGPUserKey | null
  existingState?: PublishKeyState
  onPublished: (fingerprint: string, state: PublishKeyState) => void
  onOpenChange: (open: boolean) => void
}) {
  const [language] = useUiLanguage()
  const { toast } = useToast()
  const [requestVerify, setRequestVerify] = React.useState(true)
  const [pending, setPending] = React.useState(false)
  const [result, setResult] = React.useState<PGPPublishApiResponse | null>(null)

  const publishReqRef = React.useRef(0)
  const activeTargetFpRef = React.useRef("")

  React.useEffect(() => {
    publishReqRef.current += 1
    activeTargetFpRef.current = target ? target.fingerprint.toUpperCase() : ""
    setPending(false)
    if (target) {
      setRequestVerify(!target.revokedAt)
      setResult(null)
    }
  }, [target])

  const localePrefs = React.useMemo(() => {
    if (language === "zh-CN") return ["zh_CN", "en_US"]
    if (language === "zh-TW") return ["zh_TW", "en_US"]
    return ["en_US"]
  }, [language])

  async function doPublish(sendVerify: boolean) {
    if (!target) return
    const reqId = ++publishReqRef.current
    const reqFp = target.fingerprint.toUpperCase()
    const reqAddr = target.mailboxAddress
    const reqRevoked = Boolean(target.revokedAt)
    setPending(true)
    try {
      const res = await api.pgpPublish({
        publicKeyArmored: target.publicKeyArmored,
        requestVerify: sendVerify,
        locale: localePrefs,
      })
      const lowerAddr = reqAddr.trim().toLowerCase()
      const entries = Object.entries(res.status || {})
      const matched = entries.find(([addr]) => addr.trim().toLowerCase() === lowerAddr)
      const rawStatus = matched?.[1] ?? entries[0]?.[1]
      const nextState: PublishKeyStatusValue =
        reqRevoked || rawStatus === "revoked"
          ? "revoked"
          : rawStatus === "published"
            ? "published"
            : rawStatus === "pending" || res.verificationRequested
              ? "pending"
              : "unpublished"
      const now = Date.now()
      onPublished(reqFp, {
        state: nextState,
        updatedAt: now,
        checkedAt: now,
        manageUrl: res.manageUrl || DEFAULT_OPENPGP_MANAGE_URL,
      })
      if (publishReqRef.current !== reqId || activeTargetFpRef.current !== reqFp) return
      setResult(res)
      if (res.verificationRequested) {
        toast({ title: uiText("验证邮件已请求发送，请查收收件箱并点击确认链接。") })
      } else {
        toast({ title: uiText("公钥已上传到 keys.openpgp.org") })
      }
    } catch (err) {
      if (publishReqRef.current !== reqId || activeTargetFpRef.current !== reqFp) return
      toast({ title: uiText("上传失败"), description: errorMessage(err) })
    } finally {
      if (publishReqRef.current === reqId && activeTargetFpRef.current === reqFp) {
        setPending(false)
      }
    }
  }

  const statusEntries = React.useMemo(() => Object.entries(result?.status || {}), [result])
  const hasUnpublished = statusEntries.some(([, st]) => st === "unpublished" || st === "none")
  const safeManageUrl = safeRedirectUrl(result?.manageUrl)
  const safeExistingManageUrl = safeRedirectUrl(
    existingState?.manageUrl || DEFAULT_OPENPGP_MANAGE_URL
  )
  const showExistingState =
    !result && !!existingState && (!target?.revokedAt || existingState.state === "revoked")
  const existingNotice =
    showExistingState && existingState ? existingPublishNotice(existingState.state) : null

  return (
    <Dialog open={!!target} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{uiText("上传公钥到 keys.openpgp.org")}</DialogTitle>
        </DialogHeader>
        {target && (
          <div className="space-y-4">
            <div className="space-y-1 text-xs text-muted-foreground">
              <div className="font-medium text-foreground">{target.mailboxAddress}</div>
              <div className="font-mono">{formatFingerprint(target.fingerprint)}</div>
            </div>
            <div className="rounded-md border bg-muted/30 p-3 text-xs leading-relaxed">
              {uiText(
                "仅上传公钥，绝不上传私钥。完成邮箱验证后，他人可通过邮箱在 keys.openpgp.org 搜索到你的公钥；随时可前往官网管理或取消公开绑定。"
              )}
            </div>
            {target.revokedAt && (
              <div className="flex items-center gap-1.5 text-xs text-destructive">
                <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                <span>{uiText("该密钥已吊销，上传后可将吊销状态同步给公众。")}</span>
              </div>
            )}
            {existingNotice && (
              <div className="space-y-2 rounded-md border p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono">{target.mailboxAddress}</span>
                  <Badge variant={existingNotice.variant} className={existingNotice.className}>
                    {existingNotice.badge}
                  </Badge>
                </div>
                <div className="leading-relaxed text-muted-foreground">
                  {existingNotice.message}
                </div>
              </div>
            )}
            {!result && !showExistingState && !target.revokedAt && (
              <div className="flex items-start gap-2">
                <Checkbox
                  id="pgp-publish-verify"
                  checked={requestVerify}
                  onCheckedChange={(v) => setRequestVerify(v === true)}
                />
                <Label
                  htmlFor="pgp-publish-verify"
                  className="cursor-pointer text-xs font-normal leading-relaxed"
                >
                  {uiText("上传后自动发送邮箱验证邮件（验证后别人才能按邮箱搜到）")}
                </Label>
              </div>
            )}
            {result && (
              <div className="space-y-2 rounded-md border p-3 text-xs">
                {statusEntries.map(([addr, state]) => (
                  <div key={addr} className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono">{addr}</span>
                    <Badge
                      variant={
                        state === "published"
                          ? "default"
                          : state === "revoked"
                            ? "destructive"
                            : "secondary"
                      }
                    >
                      {state === "published"
                        ? uiText("已验证公开")
                        : state === "pending"
                          ? uiText("验证邮件已发送，请查收收件箱")
                          : state === "revoked"
                            ? uiText("已吊销")
                            : uiText("已上传（未验证邮箱）")}
                    </Badge>
                  </div>
                ))}
                {result.verifyError && (
                  <div className="text-amber-600 dark:text-amber-400">
                    {uiText("验证邮件触发失败：{0}", [result.verifyError])}
                  </div>
                )}
              </div>
            )}
            <DialogFooter className="flex-wrap gap-2">
              {result && safeManageUrl && (
                <Button type="button" variant="outline" size="sm" asChild>
                  <a href={safeManageUrl} target="_blank" rel="noreferrer">
                    <ExternalLink className="h-3.5 w-3.5" />
                    {uiText("前往 keys.openpgp.org 管理")}
                  </a>
                </Button>
              )}
              {existingNotice && safeExistingManageUrl && (
                <Button type="button" variant="outline" size="sm" asChild>
                  <a href={safeExistingManageUrl} target="_blank" rel="noreferrer">
                    <ExternalLink className="h-3.5 w-3.5" />
                    {uiText("管理公开绑定")}
                  </a>
                </Button>
              )}
              {result && hasUnpublished && !target.revokedAt && (
                <Button
                  type="button"
                  size="sm"
                  disabled={pending}
                  onClick={() => void doPublish(true)}
                >
                  {pending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  {uiText("发送验证邮件")}
                </Button>
              )}
              {existingNotice && (
                <Button
                  type="button"
                  variant={existingNotice.actionVariant}
                  size="sm"
                  disabled={pending}
                  onClick={() => void doPublish(existingNotice.sendVerify)}
                >
                  {pending ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Upload className="h-3.5 w-3.5" />
                  )}
                  {pending ? uiText("正在上传...") : existingNotice.actionLabel}
                </Button>
              )}
              {!result && !showExistingState && (
                <Button
                  type="button"
                  disabled={pending}
                  onClick={() => void doPublish(requestVerify)}
                >
                  {pending ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <Upload className="h-4 w-4" />
                  )}
                  {pending ? uiText("正在上传...") : uiText("上传到 keys.openpgp.org")}
                </Button>
              )}
              <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
                {uiText("关闭")}
              </Button>
            </DialogFooter>
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}
