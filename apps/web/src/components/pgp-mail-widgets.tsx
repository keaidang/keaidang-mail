import * as React from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import {
  Download,
  Eye,
  KeyRound,
  Lock,
  LockOpen,
  Paperclip,
  Plus,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react"
import { MailHtmlFrame } from "@/components/mail-html-frame"
import { PGPKeySearchDialog } from "@/components/pgp-key-search-dialog"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Label } from "@/components/ui/label"
import { PasswordInput } from "@/components/ui/password-input"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { api, type MailMessage, type PGPLookupEntry, type PGPUserKey } from "@/lib/api"
import { uiText, useLanguage as useUiLanguage, type Language } from "@/lib/language"
import {
  decryptIncomingRawMail,
  getUnlockedFingerprints,
  subscribePGPUnlocked,
  unlockPGPPrivateKey,
} from "@/lib/pgp/client"
import { formatFingerprint } from "@/lib/pgp/mime"
import type {
  PGPComposeMode,
  PGPDecryptedAttachment,
  PGPDecryptResult,
  PGPDiscoveredPublicKey,
} from "@/lib/pgp/types"
import { getLocalEncryptedPrivateKey } from "@/lib/pgp/vault"
import { ApiError, errorMessage } from "@/lib/ui-errors"
import { useToast } from "@/hooks/use-toast"

const MAX_INLINE_PREVIEW_BYTES = 25 * 1024 * 1024

export function PGPComposeControls({
  userId,
  senderAddress,
  recipients,
  mode,
  protectSubject,
  sign,
  attachPublicKey,
  hideKeyIds,
  onModeChange,
  onProtectSubjectChange,
  onSignChange,
  onAttachPublicKeyChange,
  onHideKeyIdsChange,
  onResolvedKeysChange,
}: {
  userId: string
  senderAddress: string
  recipients: string[]
  mode: PGPComposeMode
  protectSubject: boolean
  sign: boolean
  attachPublicKey: boolean
  hideKeyIds: boolean
  onModeChange: (next: PGPComposeMode) => void
  onProtectSubjectChange: (next: boolean) => void
  onSignChange: (next: boolean) => void
  onAttachPublicKeyChange: (next: boolean) => void
  onHideKeyIdsChange: (next: boolean) => void
  onResolvedKeysChange: (state: {
    senderKey?: PGPUserKey
    recipientKeys: Record<string, PGPLookupEntry>
    missingRecipients: string[]
  }) => void
}) {
  useUiLanguage()
  const qc = useQueryClient()
  const { toast } = useToast()
  const [unlocked, setUnlocked] = React.useState<string[]>(() => getUnlockedFingerprints())
  const [unlockOpen, setUnlockOpen] = React.useState(false)
  const [passphrase, setPassphrase] = React.useState("")
  const [searchEmail, setSearchEmail] = React.useState<string | null>(null)

  React.useEffect(() => subscribePGPUnlocked(() => setUnlocked(getUnlockedFingerprints())), [])

  const myKeys = useQuery({
    queryKey: ["pgp-user-keys", senderAddress],
    queryFn: () => api.pgpUserKeys(senderAddress),
    enabled: !!senderAddress,
  })
  const senderKey = React.useMemo(() => {
    const valid = (myKeys.data?.items || []).filter((k) => !k.revokedAt)
    return valid.find((k) => k.isDefault) || valid[0]
  }, [myKeys.data?.items])

  const normalizedRecipients = React.useMemo(
    () => Array.from(new Set(recipients.map((r) => r.trim().toLowerCase()).filter(Boolean))),
    [recipients]
  )
  const lookup = useQuery({
    queryKey: ["pgp-lookup", normalizedRecipients.join(",")],
    queryFn: () => api.pgpLookup(normalizedRecipients),
    enabled: mode !== "none" && normalizedRecipients.length > 0,
  })

  const resolvedMap = React.useMemo(() => {
    const map: Record<string, PGPLookupEntry> = {}
    const now = Date.now()
    for (const entry of lookup.data?.items || []) {
      const email = entry.email.toLowerCase()
      const expired = entry.expiresAt ? new Date(entry.expiresAt).getTime() < now : false
      if (entry.trustStatus === "revoked" || expired) continue
      if (!map[email] || entry.trustStatus === "verified") {
        map[email] = entry
      }
    }
    return map
  }, [lookup.data?.items])

  React.useEffect(() => {
    const missing = normalizedRecipients.filter((r) => !resolvedMap[r])
    onResolvedKeysChange({ senderKey, recipientKeys: resolvedMap, missingRecipients: missing })
  }, [resolvedMap, normalizedRecipients, senderKey, onResolvedKeysChange])

  const isEncryptedMode = mode === "mime_encrypted" || mode === "inline_encrypted"
  const senderUnlocked = senderKey ? unlocked.includes(senderKey.fingerprint.toUpperCase()) : false
  const needUnlock = (mode === "mime_signed" || mode === "inline_signed" || sign) && !senderUnlocked

  async function submitUnlock(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!senderKey || !passphrase) return
    try {
      const armored =
        senderKey.encryptedPrivateKeyArmored ||
        (await getLocalEncryptedPrivateKey(userId, senderKey.mailboxAddress, senderKey.fingerprint))
      if (!armored) {
        toast({ title: uiText("当前设备未找到加密私钥，请先导入私钥") })
        return
      }
      await unlockPGPPrivateKey(armored, passphrase)
      setPassphrase("")
      setUnlockOpen(false)
      toast({ title: uiText("私钥已解锁") })
    } catch {
      toast({ title: uiText("口令错误或私钥损坏") })
    }
  }

  return (
    <div className="space-y-2 border-b bg-muted/20 px-4 py-2 sm:px-6">
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex items-center gap-1.5 text-sm font-medium">
          {isEncryptedMode ? (
            <Lock className="h-4 w-4" />
          ) : mode !== "none" ? (
            <ShieldCheck className="h-4 w-4" />
          ) : (
            <LockOpen className="h-4 w-4 text-muted-foreground" />
          )}
          <span className="text-xs">{uiText("PGP 安全")}</span>
        </div>
        <Select value={mode} onValueChange={(v) => onModeChange(v as PGPComposeMode)}>
          <SelectTrigger className="h-8 w-full text-xs sm:w-52">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="none">{uiText("不加密（普通邮件）")}</SelectItem>
            <SelectItem value="mime_encrypted">{uiText("PGP/MIME 加密")}</SelectItem>
            <SelectItem value="mime_signed">{uiText("PGP/MIME 仅签名")}</SelectItem>
            <SelectItem value="inline_encrypted">{uiText("Inline PGP 加密")}</SelectItem>
            <SelectItem value="inline_signed">{uiText("Inline PGP 签名")}</SelectItem>
          </SelectContent>
        </Select>
        {mode !== "none" && (
          <>
            {isEncryptedMode && (
              <>
                <div className="flex items-center gap-1.5">
                  <Checkbox
                    id="pgp-protect-subject"
                    checked={protectSubject}
                    onCheckedChange={(v) => onProtectSubjectChange(v === true)}
                  />
                  <Label
                    htmlFor="pgp-protect-subject"
                    className="cursor-pointer text-xs font-normal"
                  >
                    {uiText("保护主题")}
                  </Label>
                </div>
                <div className="flex items-center gap-1.5">
                  <Checkbox
                    id="pgp-sign-toggle"
                    checked={sign}
                    onCheckedChange={(v) => onSignChange(v === true)}
                  />
                  <Label htmlFor="pgp-sign-toggle" className="cursor-pointer text-xs font-normal">
                    {uiText("数字签名")}
                  </Label>
                </div>
                <div className="flex items-center gap-1.5">
                  <Checkbox
                    id="pgp-hide-keyids"
                    checked={hideKeyIds}
                    onCheckedChange={(v) => onHideKeyIdsChange(v === true)}
                  />
                  <Label htmlFor="pgp-hide-keyids" className="cursor-pointer text-xs font-normal">
                    {uiText("隐藏接收者 Key ID")}
                  </Label>
                </div>
              </>
            )}
            <div className="flex items-center gap-1.5">
              <Checkbox
                id="pgp-attach-pubkey"
                checked={attachPublicKey}
                onCheckedChange={(v) => onAttachPublicKeyChange(v === true)}
              />
              <Label htmlFor="pgp-attach-pubkey" className="cursor-pointer text-xs font-normal">
                {uiText("附加我的公钥")}
              </Label>
            </div>
            {senderKey && needUnlock && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 text-xs"
                onClick={() => {
                  setPassphrase("")
                  setUnlockOpen(true)
                }}
              >
                <KeyRound className="h-3.5 w-3.5" />
                {uiText("解锁发件私钥")}
              </Button>
            )}
            {!senderKey && (
              <Badge variant="destructive">{uiText("当前发件邮箱尚未生成 PGP 密钥")}</Badge>
            )}
          </>
        )}
      </div>
      {mode !== "none" && (
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          {isEncryptedMode && <span>{uiText("已暂停明文草稿自动保存")}</span>}
          {isEncryptedMode &&
            normalizedRecipients.map((email) => {
              const found = resolvedMap[email]
              if (!found) {
                return (
                  <div key={email} className="inline-flex items-center gap-1">
                    <Badge variant="destructive">{uiText("{0}：缺公钥", [email])}</Badge>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-8 px-2.5 text-xs"
                      onClick={() => setSearchEmail(email)}
                    >
                      <Plus className="h-3.5 w-3.5" />
                      {uiText("添加公钥")}
                    </Button>
                  </div>
                )
              }
              return (
                <Badge
                  key={email}
                  variant={found.trustStatus === "verified" ? "default" : "secondary"}
                >
                  {found.trustStatus === "verified"
                    ? uiText("{0}：已核验", [email])
                    : uiText("{0}：未核验", [email])}
                </Badge>
              )
            })}
        </div>
      )}
      <PGPKeySearchDialog
        open={searchEmail !== null}
        onOpenChange={(next) => {
          if (!next) setSearchEmail(null)
        }}
        initialQuery={searchEmail || ""}
        onImported={() => {
          qc.invalidateQueries({ queryKey: ["pgp-lookup"] })
          qc.invalidateQueries({ queryKey: ["pgp-contact-keys"] })
          setSearchEmail(null)
        }}
      />
      <Dialog
        open={unlockOpen}
        onOpenChange={(open) => {
          setUnlockOpen(open)
          if (!open) setPassphrase("")
        }}
      >
        <DialogContent className="sm:max-w-md">
          <form className="space-y-4" onSubmit={submitUnlock}>
            <DialogHeader>
              <DialogTitle>{uiText("解锁发件私钥")}</DialogTitle>
            </DialogHeader>
            <PasswordInput
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder={uiText("输入密钥口令")}
              autoFocus
              required
            />
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  setUnlockOpen(false)
                  setPassphrase("")
                }}
              >
                {uiText("取消")}
              </Button>
              <Button type="submit">{uiText("解锁")}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  )
}

export function PGPMessageReader({
  message,
  userId,
  canDownloadAttachments = true,
  fallback,
}: {
  message: MailMessage
  language: Language
  userId: string
  canDownloadAttachments?: boolean
  fallback: React.ReactNode
}) {
  useUiLanguage()
  const qc = useQueryClient()
  const { toast } = useToast()
  const [unlocked, setUnlocked] = React.useState<string[]>(() => getUnlockedFingerprints())
  const [result, setResult] = React.useState<PGPDecryptResult | null>(null)
  const [loading, setLoading] = React.useState(false)
  const [unlockOpen, setUnlockOpen] = React.useState(false)
  const [selectedKeyId, setSelectedKeyId] = React.useState("")
  const [passphrase, setPassphrase] = React.useState("")
  const [previewAtt, setPreviewAtt] = React.useState<{
    att: PGPDecryptedAttachment
    url: string
    isPdf: boolean
  } | null>(null)

  React.useEffect(() => subscribePGPUnlocked(() => setUnlocked(getUnlockedFingerprints())), [])

  const unlockedKey = unlocked.join(",")
  const isPGP = Boolean(message.pgpType)
  const myKeys = useQuery({
    queryKey: ["pgp-user-keys"],
    queryFn: () => api.pgpUserKeys(),
    enabled: isPGP && unlockOpen,
  })
  const activeUserKeys = React.useMemo(
    () => (myKeys.data?.items || []).filter((k) => !k.revokedAt),
    [myKeys.data?.items]
  )

  React.useEffect(() => {
    if (!isPGP) {
      setResult(null)
      return
    }
    let cancelled = false
    setLoading(true)
    void (async () => {
      try {
        const [rawBytes, lookupRes] = await Promise.all([
          api.messageRaw(message.id),
          api.pgpLookup([message.from]).catch(() => ({ items: [] as PGPLookupEntry[] })),
        ])
        const dec = await decryptIncomingRawMail(rawBytes, lookupRes.items, message.from)
        if (!cancelled) setResult(dec)
      } catch {
        if (!cancelled) {
          setResult({
            isEncrypted: message.pgpType === "encrypted" || message.pgpType === "inline_encrypted",
            isSigned: false,
            bodyText: "",
            bodyHtml: "",
            attachments: [],
            signatureStatus: "none",
            discoveredKeys: [],
            error: "corrupt",
          })
        }
      } finally {
        if (!cancelled) setLoading(false)
      }
    })()
    return () => {
      cancelled = true
    }
  }, [isPGP, message.id, message.from, message.pgpType, unlockedKey])

  React.useEffect(() => {
    return () => {
      if (previewAtt?.url) URL.revokeObjectURL(previewAtt.url)
    }
  }, [previewAtt])

  if (!isPGP) return <>{fallback}</>

  async function handleUnlock(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const chosen = activeUserKeys.find((k) => k.id === selectedKeyId) || activeUserKeys[0]
    if (!chosen || !passphrase) return
    try {
      const armored =
        chosen.encryptedPrivateKeyArmored ||
        (await getLocalEncryptedPrivateKey(userId, chosen.mailboxAddress, chosen.fingerprint))
      if (!armored) {
        toast({ title: uiText("当前设备未找到加密私钥，请先导入私钥") })
        return
      }
      await unlockPGPPrivateKey(armored, passphrase)
      setPassphrase("")
      setUnlockOpen(false)
      toast({ title: uiText("私钥已解锁，正在解密邮件") })
    } catch {
      toast({ title: uiText("口令错误或私钥损坏") })
    }
  }

  function downloadDecryptedAttachment(att: PGPDecryptedAttachment) {
    if (!canDownloadAttachments) {
      toast({ title: uiText("当前权限不允许下载或预览解密附件") })
      return
    }
    const blob = new Blob([att.data as BlobPart], {
      type: att.contentType || "application/octet-stream",
    })
    const url = URL.createObjectURL(blob)
    const link = document.createElement("a")
    link.href = url
    link.download = att.filename || "attachment.bin"
    document.body.appendChild(link)
    link.click()
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 60_000)
  }

  function openPreview(att: PGPDecryptedAttachment) {
    if (!canDownloadAttachments) {
      toast({ title: uiText("当前权限不允许下载或预览解密附件") })
      return
    }
    if (att.sizeBytes > MAX_INLINE_PREVIEW_BYTES) {
      downloadDecryptedAttachment(att)
      return
    }
    const mime = att.contentType.split(";")[0].trim().toLowerCase()
    const isPdf = mime === "application/pdf" || /\.pdf$/i.test(att.filename)
    const imageMime = /^image\/(png|jpeg|gif|webp|bmp)$/.test(mime) ? mime : ""
    if (!isPdf && !imageMime) {
      downloadDecryptedAttachment(att)
      return
    }
    if (isPdf) {
      const magic = new TextDecoder("ascii").decode(att.data.subarray(0, 5))
      if (magic !== "%PDF-") {
        toast({ title: uiText("此文件不是有效的 PDF，无法预览") })
        return
      }
    }
    const blob = new Blob([att.data as BlobPart], { type: isPdf ? "application/pdf" : imageMime })
    setPreviewAtt({ att, url: URL.createObjectURL(blob), isPdf })
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/30 p-3 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          {result?.isEncrypted ? (
            <Badge variant="default">
              <Lock className="mr-1 h-3 w-3" />
              {uiText("已端到端加密")}
            </Badge>
          ) : (
            <Badge variant="secondary">
              <ShieldCheck className="mr-1 h-3 w-3" />
              {uiText("PGP 数字签名")}
            </Badge>
          )}
          {result?.signatureStatus === "valid_verified" && (
            <Badge variant="default">{uiText("签名有效（已核验）")}</Badge>
          )}
          {result?.signatureStatus === "valid_unverified" && (
            <Badge variant="secondary">{uiText("签名有效（未核验公钥）")}</Badge>
          )}
          {result?.signatureStatus === "invalid" && (
            <Badge variant="destructive">
              <ShieldAlert className="mr-1 h-3 w-3" />
              {uiText("签名无效")}
            </Badge>
          )}
          {result?.signatureStatus === "unknown_key" && (
            <Badge variant="outline">
              {uiText("未找到发件人公钥 ({0})", [result.signerKeyId || ""])}
            </Badge>
          )}
          {result?.decryptedByKeyId && (
            <span className="font-mono text-xs text-muted-foreground">
              {uiText("解密密钥：{0}", [result.decryptedByKeyId])}
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {result?.discoveredKeys.map((dk) => (
            <DiscoverKeyImportButton
              key={dk.fingerprint}
              discovered={dk}
              fallbackEmail={message.from}
              onImported={() => qc.invalidateQueries({ queryKey: ["pgp-contact-keys"] })}
            />
          ))}
          {canDownloadAttachments && (
            <Button type="button" variant="ghost" size="sm" asChild>
              <a
                href={`/api/mail/messages/${encodeURIComponent(message.id)}/raw`}
                download="message.eml"
              >
                <Download className="h-3.5 w-3.5" />
                {uiText("原始密文 (.eml)")}
              </a>
            </Button>
          )}
        </div>
      </div>

      {loading && (
        <div className="rounded-lg border p-6 text-center text-sm text-muted-foreground">
          {uiText("正在浏览器本地解密/验签...")}
        </div>
      )}

      {!loading && result?.error === "locked" && (
        <div className="flex flex-col items-center gap-3 rounded-lg border border-dashed p-8 text-center">
          <Lock className="h-8 w-8 text-muted-foreground" />
          <div className="text-sm font-medium">
            {uiText("此邮件已端到端加密，解锁私钥后查看内容")}
          </div>
          <Button
            type="button"
            onClick={() => {
              setPassphrase("")
              setUnlockOpen(true)
            }}
          >
            <LockOpen className="h-4 w-4" />
            {uiText("输入口令解密")}
          </Button>
        </div>
      )}

      {!loading && result?.error === "wrong_key" && (
        <div className="flex flex-col items-center gap-3 rounded-lg border border-destructive/40 bg-destructive/5 p-6 text-center text-sm">
          <ShieldAlert className="h-6 w-6 text-destructive" />
          <div>{uiText("当前已解锁的私钥无法解密此邮件，请解锁对应的收件邮箱私钥。")}</div>
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              setPassphrase("")
              setUnlockOpen(true)
            }}
          >
            {uiText("解锁其他私钥")}
          </Button>
        </div>
      )}

      {!loading && result?.error === "corrupt" && (
        <div className="rounded-lg border border-destructive/40 bg-destructive/5 p-4 text-sm text-destructive">
          {uiText("无法读取或解析原始密文邮件")}
        </div>
      )}

      {!loading && result && !result.error && (
        <>
          {result.subject && (
            <div className="flex items-center gap-2 rounded-md border bg-muted/20 px-3 py-2 text-sm">
              <Lock className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
              <span className="font-medium">{result.subject}</span>
            </div>
          )}
          <MailHtmlFrame bodyHtml={result.bodyHtml} bodyText={result.bodyText} />
          {result.attachments.length > 0 && (
            <div className="mt-4 rounded-lg border p-4">
              <div className="mb-3 font-medium">{uiText("已解密附件")}</div>
              <div className="space-y-2">
                {result.attachments.map((att, idx) => {
                  const mime = att.contentType.split(";")[0].trim().toLowerCase()
                  const canPreview =
                    mime === "application/pdf" ||
                    /\.pdf$/i.test(att.filename) ||
                    /^image\/(png|jpeg|gif|webp|bmp)$/.test(mime)
                  return (
                    <div
                      key={`${att.filename}-${idx}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-md border p-3 text-sm"
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <Paperclip className="h-4 w-4 shrink-0 text-muted-foreground" />
                        <span className="truncate">{att.filename}</span>
                        <span className="text-xs text-muted-foreground">
                          {`${Math.max(1, Math.round(att.sizeBytes / 1024))} KB`}
                        </span>
                      </div>
                      <div className="flex items-center gap-1">
                        {canDownloadAttachments ? (
                          <>
                            {canPreview && (
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                onClick={() => openPreview(att)}
                              >
                                <Eye className="h-3.5 w-3.5" />
                                {uiText("预览")}
                              </Button>
                            )}
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() => downloadDecryptedAttachment(att)}
                            >
                              <Download className="h-3.5 w-3.5" />
                              {uiText("下载")}
                            </Button>
                          </>
                        ) : (
                          <span className="text-xs text-muted-foreground">
                            {uiText("当前权限不允许下载或预览解密附件")}
                          </span>
                        )}
                      </div>
                    </div>
                  )
                })}
              </div>
            </div>
          )}
        </>
      )}

      <Dialog
        open={unlockOpen}
        onOpenChange={(open) => {
          setUnlockOpen(open)
          if (!open) setPassphrase("")
        }}
      >
        <DialogContent className="sm:max-w-md">
          <form className="space-y-4" onSubmit={handleUnlock}>
            <DialogHeader>
              <DialogTitle>{uiText("解锁 PGP 私钥")}</DialogTitle>
            </DialogHeader>
            {activeUserKeys.length > 1 && (
              <Select
                value={selectedKeyId || activeUserKeys[0]?.id || ""}
                onValueChange={setSelectedKeyId}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {activeUserKeys.map((k) => (
                    <SelectItem key={k.id} value={k.id}>
                      {`${k.mailboxAddress} (${k.keyId})`}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
            <PasswordInput
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder={uiText("输入密钥口令")}
              autoFocus
              required
            />
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  setUnlockOpen(false)
                  setPassphrase("")
                }}
              >
                {uiText("取消")}
              </Button>
              <Button type="submit">{uiText("解锁并解密")}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog
        open={!!previewAtt}
        onOpenChange={(v) => {
          if (!v && previewAtt) {
            setPreviewAtt(null)
          }
        }}
      >
        <DialogContent className="sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>{previewAtt?.att.filename}</DialogTitle>
          </DialogHeader>
          {previewAtt &&
            (previewAtt.isPdf ? (
              <iframe
                src={previewAtt.url}
                title={previewAtt.att.filename}
                className="h-[70vh] w-full rounded border"
              />
            ) : (
              <img
                src={previewAtt.url}
                alt={previewAtt.att.filename}
                className="max-h-[70vh] w-full object-contain"
              />
            ))}
        </DialogContent>
      </Dialog>
    </div>
  )
}

function DiscoverKeyImportButton({
  discovered,
  fallbackEmail,
  onImported,
}: {
  discovered: PGPDiscoveredPublicKey
  fallbackEmail: string
  onImported: () => void
}) {
  useUiLanguage()
  const { toast } = useToast()
  const [confirmOpen, setConfirmOpen] = React.useState(false)
  const targetEmail = (discovered.emails[0] || fallbackEmail).toLowerCase()

  async function doImport(confirmDifferent: boolean) {
    try {
      await api.createPGPContactKey({
        email: targetEmail,
        fingerprint: discovered.fingerprint,
        keyId: discovered.keyId,
        algorithm: discovered.algorithm,
        publicKeyArmored: discovered.armored,
        source: discovered.source,
        confirmDifferent,
      })
      toast({ title: uiText("发件人公钥已导入") })
      setConfirmOpen(false)
      onImported()
    } catch (err) {
      if (err instanceof ApiError && err.status === 409 && err.message.includes("different")) {
        setConfirmOpen(true)
        return
      }
      if (err instanceof ApiError && err.status === 409) {
        toast({ title: uiText("该公钥已在公钥簿中") })
        return
      }
      toast({ title: uiText("导入失败"), description: errorMessage(err) })
    }
  }

  return (
    <>
      <Button type="button" variant="outline" size="sm" onClick={() => void doImport(false)}>
        <KeyRound className="h-3.5 w-3.5" />
        {uiText("导入发件人公钥")}
      </Button>
      <Dialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{uiText("发现不同指纹的公钥")}</DialogTitle>
          </DialogHeader>
          <div className="space-y-2 text-sm">
            <div>{uiText("{0} 已存在其他指纹的公钥。", [targetEmail])}</div>
            <div className="break-all rounded border bg-muted/40 p-2 font-mono text-xs">
              {formatFingerprint(discovered.fingerprint)}
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setConfirmOpen(false)}>
              {uiText("取消")}
            </Button>
            <Button type="button" onClick={() => void doImport(true)}>
              {uiText("确认追加此公钥")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}
