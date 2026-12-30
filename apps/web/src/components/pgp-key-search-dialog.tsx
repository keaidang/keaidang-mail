import * as React from "react"
import { AlertTriangle, CheckCircle2, Download, Loader2, Search, ShieldAlert } from "lucide-react"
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
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { api } from "@/lib/api"
import { uiText, useLanguage as useUiLanguage } from "@/lib/language"
import { inspectPGPPublicKeyBundle } from "@/lib/pgp/client"
import { formatFingerprint } from "@/lib/pgp/mime"
import type { PGPDiscoveredRemoteKey, PGPDiscoverSource, PGPKeySource } from "@/lib/pgp/types"
import { ApiError, errorMessage } from "@/lib/ui-errors"
import { useToast } from "@/hooks/use-toast"

const ALL_SOURCES: Array<{ id: PGPDiscoverSource; label: string; defaultOn: boolean }> = [
  { id: "wkd", label: "WKD", defaultOn: true },
  { id: "openpgp", label: "keys.openpgp.org", defaultOn: true },
  { id: "hkp", label: "Ubuntu HKP", defaultOn: false },
  { id: "dane", label: "DANE (DoH)", defaultOn: false },
]

function algoLabel(algo: string) {
  const lower = algo.toLowerCase()
  if (lower.includes("4096")) return "RSA-4096"
  if (lower.includes("rsa")) return algo.toUpperCase()
  if (lower.includes("25519") || lower.includes("eddsa")) return "ECC Curve25519"
  return algo || "OpenPGP"
}

function sourceLabel(src: PGPDiscoverSource) {
  if (src === "wkd") return "WKD"
  if (src === "openpgp") return "keys.openpgp.org"
  if (src === "hkp") return "Ubuntu HKP"
  return "DANE"
}

function pickImportSource(sources: PGPDiscoverSource[]): PGPKeySource {
  if (sources.includes("wkd")) return "wkd"
  if (sources.includes("dane")) return "dane"
  if (sources.includes("openpgp") || sources.includes("hkp")) return "keyserver"
  return "manual"
}

export async function importDiscoveredContactKey(params: {
  key: PGPDiscoveredRemoteKey
  preferredEmail?: string
  confirmDifferent?: boolean
}) {
  const targetEmail = (params.preferredEmail || params.key.emails[0] || "").trim().toLowerCase()
  const payload = {
    email: targetEmail,
    displayName: params.key.name,
    fingerprint: params.key.fingerprint,
    keyId: params.key.keyId,
    algorithm: params.key.algorithm,
    publicKeyArmored: params.key.armored,
    source: pickImportSource(params.key.sources),
    expiresAt: params.key.expiresAt || undefined,
    confirmDifferent: params.confirmDifferent,
  }
  try {
    return await api.createPGPContactKey(payload)
  } catch (err) {
    // Graceful fallback when running against an older v1.5.0 backend container.
    if (err instanceof ApiError && err.status === 400 && err.message.includes("invalid source")) {
      return await api.createPGPContactKey({ ...payload, source: "manual" })
    }
    throw err
  }
}

export function PGPKeySearchDialog({
  open,
  onOpenChange,
  initialQuery = "",
  existingFingerprints,
  onImported,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  initialQuery?: string
  existingFingerprints?: Set<string>
  onImported: (importedEmail: string) => void
}) {
  useUiLanguage()
  const { toast } = useToast()

  const [query, setQuery] = React.useState("")
  const [selectedSources, setSelectedSources] = React.useState<PGPDiscoverSource[]>(() =>
    ALL_SOURCES.filter((s) => s.defaultOn).map((s) => s.id)
  )
  const [loading, setLoading] = React.useState(false)
  const [searchedQuery, setSearchedQuery] = React.useState("")
  const [searchedType, setSearchedType] = React.useState<"email" | "fingerprint" | "keyid" | "">("")
  const [results, setResults] = React.useState<PGPDiscoveredRemoteKey[]>([])
  const [sourceErrors, setSourceErrors] = React.useState<Array<{ source: string; reason: string }>>(
    []
  )
  const [expandedArmor, setExpandedArmor] = React.useState<Record<string, boolean>>({})
  const [importingFp, setImportingFp] = React.useState<string | null>(null)
  const [mismatchFp, setMismatchFp] = React.useState<string | null>(null)
  const [confirmReplace, setConfirmReplace] = React.useState(false)
  const [importedFps, setImportedFps] = React.useState<Set<string>>(() => new Set())
  const autoSearchedRef = React.useRef<string>("")

  const runSearch = React.useCallback(
    async (raw: string, sources: PGPDiscoverSource[]) => {
      const trimmed = raw.trim()
      if (!trimmed) return
      if (sources.length === 0) {
        toast({ title: uiText("请至少选择一个公钥来源") })
        return
      }
      setLoading(true)
      setMismatchFp(null)
      setConfirmReplace(false)
      setSourceErrors([])
      try {
        const res = await api.pgpDiscover(trimmed, sources)
        setSearchedQuery(res.query)
        setSearchedType(res.queryType)
        setSourceErrors(res.errors || [])
        const merged = new Map<string, PGPDiscoveredRemoteKey>()
        for (const item of res.items || []) {
          try {
            const parsedList = await inspectPGPPublicKeyBundle({
              armoredKeys: item.publicKeyArmored,
              keyDataBase64: item.keyDataBase64,
            })
            for (const parsed of parsedList) {
              if (parsed.isPrivate) continue
              const fp = parsed.fingerprint.toUpperCase()
              const prev = merged.get(fp)
              if (prev) {
                if (!prev.sources.includes(item.source)) {
                  prev.sources.push(item.source)
                }
              } else {
                merged.set(fp, {
                  armored: parsed.armored,
                  fingerprint: fp,
                  keyId: parsed.keyId,
                  algorithm: parsed.algorithm,
                  emails: parsed.emails,
                  name: parsed.name,
                  expiresAt: parsed.expiresAt,
                  isRevoked: parsed.isRevoked,
                  sources: [item.source],
                })
              }
            }
          } catch {
            // Skip malformed external key blocks safely.
          }
        }
        setResults(Array.from(merged.values()))
      } catch (err) {
        setResults([])
        toast({ title: uiText("公钥搜索失败"), description: errorMessage(err) })
      } finally {
        setLoading(false)
      }
    },
    [toast]
  )

  React.useEffect(() => {
    if (!open) {
      autoSearchedRef.current = ""
      return
    }
    const nextQ = initialQuery.trim()
    setQuery(nextQ)
    setResults([])
    setSourceErrors([])
    setSearchedQuery("")
    setSearchedType("")
    setMismatchFp(null)
    setConfirmReplace(false)
    setExpandedArmor({})
    setImportedFps(new Set())
    if (nextQ && autoSearchedRef.current !== nextQ) {
      autoSearchedRef.current = nextQ
      const defaults = ALL_SOURCES.filter((s) => s.defaultOn).map((s) => s.id)
      setSelectedSources(defaults)
      void runSearch(nextQ, defaults)
    }
  }, [open, initialQuery, runSearch])

  function toggleSource(id: PGPDiscoverSource, checked: boolean) {
    setSelectedSources((prev) => {
      if (checked) return prev.includes(id) ? prev : [...prev, id]
      return prev.filter((item) => item !== id)
    })
  }

  async function handleImport(item: PGPDiscoveredRemoteKey) {
    const preferredEmail = searchedType === "email" ? searchedQuery : item.emails[0]
    if (!preferredEmail) {
      toast({ title: uiText("该公钥缺少邮箱 UID，请手动导入") })
      return
    }
    const needConfirm = mismatchFp === item.fingerprint
    if (needConfirm && !confirmReplace) {
      toast({ title: uiText("请先勾选确认添加不同指纹的公钥") })
      return
    }
    setImportingFp(item.fingerprint)
    try {
      await importDiscoveredContactKey({
        key: item,
        preferredEmail,
        confirmDifferent: needConfirm && confirmReplace,
      })
      setImportedFps((prev) => new Set([...prev, item.fingerprint]))
      setMismatchFp(null)
      setConfirmReplace(false)
      toast({ title: uiText("联系人公钥已导入") })
      onImported(preferredEmail)
    } catch (err) {
      if (err instanceof ApiError && err.status === 409 && err.message.includes("different")) {
        setMismatchFp(item.fingerprint)
        setConfirmReplace(false)
        toast({ title: uiText("检测到该邮箱已存在不同指纹的公钥，请勾选确认后再添加") })
        return
      }
      if (err instanceof ApiError && err.status === 409) {
        setImportedFps((prev) => new Set([...prev, item.fingerprint]))
        toast({ title: uiText("该公钥已在公钥簿中") })
        return
      }
      toast({ title: uiText("导入失败"), description: errorMessage(err) })
    } finally {
      setImportingFp(null)
    }
  }

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void runSearch(query, selectedSources)
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{uiText("在线搜索 PGP 公钥")}</DialogTitle>
        </DialogHeader>
        <form className="space-y-3" onSubmit={handleSubmit}>
          <div className="flex flex-col gap-2 sm:flex-row">
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={uiText("输入邮箱、40 位指纹或 16 位 Key ID")}
              className="flex-1"
            />
            <Button type="submit" disabled={loading || !query.trim()}>
              {loading ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Search className="h-4 w-4" />
              )}
              {uiText("搜索")}
            </Button>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="text-muted-foreground">{uiText("公钥来源：")}</span>
            {ALL_SOURCES.map((src) => {
              const checked = selectedSources.includes(src.id)
              const boxId = `pgp-discover-src-${src.id}`
              return (
                <div key={src.id} className="flex items-center gap-1.5">
                  <Checkbox
                    id={boxId}
                    checked={checked}
                    onCheckedChange={(v) => toggleSource(src.id, v === true)}
                  />
                  <Label htmlFor={boxId} className="cursor-pointer text-xs font-normal">
                    {src.label}
                  </Label>
                </div>
              )
            })}
          </div>
        </form>

        <div className="space-y-3 pt-1">
          {loading ? (
            <div className="flex items-center justify-center gap-2 rounded-md border p-8 text-sm">
              <Loader2 className="h-4 w-4 animate-spin" />
              <span>{uiText("正在查询公钥来源...")}</span>
            </div>
          ) : searchedQuery && results.length === 0 ? (
            <div className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground">
              {uiText("未找到匹配的 PGP 公钥")}
            </div>
          ) : (
            results.map((item) => {
              const alreadySaved =
                importedFps.has(item.fingerprint) ||
                Boolean(existingFingerprints?.has(item.fingerprint))
              const isExpired =
                item.expiresAt !== null && new Date(item.expiresAt).getTime() < Date.now()
              const emailMismatch =
                searchedType === "email" &&
                !item.emails.some((e) => e.toLowerCase() === searchedQuery.toLowerCase())
              const hkpOnly = item.sources.length === 1 && item.sources[0] === "hkp"
              const expanded = Boolean(expandedArmor[item.fingerprint])
              const showConfirm = mismatchFp === item.fingerprint
              return (
                <div key={item.fingerprint} className="space-y-2 rounded-md border p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {item.sources.map((src) => (
                        <Badge key={src} variant={src === "hkp" ? "secondary" : "default"}>
                          {sourceLabel(src)}
                        </Badge>
                      ))}
                      <Badge variant="outline">{algoLabel(item.algorithm)}</Badge>
                      <span className="font-mono text-xs text-muted-foreground">{item.keyId}</span>
                      {item.isRevoked && <Badge variant="destructive">{uiText("已吊销")}</Badge>}
                      {isExpired && !item.isRevoked && (
                        <Badge variant="destructive">{uiText("已过期")}</Badge>
                      )}
                      {alreadySaved && (
                        <Badge variant="outline">
                          <CheckCircle2 className="mr-1 h-3 w-3" />
                          {uiText("已在公钥簿中")}
                        </Badge>
                      )}
                    </div>
                    <div className="flex items-center gap-1">
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() =>
                          setExpandedArmor((prev) => ({
                            ...prev,
                            [item.fingerprint]: !prev[item.fingerprint],
                          }))
                        }
                      >
                        {expanded ? uiText("收起") : uiText("预览")}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        disabled={
                          alreadySaved ||
                          item.isRevoked ||
                          isExpired ||
                          importingFp === item.fingerprint
                        }
                        onClick={() => void handleImport(item)}
                      >
                        {importingFp === item.fingerprint ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <Download className="h-3.5 w-3.5" />
                        )}
                        {alreadySaved ? uiText("已导入") : uiText("导入公钥")}
                      </Button>
                    </div>
                  </div>
                  <div className="break-all font-mono text-xs text-muted-foreground">
                    {formatFingerprint(item.fingerprint)}
                  </div>
                  <div className="flex flex-wrap gap-2 text-xs">
                    {item.name && <span className="font-medium">{item.name}</span>}
                    {item.emails.length > 0 ? (
                      <span className="text-muted-foreground">{item.emails.join(", ")}</span>
                    ) : (
                      <span className="text-muted-foreground">{uiText("无邮箱 UID")}</span>
                    )}
                    {item.expiresAt && (
                      <span className="text-muted-foreground">
                        {uiText("有效期至：{0}", [new Date(item.expiresAt).toLocaleDateString()])}
                      </span>
                    )}
                  </div>
                  {emailMismatch && (
                    <div className="flex items-center gap-1.5 text-xs text-amber-600 dark:text-amber-400">
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                      <span>{uiText("警告：公钥 UID 与所搜邮箱不一致，请核对指纹")}</span>
                    </div>
                  )}
                  {hkpOnly && (
                    <div className="flex items-center gap-1.5 text-xs text-amber-600 dark:text-amber-400">
                      <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                      <span>{uiText("来源未验证邮箱归属，建议线下核对指纹")}</span>
                    </div>
                  )}
                  {showConfirm && (
                    <div className="flex items-start gap-2 rounded-md border border-destructive/50 bg-destructive/5 p-2.5 text-xs">
                      <Checkbox
                        id={`confirm-diff-${item.keyId}`}
                        checked={confirmReplace}
                        onCheckedChange={(v) => setConfirmReplace(v === true)}
                      />
                      <Label
                        htmlFor={`confirm-diff-${item.keyId}`}
                        className="cursor-pointer font-normal"
                      >
                        {uiText("警告：该联系人已存在其他指纹的公钥，我已核实并确认添加新指纹。")}
                      </Label>
                    </div>
                  )}
                  {expanded && (
                    <pre className="max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">
                      {item.armored}
                    </pre>
                  )}
                </div>
              )
            })
          )}
          {sourceErrors.length > 0 && (
            <div className="text-xs text-muted-foreground">
              {uiText("部分来源查询异常：{0}", [
                sourceErrors.map((e) => `${e.source} (${e.reason})`).join("、"),
              ])}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            {uiText("关闭")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
