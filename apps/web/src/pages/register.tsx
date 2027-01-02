import { errorMessage } from "@/lib/ui-errors"
import { LanguageSelector } from "@/components/language-selector"
import { uiMessage, uiText, useLanguage as useUiLanguage } from "@/lib/language"
import * as React from "react"
import { Link, Navigate, useNavigate, useSearchParams } from "react-router-dom"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowLeft, ArrowRight, UserPlus } from "lucide-react"
import { api } from "@/lib/api"
import type { PublicDomain } from "@/lib/api"
import { useMe } from "@/hooks/use-me"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { useToast } from "@/hooks/use-toast"
import { PasswordInput } from "@/components/ui/password-input"
import { TurnstileBox } from "@/components/turnstile-box"
import { validatePasswordConfirm } from "@/lib/validation"

export function RegisterPage() {
  useUiLanguage()

  const me = useMe()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const { toast } = useToast()
  const publicSettings = useQuery({ queryKey: ["public-settings"], queryFn: api.publicSettings })
  const linuxDoRegistration = params.get("linuxdo") === "complete"
  const pendingLinuxDo = useQuery({
    queryKey: ["linuxdo-pending-registration"],
    queryFn: api.linuxDoPendingRegistration,
    enabled: linuxDoRegistration,
    retry: false,
  })
  const [turnstileToken, setTurnstileToken] = React.useState("")
  const [domainId, setDomainId] = React.useState("")
  const [inviteCode, setInviteCode] = React.useState("")
  const [verifiedInviteCode, setVerifiedInviteCode] = React.useState("")
  const [inviteDegraded, setInviteDegraded] = React.useState(false)
  const [unlockedDomains, setUnlockedDomains] = React.useState<PublicDomain[]>([])
  const [inviteError, setInviteError] = React.useState("")
  const registeredRef = React.useRef(false)
  const inviteReqRef = React.useRef(0)
  const latestInviteCodeRef = React.useRef("")
  const primaryDomains = React.useMemo(
    () => publicSettings.data?.mailboxDomains || [],
    [publicSettings.data?.mailboxDomains]
  )
  const domains: PublicDomain[] = React.useMemo(() => {
    if (linuxDoRegistration) return pendingLinuxDo.data?.domains || []
    const merged = new Map<string, PublicDomain>()
    for (const d of primaryDomains) merged.set(d.id, d)
    for (const d of unlockedDomains) merged.set(d.id, d)
    return Array.from(merged.values()).sort((a, b) => a.name.localeCompare(b.name))
  }, [linuxDoRegistration, pendingLinuxDo.data?.domains, primaryDomains, unlockedDomains])
  const selectedDomain = domains.find((d) => d.id === domainId)

  const inviteUnlock = useMutation({
    mutationFn: ({ code }: { code: string; reqId: number }) => api.verifyInviteDomains(code),
    onSuccess: (res, { code, reqId }) => {
      const normalized = code.trim().toUpperCase()
      const latestNormalized = latestInviteCodeRef.current.trim().toUpperCase()
      if (reqId !== inviteReqRef.current || normalized !== latestNormalized) return
      const extraDomains = res.domains || []
      const degraded = Boolean(res.degraded)
      setVerifiedInviteCode(normalized)
      setUnlockedDomains(extraDomains)
      setInviteDegraded(degraded)
      setInviteError("")
      const extraCount = extraDomains.length
      if (degraded && extraCount === 0) {
        toast({ title: uiText("部分邮箱后缀暂不可用，可稍后重新验证") })
        return
      }
      toast({
        title:
          extraCount > 0
            ? uiMessage("邀请码有效，已解锁 {0} 个更多邮箱后缀", [extraCount])
            : uiText("邀请码有效"),
      })
    },
    onError: (e, { code, reqId }) => {
      const normalized = code.trim().toUpperCase()
      const latestNormalized = latestInviteCodeRef.current.trim().toUpperCase()
      if (reqId !== inviteReqRef.current || normalized !== latestNormalized) return
      setVerifiedInviteCode("")
      setInviteDegraded(false)
      setUnlockedDomains([])
      setDomainId((current) =>
        current && !primaryDomains.some((d) => d.id === current) ? "" : current
      )
      setInviteError(errorMessage(e))
    },
  })

  const handleInviteChange = (nextVal: string) => {
    setInviteCode(nextVal)
    latestInviteCodeRef.current = nextVal
    inviteReqRef.current += 1
    setInviteError("")
    if (verifiedInviteCode && nextVal.trim().toUpperCase() !== verifiedInviteCode) {
      setVerifiedInviteCode("")
      setInviteDegraded(false)
      setUnlockedDomains([])
      setDomainId((current) =>
        current && !primaryDomains.some((d) => d.id === current) ? "" : current
      )
    }
  }

  const handleUnlockClick = () => {
    const trimmed = inviteCode.trim()
    if (trimmed.length < 4) {
      setInviteError("请输入至少 4 位邀请码")
      return
    }
    if (
      inviteUnlock.isPending ||
      (verifiedInviteCode && trimmed.toUpperCase() === verifiedInviteCode && !inviteDegraded)
    ) {
      return
    }
    const reqId = ++inviteReqRef.current
    latestInviteCodeRef.current = inviteCode
    inviteUnlock.mutate({ code: trimmed, reqId })
  }

  const register = useMutation({
    mutationFn: (form: FormData) => {
      const password = String(form.get("password") || "")
      const confirmPassword = String(form.get("confirmPassword") || "")
      validatePasswordConfirm(password, confirmPassword)

      if (linuxDoRegistration) {
        const localPart = String(form.get("localPart") || "").trim()
        if (!domainId || !selectedDomain || !localPart)
          throw new Error("请选择邮箱域名并填写邮箱前缀")
        return api.linuxDoRegister({
          domainId,
          localPart,
          displayName: String(form.get("displayName") || ""),
          password,
          turnstileToken,
        })
      }

      if (domains.length > 0) {
        if (!domainId || !selectedDomain) throw new Error("请选择邮箱域名")
        const localPart = String(form.get("localPart") || "").trim()
        if (!localPart) throw new Error("请输入邮箱前缀")
        return api.register({
          email: `${localPart}@${selectedDomain.name}`,
          displayName: String(form.get("displayName") || ""),
          password,
          turnstileToken,
          domainId,
          localPart,
          inviteCode: String(form.get("inviteCode") || ""),
        })
      }

      // Fallback: no domains available, use email directly
      return api.register({
        email: String(form.get("email") || ""),
        displayName: String(form.get("displayName") || ""),
        password,
        turnstileToken,
        inviteCode: String(form.get("inviteCode") || ""),
      })
    },
    onSuccess: (data) => {
      registeredRef.current = true
      qc.setQueryData(["me"], data)
      toast({ title: linuxDoRegistration ? "Linux.do 账号注册成功" : "注册成功" })
      navigate("/profile", { replace: true })
      void qc.invalidateQueries({ queryKey: ["me"] })
    },
    onError: (e) => toast({ title: "注册失败", description: errorMessage(e) }),
  })
  const turnstileRequired = !!publicSettings.data?.turnstileEnabled
  if (me.data?.user && !registeredRef.current) return <Navigate to="/" replace />
  return (
    <div className="flex min-h-screen items-center justify-center bg-muted/20 px-4 py-10">
      <div className="w-full max-w-[420px]">
        <div className="mb-7 text-center">
          <div className="flex justify-end">
            <LanguageSelector />
          </div>
          <h1 className="text-3xl font-semibold tracking-tight">
            {publicSettings.data?.siteTitle || "Keaidang Mail"}
          </h1>
        </div>
        <div className="rounded-lg border bg-background p-6 shadow-sm sm:p-7">
          <div className="mb-6 flex items-center gap-2 text-sm font-medium text-muted-foreground">
            <UserPlus className="h-4 w-4" />
            {linuxDoRegistration ? uiText("补全 Linux.do 注册信息") : uiText("注册账号")}
          </div>
          {linuxDoRegistration && pendingLinuxDo.isLoading ? (
            <div className="rounded-md bg-muted/40 px-4 py-3 text-center text-sm text-muted-foreground">
              {uiText("正在加载已验证的 Linux.do 账号...")}
            </div>
          ) : linuxDoRegistration && pendingLinuxDo.isError ? (
            <div className="space-y-5">
              <div className="rounded-md bg-muted/40 px-4 py-3 text-center text-sm text-muted-foreground">
                {uiText(errorMessage(pendingLinuxDo.error))}
              </div>
              <Button type="button" variant="outline" className="h-11 w-full text-base" asChild>
                <Link to="/login">
                  <ArrowLeft className="h-4 w-4" />
                  {uiText("重新登录")}
                </Link>
              </Button>
            </div>
          ) : linuxDoRegistration && pendingLinuxDo.isSuccess && domains.length === 0 ? (
            <div className="space-y-5">
              <div className="rounded-md bg-muted/40 px-4 py-3 text-center text-sm text-muted-foreground">
                {uiText("当前没有可用于注册的邮箱域名")}
              </div>
              <Button type="button" variant="outline" className="h-11 w-full text-base" asChild>
                <Link to="/login">
                  <ArrowLeft className="h-4 w-4" />
                  {uiText("返回登录")}
                </Link>
              </Button>
            </div>
          ) : !linuxDoRegistration && publicSettings.isError ? (
            <div className="space-y-5">
              <div
                role="alert"
                className="rounded-md bg-muted/40 px-4 py-3 text-center text-sm text-destructive"
              >
                {uiText("加载注册配置失败，请重试")}
              </div>
              <Button
                type="button"
                variant="outline"
                className="h-11 w-full text-base"
                disabled={publicSettings.isFetching}
                onClick={() => void publicSettings.refetch()}
              >
                {uiText("重试")}
              </Button>
            </div>
          ) : !linuxDoRegistration &&
            publicSettings.isSuccess &&
            !publicSettings.data.openRegistration &&
            !publicSettings.data.inviteRegistrationEnabled ? (
            <div className="space-y-5">
              <div className="rounded-md bg-muted/40 px-4 py-3 text-center text-sm text-muted-foreground">
                {uiText("当前未开放注册")}
              </div>
              <Button type="button" variant="outline" className="h-11 w-full text-base" asChild>
                <Link to="/login">
                  <ArrowLeft className="h-4 w-4" />
                  {uiText("返回登录")}
                </Link>
              </Button>
            </div>
          ) : (
            <form
              className="space-y-5"
              onSubmit={(e) => {
                e.preventDefault()
                if (turnstileRequired && !turnstileToken) {
                  toast({ title: "请先完成人机验证" })
                  return
                }
                register.mutate(new FormData(e.currentTarget))
              }}
            >
              {linuxDoRegistration && pendingLinuxDo.data && (
                <div className="rounded-md bg-muted/40 px-4 py-3 text-sm text-muted-foreground">
                  {uiText("已验证 Linux.do 用户{0}", [" "])}
                  <span className="font-medium text-foreground">
                    @{pendingLinuxDo.data.username}
                  </span>
                </div>
              )}
              {!linuxDoRegistration && publicSettings.data?.inviteRegistrationEnabled && (
                <div className="space-y-2">
                  <Label htmlFor="inviteCode" className="text-sm font-medium">
                    {uiText("邀请码")}
                  </Label>
                  <div className="flex gap-2">
                    <Input
                      id="inviteCode"
                      name="inviteCode"
                      autoComplete="off"
                      required={!publicSettings.data.openRegistration}
                      value={inviteCode}
                      onChange={(e) => handleInviteChange(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault()
                          handleUnlockClick()
                        }
                      }}
                      className="h-11 font-mono text-base uppercase"
                      placeholder={uiText("请输入邀请码")}
                    />
                    <Button
                      type="button"
                      variant="outline"
                      className="h-11 shrink-0"
                      disabled={inviteUnlock.isPending || inviteCode.trim().length < 4}
                      onClick={handleUnlockClick}
                    >
                      {inviteUnlock.isPending ? uiText("验证中...") : uiText("验证解锁")}
                    </Button>
                  </div>
                  {inviteError ? (
                    <p role="alert" className="text-xs text-destructive">
                      {uiText(inviteError)}
                    </p>
                  ) : verifiedInviteCode ? (
                    inviteDegraded && unlockedDomains.length === 0 ? (
                      <p aria-live="polite" className="text-xs text-amber-700 dark:text-amber-400">
                        {uiText("部分邮箱后缀暂不可用，可稍后重新验证")}
                      </p>
                    ) : (
                      <p
                        aria-live="polite"
                        className="text-xs text-emerald-700 dark:text-emerald-400"
                      >
                        {unlockedDomains.length > 0
                          ? uiText("邀请码有效，已解锁 {0} 个更多邮箱后缀", [
                              unlockedDomains.length,
                            ])
                          : uiText("邀请码有效")}
                      </p>
                    )
                  ) : (
                    <p className="text-xs text-muted-foreground">
                      {uiText("先验证邀请码可解锁全部可用邮箱后缀")}
                    </p>
                  )}
                </div>
              )}
              {domains.length > 0 ? (
                <div className="space-y-2">
                  <Label htmlFor="localPart" className="text-sm font-medium">
                    {uiText("邮箱地址")}
                  </Label>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-[minmax(0,1fr)_165px]">
                    <Input
                      id="localPart"
                      name="localPart"
                      className="h-11 text-base"
                      placeholder={uiText("邮箱前缀")}
                      required
                    />
                    <Select value={domainId} onValueChange={setDomainId} required>
                      <SelectTrigger className="h-11" aria-label={uiText("选择域名")}>
                        <SelectValue placeholder={uiText("选择域名")} />
                      </SelectTrigger>
                      <SelectContent>
                        {domains.map((d) => (
                          <SelectItem key={d.id} value={d.id}>
                            {d.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>
              ) : (
                <div className="space-y-2">
                  <Label htmlFor="email" className="text-sm font-medium">
                    {uiText("邮箱")}
                  </Label>
                  <Input
                    id="email"
                    name="email"
                    type="email"
                    autoComplete="username"
                    required
                    className="h-11 text-base"
                  />
                </div>
              )}
              <div className="space-y-2">
                <Label htmlFor="displayName" className="text-sm font-medium">
                  {uiText("显示名称")}
                </Label>
                <Input
                  id="displayName"
                  name="displayName"
                  autoComplete="name"
                  defaultValue={linuxDoRegistration ? pendingLinuxDo.data?.displayName : ""}
                  className="h-11 text-base"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="password" className="text-sm font-medium">
                  {uiText("密码")}
                </Label>
                <PasswordInput
                  id="password"
                  name="password"
                  autoComplete="new-password"
                  minLength={8}
                  required
                  className="h-11 text-base"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="confirmPassword" className="text-sm font-medium">
                  {uiText("确认密码")}
                </Label>
                <PasswordInput
                  id="confirmPassword"
                  name="confirmPassword"
                  autoComplete="new-password"
                  minLength={8}
                  required
                  className="h-11 text-base"
                />
              </div>
              {turnstileRequired && (
                <TurnstileBox
                  siteKey={publicSettings.data?.turnstileSiteKey || ""}
                  onToken={setTurnstileToken}
                />
              )}
              <Button
                className="h-11 w-full text-base"
                disabled={
                  register.isPending ||
                  publicSettings.isLoading ||
                  (linuxDoRegistration && pendingLinuxDo.isLoading)
                }
              >
                {register.isPending
                  ? uiText("注册中...")
                  : linuxDoRegistration
                    ? uiText("完成注册")
                    : uiText("注册")}
                {!register.isPending && <ArrowRight className="h-4 w-4" />}
              </Button>
            </form>
          )}
        </div>
        {!linuxDoRegistration &&
          !(
            publicSettings.isSuccess &&
            !publicSettings.data.openRegistration &&
            !publicSettings.data.inviteRegistrationEnabled
          ) && (
            <div className="mt-5 flex items-center justify-center gap-2 text-sm text-muted-foreground">
              <span>{uiText("已有账号？")}</span>
              <Button type="button" variant="link" className="h-auto px-0 text-sm" asChild>
                <Link to="/login">{uiText("返回登录")}</Link>
              </Button>
            </div>
          )}
      </div>
    </div>
  )
}
