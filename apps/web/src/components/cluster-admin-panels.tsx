import * as React from "react"
import {
  Activity,
  Copy,
  HardDrive,
  RefreshCcw,
  Server,
  Settings2,
  Shield,
  Smartphone,
} from "lucide-react"
import type { Domain, GatewayNode } from "@/lib/api"
import { uiMessage, uiText, useLanguage as useUiLanguage } from "@/lib/language"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Separator } from "@/components/ui/separator"
import { useToast } from "@/hooks/use-toast"

function backupTypeLabel(type: string) {
  if (type === "webdav") return "WebDAV"
  if (type === "s3") return "S3"
  if (type === "drive") return "Google Drive"
  return type
}

export function ClusterNodesPanel({
  nodes,
  loading,
  onRefresh,
  onSelectSettingsNode,
  onOpenNodeBackup,
}: {
  nodes: GatewayNode[]
  loading: boolean
  onRefresh: () => void
  onSelectSettingsNode: (nodeId: string, tab: "base" | "smtp" | "storage") => void
  onOpenNodeBackup: (nodeId: string) => void
}) {
  useUiLanguage()

  const onlineCount = nodes.filter((n) => n.healthy).length
  const totalDomains = nodes.reduce((sum, n) => sum + (n.domainCount ?? 0), 0)
  const totalMailboxes = nodes.reduce((sum, n) => sum + (n.mailboxCount ?? 0), 0)
  const controlHost = typeof window !== "undefined" ? window.location.host : ""

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <CardTitle className="flex items-center gap-2">
              <Activity className="h-5 w-5" />
              {uiText("节点状态总览")}
            </CardTitle>
            <Badge
              variant={onlineCount === nodes.length && nodes.length > 0 ? "default" : "secondary"}
            >
              {uiText("{0}/{1} 节点在线", [String(onlineCount), String(nodes.length)])}
            </Badge>
          </div>
          <Button type="button" variant="outline" size="sm" disabled={loading} onClick={onRefresh}>
            <RefreshCcw className={loading ? "h-4 w-4 animate-spin" : "h-4 w-4"} />
            {uiText("刷新状态")}
          </Button>
        </CardHeader>
        <CardContent className="grid gap-3 text-sm sm:grid-cols-3">
          <div className="min-w-0 rounded-lg border bg-muted/20 p-3">
            <div className="text-xs text-muted-foreground">{uiText("统一控制面")}</div>
            <div className="mt-1 break-all font-mono font-medium">{controlHost || "-"}</div>
          </div>
          <div className="rounded-lg border bg-muted/20 p-3">
            <div className="text-xs text-muted-foreground">{uiText("集群活跃域名")}</div>
            <div className="mt-1 text-lg font-semibold">{totalDomains}</div>
          </div>
          <div className="rounded-lg border bg-muted/20 p-3">
            <div className="text-xs text-muted-foreground">{uiText("集群活跃邮箱")}</div>
            <div className="mt-1 text-lg font-semibold">{totalMailboxes}</div>
          </div>
        </CardContent>
      </Card>

      {nodes.length === 0 ? (
        <Card>
          <CardContent className="p-6 text-center text-sm text-muted-foreground">
            {uiText("当前为单节点模式或暂无节点状态数据")}
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          {nodes.map((node) => {
            const host = node.mxHost || node.hostname || "-"
            const bkpCount = node.backupDestinationCount ?? 0
            const bkpActive = node.activeBackupDestinationCount ?? 0
            const bkpTypes = node.backupDestinationTypes || []
            return (
              <Card key={node.id} className="flex flex-col">
                <CardHeader className="space-y-3 pb-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={
                          node.healthy
                            ? "h-2.5 w-2.5 rounded-full bg-emerald-500"
                            : "h-2.5 w-2.5 rounded-full bg-destructive"
                        }
                      />
                      <CardTitle className="text-base">{node.name}</CardTitle>
                      <Badge variant={node.healthy ? "default" : "destructive"}>
                        {node.healthy ? uiText("在线") : uiText("离线")}
                      </Badge>
                      <Badge variant="outline">
                        {node.isPrimary ? uiText("主身份节点") : uiText("独立数据节点")}
                      </Badge>
                    </div>
                    {typeof node.latencyMs === "number" && (
                      <span className="font-mono text-xs text-muted-foreground">
                        {uiText("{0} ms", [String(node.latencyMs)])}
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="secondary">
                      <Shield className="mr-1 h-3 w-3" />
                      {node.transportMode === "direct"
                        ? uiText("同根域直连")
                        : uiText("跨根域隐匿流式 · 零 CORS")}
                    </Badge>
                    {bkpTypes.map((t) => (
                      <Badge key={t} variant="outline">
                        {backupTypeLabel(t)}
                      </Badge>
                    ))}
                  </div>
                </CardHeader>
                <CardContent className="flex flex-1 flex-col justify-between space-y-4">
                  <div className="space-y-3">
                    <div className="grid gap-2 text-sm sm:grid-cols-2">
                      <div className="rounded-md border bg-muted/15 p-2.5">
                        <div className="text-xs text-muted-foreground">{uiText("邮件主机名")}</div>
                        <div className="mt-0.5 break-all font-mono text-xs font-medium">{host}</div>
                      </div>
                      <div className="rounded-md border bg-muted/15 p-2.5">
                        <div className="text-xs text-muted-foreground">{uiText("域名 / 邮箱")}</div>
                        <div className="mt-0.5 text-xs font-medium">
                          {node.domainCount ?? 0} / {node.mailboxCount ?? 0}
                        </div>
                      </div>
                      <div className="rounded-md border bg-muted/15 p-2.5">
                        <div className="text-xs text-muted-foreground">
                          {uiText("Maildir 同步")}
                        </div>
                        <div className="mt-0.5 text-xs font-medium">
                          {!node.healthy
                            ? "-"
                            : node.maildirRunning
                              ? uiText("同步中")
                              : node.maildirSyncHealthy === false
                                ? uiText("异常")
                                : uiText("正常")}
                        </div>
                      </div>
                      <div className="rounded-md border bg-muted/15 p-2.5">
                        <div className="text-xs text-muted-foreground">{uiText("备份地点")}</div>
                        <div className="mt-0.5 text-xs font-medium">
                          {bkpCount > 0
                            ? uiText("已配置 {0} 个（启用 {1}）", [
                                String(bkpCount),
                                String(bkpActive),
                              ])
                            : uiText("未配置")}
                        </div>
                      </div>
                    </div>

                    {node.domains && node.domains.length > 0 && (
                      <div className="space-y-1.5">
                        <div className="text-xs text-muted-foreground">{uiText("托管域名")}</div>
                        <div className="flex flex-wrap gap-1.5">
                          {node.domains.map((domain) => (
                            <Badge key={domain} variant="outline" className="font-mono text-xs">
                              @{domain}
                            </Badge>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="space-y-3 pt-1">
                    <Separator />
                    <div className="flex flex-wrap gap-2">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => onSelectSettingsNode(node.id, "base")}
                      >
                        <Settings2 className="h-3.5 w-3.5" />
                        {uiText("节点设置")}
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => onSelectSettingsNode(node.id, "smtp")}
                      >
                        <Smartphone className="h-3.5 w-3.5" />
                        {uiText("客户端配置")}
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => onOpenNodeBackup(node.id)}
                      >
                        <HardDrive className="h-3.5 w-3.5" />
                        {uiText("管理备份")}
                      </Button>
                    </div>
                  </div>
                </CardContent>
              </Card>
            )
          })}
        </div>
      )}
    </div>
  )
}

type ClientServerEntry = {
  key: string
  name: string
  host: string
  healthy?: boolean
  domains: string[]
}

export function ExternalClientSettingsCard({
  nodes,
  domains,
  fallbackHostname = "",
}: {
  nodes: GatewayNode[]
  domains: Domain[]
  fallbackHostname?: string
}) {
  useUiLanguage()
  const { toast } = useToast()

  const servers = React.useMemo<ClientServerEntry[]>(() => {
    if (nodes.length > 0) {
      return nodes.map((n) => {
        const nodeDomains =
          n.domains && n.domains.length > 0
            ? n.domains
            : domains
                .filter((d) => d.nodeId === n.id)
                .map((d) => d.name)
                .sort((a, b) => a.localeCompare(b))
        return {
          key: n.id,
          name: n.name,
          host: n.mxHost || n.hostname || fallbackHostname || "",
          healthy: n.healthy,
          domains: nodeDomains,
        }
      })
    }
    const host =
      fallbackHostname || (typeof window !== "undefined" ? window.location.hostname : "")
    return [
      {
        key: "default",
        name: uiText("当前邮件服务器"),
        host,
        domains: domains.map((d) => d.name).sort((a, b) => a.localeCompare(b)),
      },
    ]
  }, [nodes, domains, fallbackHostname])

  const copyValue = (value: string, itemLabel: string) => {
    void navigator.clipboard
      .writeText(value)
      .then(() => toast({ title: uiMessage("已复制 {0}", [itemLabel]) }))
      .catch(() => toast({ title: uiText("复制失败") }))
  }

  return (
    <Card>
      <CardHeader className="space-y-1">
        <CardTitle className="flex items-center gap-2">
          <Server className="h-5 w-5" />
          {uiText("外部邮件客户端收发信配置")}
        </CardTitle>
        <div className="text-xs text-muted-foreground">
          {uiText(
            "适用于 Thunderbird、Apple Mail、Outlook、Foxmail 及手机邮件 App。不同域名位于不同节点，请使用对应服务器的域名作为主机地址。"
          )}
        </div>
      </CardHeader>
      <CardContent className="grid gap-4 lg:grid-cols-2">
        {servers.map((srv) => {
          const exampleDomain = srv.domains[0] || "example.com"
          const exampleEmail = `name@${exampleDomain}`
          const hostDisplay = srv.host || uiText("未配置主机名")
          const fullText = [
            `[${srv.name}]`,
            `Server: ${srv.host || "-"}`,
            `IMAP: ${srv.host || "-"} : 993 (SSL/TLS)`,
            `POP3: ${srv.host || "-"} : 995 (SSL/TLS)`,
            `SMTP: ${srv.host || "-"} : 465 (SSL/TLS) / 587 (STARTTLS)`,
            `Username: ${exampleEmail}`,
            `Domains: ${srv.domains.map((d) => `@${d}`).join(", ") || "-"}`,
          ].join("\n")

          const rows = [
            { title: uiText("收/发信服务器"), value: hostDisplay, copyable: srv.host },
            { title: uiText("IMAP 收信（推荐）"), value: "993 · SSL/TLS", copyable: "993" },
            { title: uiText("POP3 收信"), value: "995 · SSL/TLS", copyable: "995" },
            {
              title: uiText("SMTP 发信（推荐）"),
              value: "465 · SSL/TLS / 587 · STARTTLS",
              copyable: "465",
            },
            {
              title: uiText("账号（用户名）"),
              value: uiText("完整邮箱地址，例如 {0}", [exampleEmail]),
              copyable: "",
            },
            {
              title: uiText("密码"),
              value: uiText("该邮箱在「邮箱管理」中设置的独立密码（需开启身份验证）"),
              copyable: "",
            },
          ]

          return (
            <div key={srv.key} className="space-y-3 rounded-lg border bg-muted/15 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold">{srv.name}</span>
                  {srv.healthy !== undefined && (
                    <Badge variant={srv.healthy ? "default" : "destructive"}>
                      {srv.healthy ? uiText("在线") : uiText("离线")}
                    </Badge>
                  )}
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => copyValue(fullText, uiText("全部配置"))}
                >
                  <Copy className="h-3.5 w-3.5" />
                  {uiText("复制全部配置")}
                </Button>
              </div>

              {srv.domains.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-xs text-muted-foreground">{uiText("适用域名：")}</span>
                  {srv.domains.map((domain) => (
                    <Badge key={domain} variant="outline" className="font-mono text-xs">
                      @{domain}
                    </Badge>
                  ))}
                </div>
              )}

              <div className="divide-y rounded-md border bg-background">
                {rows.map((row) => (
                  <div
                    key={row.title}
                    className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                  >
                    <span className="min-w-0 text-muted-foreground">{row.title}</span>
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span className="break-all text-right font-mono">{row.value}</span>
                      {row.copyable && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          className="size-8 shrink-0"
                          aria-label={uiText("复制")}
                          title={uiText("复制")}
                          onClick={() => copyValue(row.copyable, row.title)}
                        >
                          <Copy className="h-3.5 w-3.5" />
                        </Button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )
        })}
      </CardContent>
    </Card>
  )
}
