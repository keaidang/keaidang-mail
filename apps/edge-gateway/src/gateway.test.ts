import test from "node:test"
import assert from "node:assert/strict"
import { handleGatewayRequest, resetGatewayCachesForTest } from "./router.ts"
import { encodeCompositeId, parseCompositeId, prefixIdsDeep, stripIdsDeep } from "./composite-id.ts"
import type { EdgeEnv, KVNamespaceLike } from "./types.ts"

function createMemoryKV(): KVNamespaceLike {
  const store = new Map<string, string>()
  return {
    async get(key) {
      return store.get(key) ?? null
    },
    async put(key, val) {
      store.set(key, val)
    },
    async delete(key) {
      store.delete(key)
    },
  }
}

function makeEnv(withKV = true): EdgeEnv {
  return {
    KEAIDANG_ROUTING_KV: withKV ? createMemoryKV() : undefined,
    NODE_SG_ORIGIN_URL: "https://sg.example.test",
    NODE_SG_GATEWAY_SECRET: "sg-secret-1234567890",
    NODE_SG_NAME: "新加坡节点",
    NODE_US_ORIGIN_URL: "https://us.example.test",
    NODE_US_GATEWAY_SECRET: "us-secret-1234567890",
    NODE_US_NAME: "布法罗节点",
    PRIMARY_AUTH_NODE: "sg",
    EDGE_SESSION_SECRET: "edge-session-master-secret-32bytes!",
    PRESIGN_HMAC_KEY: "presign-secret-32bytes-minimum!",
    USER_IDENTITY_MAP: JSON.stringify({
      "k@9o.pw": { sg: "k@9o.pw", us: "k@cg.ax" },
    }),
  }
}

test("composite-id encode, parse, prefix, and strip roundtrip", () => {
  const known = new Set(["us", "sg"])
  assert.equal(encodeCompositeId("us", "dom_abc"), "us~dom_abc")
  assert.deepEqual(parseCompositeId("sg~msg_123", known), { nodeId: "sg", rawId: "msg_123" })
  assert.equal(parseCompositeId("unknown~msg_123", known), null)

  const prefixed = prefixIdsDeep(
    { items: [{ id: "mbx_1", domainId: "dom_1", localPart: "a!#$%" }] },
    "us",
    "布法罗节点",
    false
  )
  assert.equal(prefixed.items[0].id, "us~mbx_1")
  assert.equal(prefixed.items[0].domainId, "us~dom_1")
  assert.equal(prefixed.items[0].localPart, "a!#$%")
  assert.equal((prefixed.items[0] as Record<string, unknown>).nodeId, "us")

  const stripped = stripIdsDeep({ domainId: "us~dom_1", localPart: "a!#$%" }, known)
  assert.equal(stripped.domainId, "dom_1")
  assert.equal(stripped.localPart, "a!#$%")
})

test("multi-user optional OTP login, node-selected domain creation, unified inbox merge, and presigned attachment", async () => {
  const env = makeEnv(false) // Exercise Zero-KV AES-GCM cookie mode too!
  const calls: Array<{ url: string; method: string; body: string; actAs: string | null }> = []

  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    const method = init?.method || "GET"
    const headers = new Headers(init?.headers)
    // Presigned endpoints verify URL query signature instead of X-Keaidang-Gateway-* headers
    const isPresigned = url.includes("/api/internal/presigned/")
    if (isPresigned) {
      if (url.startsWith("https://us.example.test/api/internal/presigned/attachments/att_999?")) {
        return new Response("US_ATT_BYTES", {
          status: 200,
          headers: {
            "Content-Type": "application/pdf",
            "Content-Disposition": 'inline; filename="secret.pdf"',
          },
        })
      }
      if (url.startsWith("https://sg.example.test/api/internal/presigned/attachments/att_999?")) {
        return new Response("SG_ATT_BYTES", {
          status: 200,
          headers: {
            "Content-Type": "image/png",
            "Content-Disposition": 'inline; filename="pic.png"',
          },
        })
      }
      if (url.startsWith("https://us.example.test/api/internal/presigned/schedule-send?")) {
        assert.ok(url.includes("kind=schedule_send"))
        const streamedBody = init?.body ? await new Response(init.body as BodyInit).text() : ""
        assert.equal(JSON.parse(streamedBody).mailboxId, "mbx_us1")
        return new Response(
          JSON.stringify({ id: "sched_us1", mailboxId: "mbx_us1", draftId: "mail_drf1" }),
          { status: 201, headers: { "Content-Type": "application/json" } }
        )
      }
    }
    const bodyText = init?.body ? new TextDecoder().decode(init.body as Uint8Array) : ""
    calls.push({ url, method, body: bodyText, actAs: headers.get("X-Keaidang-Act-As") })
    // Verify HMAC headers exist on every backend call
    assert.equal(headers.get("X-Keaidang-Gateway-Version"), "1")
    assert.ok(headers.get("X-Keaidang-Gateway-Signature"))

    if (url === "https://sg.example.test/api/auth/login") {
      const req = JSON.parse(bodyText)
      if (!req.challengeToken) {
        return new Response(
          JSON.stringify({ requiresTwoFactor: true, challengeToken: "chl_otp_1" }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        )
      }
      return new Response(
        JSON.stringify({
          user: { id: "usr_k", email: "k@9o.pw", displayName: "K", role: "admin", twoFactorEnabled: true },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }

    if (url === "https://sg.example.test/api/admin/domains" && method === "GET") {
      return new Response(
        JSON.stringify({ items: [{ id: "dom_sg1", name: "9o.pw", status: "active" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://us.example.test/api/admin/domains" && method === "GET") {
      return new Response(
        JSON.stringify({ items: [{ id: "dom_us1", name: "cg.ax", status: "active" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://us.example.test/api/admin/domains" && method === "POST") {
      const req = JSON.parse(bodyText)
      assert.equal(req.nodeId, undefined, "nodeId must be stripped for DisallowUnknownFields()")
      assert.equal(req.name, "new-us.example")
      return new Response(
        JSON.stringify({ id: "dom_newus", name: "new-us.example", status: "active" }),
        { status: 201, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/mail/mailboxes") {
      return new Response(
        JSON.stringify({
          items: [
            { id: "mbx_sg1", address: "k@9o.pw", status: "active" },
            { id: "mbx_sg2", address: "k@ntzt.cn", status: "active" },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://us.example.test/api/mail/mailboxes") {
      return new Response(
        JSON.stringify({
          items: [
            { id: "mbx_us_empty", address: "k@keaidang.top", status: "active" },
            { id: "mbx_us1", address: "k@cg.ax", status: "active" },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://sg.example.test/api/mail/messages")) {
      const u = new URL(url)
      if (u.searchParams.get("mailboxId") === "all") {
        return new Response(JSON.stringify({ error: "mailbox not found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        })
      }
      if (u.searchParams.get("mailboxId") === "mbx_sg2") {
        return new Response(
          JSON.stringify({
            items: [
              { id: "msg_sg2", mailboxId: "mbx_sg2", subject: "SG Extra", receivedAt: "2026-12-26T01:00:00Z" },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        )
      }
      return new Response(
        JSON.stringify({
          items: [{ id: "msg_sg1", mailboxId: "mbx_sg1", subject: "SG Mail", receivedAt: "2026-12-26T02:00:00Z" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://us.example.test/api/mail/messages")) {
      const u = new URL(url)
      if (u.searchParams.get("mailboxId") === "all") {
        return new Response(JSON.stringify({ error: "mailbox not found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        })
      }
      if (u.searchParams.get("mailboxId") === "mbx_us_empty") {
        return new Response(JSON.stringify({ items: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      }
      return new Response(
        JSON.stringify({
          items: [{ id: "msg_us1", mailboxId: "mbx_us1", subject: "US Mail", receivedAt: "2026-12-26T03:00:00Z" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })
  }) as typeof fetch

  try {
    // Step 1: Login step 1 triggers optional OTP challenge
    const step1 = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@9o.pw", password: "secret" }),
      }),
      env,
    })
    assert.equal(step1.status, 200)
    const step1Json = (await step1.json()) as { requiresTwoFactor?: boolean; challengeToken?: string }
    assert.equal(step1Json.requiresTwoFactor, true)

    // Step 2: Submit OTP code -> mints encrypted Edge Session Cookie
    const step2 = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ challengeToken: "chl_otp_1", twoFactorCode: "123456" }),
      }),
      env,
    })
    assert.equal(step2.status, 200)
    const setCookie = step2.headers.get("Set-Cookie") || ""
    assert.ok(setCookie.startsWith("__Host-keaidang_edge_session="))
    const cookieHeader = setCookie.split(";")[0]

    // Step 3: Create domain on US node -> strips nodeId, returns us~dom_newus
    const createDom = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/admin/domains", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader },
        body: JSON.stringify({ name: "new-us.example", nodeId: "us" }),
      }),
      env,
    })
    assert.equal(createDom.status, 201)
    const createdDom = (await createDom.json()) as { id: string; nodeId: string }
    assert.equal(createdDom.id, "us~dom_newus")
    assert.equal(createdDom.nodeId, "us")

    // Step 4: Unified Inbox merges ALL active mailboxes across US + SG ordered by receivedAt DESC
    // (including secondary mailboxes when the oldest mailbox on a node is empty) and maps k@9o.pw -> k@cg.ax on US
    const inbox = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/mail/messages?mailboxId=all&limit=30", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(inbox.status, 200)
    const inboxData = (await inbox.json()) as { items: Array<{ id: string; subject: string }> }
    assert.equal(inboxData.items.length, 3)
    assert.equal(inboxData.items[0].id, "us~msg_us1")
    assert.equal(inboxData.items[1].id, "sg~msg_sg1")
    assert.equal(inboxData.items[2].id, "sg~msg_sg2")
    const usCall = calls.find((c) => c.url.includes("us.example.test/api/mail/messages") && c.url.includes("mailboxId=mbx_us1"))
    assert.equal(usCall?.actAs, "k@cg.ax")

    // Step 5: Cross-root-domain attachment streams 200 with zero Location/origin leak
    const att = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/mail/attachments/us~att_999", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(att.status, 200)
    assert.equal(att.headers.get("Location"), null)
    assert.equal(att.headers.get("Content-Type"), "application/pdf")
    assert.equal(att.headers.get("Content-Disposition"), 'inline; filename="secret.pdf"')
    assert.equal(await att.text(), "US_ATT_BYTES")

    // Step 5b: Same-root-domain attachment downloads 302 directly; ?inline=1 streams 200
    const sameRootDownload = await handleGatewayRequest({
      request: new Request("https://work.example.test/api/mail/attachments/sg~att_999", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(sameRootDownload.status, 302)
    const sgLoc = sameRootDownload.headers.get("Location") || ""
    assert.ok(sgLoc.startsWith("https://sg.example.test/api/internal/presigned/attachments/att_999?"))

    const sameRootInline = await handleGatewayRequest({
      request: new Request("https://work.example.test/api/mail/attachments/sg~att_999?inline=1", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(sameRootInline.status, 200)
    assert.equal(sameRootInline.headers.get("Location"), null)
    assert.equal(await sameRootInline.text(), "SG_ATT_BYTES")

    // Step 6: Cross-root-domain presign-send returns same-origin stream-send URL (no origin leak)
    const schedTicket = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/gateway/presign-send", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader },
        body: JSON.stringify({
          mailboxId: "us~mbx_us1",
          kind: "schedule_send",
          draftId: "us~mail_drf1",
        }),
      }),
      env,
    })
    assert.equal(schedTicket.status, 200)
    const schedTicketText = await schedTicket.text()
    assert.equal(schedTicketText.includes("us.example.test"), false)
    const schedJson = JSON.parse(schedTicketText) as {
      url: string
      mode: string
      nodeId: string
      payloadMailboxId: string
      payloadDraftId: string
    }
    assert.equal(schedJson.mode, "stream")
    assert.equal(schedJson.nodeId, "us")
    assert.equal(schedJson.payloadMailboxId, "mbx_us1")
    assert.equal(schedJson.payloadDraftId, "mail_drf1")
    assert.ok(schedJson.url.startsWith("/api/gateway/stream-send?"))

    // Step 6b: POST /api/gateway/stream-send streams body to US presigned endpoint and prefixes IDs
    const streamedRes = await handleGatewayRequest({
      request: new Request(`https://work.9o.pw${schedJson.url}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader },
        body: JSON.stringify({
          mailboxId: schedJson.payloadMailboxId,
          draftId: schedJson.payloadDraftId,
        }),
      }),
      env,
    })
    assert.equal(streamedRes.status, 201)
    const streamedData = (await streamedRes.json()) as { id: string; mailboxId: string }
    assert.equal(streamedData.id, "us~sched_us1")
    assert.equal(streamedData.mailboxId, "us~mbx_us1")

    // Step 6c: Same-root-domain presign-send returns direct presigned URL
    const directTicket = await handleGatewayRequest({
      request: new Request("https://work.example.test/api/gateway/presign-send", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader },
        body: JSON.stringify({
          mailboxId: "sg~mbx_sg1",
          kind: "send",
        }),
      }),
      env,
    })
    assert.equal(directTicket.status, 200)
    const directJson = (await directTicket.json()) as { url: string; mode: string; nodeId: string }
    assert.equal(directJson.mode, "direct")
    assert.equal(directJson.nodeId, "sg")
    assert.ok(directJson.url.startsWith("https://sg.example.test/api/internal/presigned/send?"))
  } finally {
    globalThis.fetch = origFetch
  }
})

test("idempotent GET retries once with a fresh HMAC nonce on transient 504; POST does not retry", async () => {
  const env = makeEnv(false)
  const nonces: string[] = []
  let getAttempts = 0
  let postAttempts = 0

  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    const method = init?.method || "GET"
    const headers = new Headers(init?.headers)
    if (url === "https://sg.example.test/api/public/settings" && method === "GET") {
      getAttempts++
      nonces.push(headers.get("X-Keaidang-Nonce") || "")
      if (getAttempts === 1) {
        return new Response("timeout", { status: 504 })
      }
      return new Response(JSON.stringify({ siteTitle: "OK" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://sg.example.test/api/auth/login" && method === "POST") {
      postAttempts++
      return new Response("upstream down", { status: 504 })
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })
  }) as typeof fetch

  try {
    const getRes = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/public/settings", { method: "GET" }),
      env,
    })
    assert.equal(getRes.status, 200)
    assert.equal(getAttempts, 2)
    assert.equal(nonces.length, 2)
    assert.notEqual(nonces[0], nonces[1], "retry must mint a brand-new nonce")

    const postRes = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@9o.pw", password: "pw" }),
      }),
      env,
    })
    assert.equal(postRes.status, 504)
    assert.equal(postAttempts, 1, "non-idempotent POST must never auto-retry")
  } finally {
    globalThis.fetch = origFetch
  }
})

test("security boundaries block /api/internal, /api/open, path traversal, and non-admin privilege probes", async () => {
  const env = makeEnv(false)
  let backendCalls = 0
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    const method = init?.method || "GET"
    if (url === "https://sg.example.test/api/auth/login" && method === "POST") {
      return new Response(
        JSON.stringify({
          user: { id: "usr_e", email: "e@9o.pw", displayName: "Regular", role: "user" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://sg.example.test/api/admin/")) {
      return new Response(JSON.stringify({ error: "admin access required" }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      })
    }
    backendCalls++
    return new Response(JSON.stringify({ leaked: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })
  }) as typeof fetch

  try {
    const login = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "e@9o.pw", password: "pw" }),
      }),
      env,
    })
    assert.equal(login.status, 200)
    const cookieHeader = (login.headers.get("Set-Cookie") || "").split(";")[0]
    assert.equal(login.headers.get("X-Content-Type-Options"), "nosniff")
    assert.equal(login.headers.get("X-Frame-Options"), "DENY")

    // 1. /api/internal/* and /api/open/* must NEVER be proxied (404)
    const internalSync = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/internal/users/sync", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader },
        body: JSON.stringify({ email: "e@9o.pw", role: "admin" }),
      }),
      env,
    })
    assert.equal(internalSync.status, 404)

    const internalRelay = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/internal/relay-map", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(internalRelay.status, 404)

    const openApi = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/open/v1/domains", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(openApi.status, 404)

    // 2. Path traversal must be blocked (WHATWG URL normalizes /%2e%2e/ -> /api/internal/* -> 404;
    //    encoded backslash / non-normalized traversal sequences -> 400)
    const traversalNormalized = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/mail/%2e%2e/internal/node-info", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(traversalNormalized.status, 404)

    const traversalRaw = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/mail/foo%2e%2e%2fbar", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(traversalRaw.status, 400)

    // 3. Regular user must get 403 on admin gateway endpoints
    const nodesRes = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/gateway/nodes", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(nodesRes.status, 403)

    const adminAtt = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/admin/attachments/sg~att_1", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(adminAtt.status, 403)

    const adminDomCreate = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/admin/domains", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader },
        body: JSON.stringify({ name: "evil.test", nodeId: "sg" }),
      }),
      env,
    })
    assert.equal(adminDomCreate.status, 403)
    assert.equal(backendCalls, 0, "blocked security probes must never hit backend nodes")

    // 4. Non-admin hitting fan-out admin lists must receive 403, not degraded 200
    const adminOverview = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/admin/overview", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(adminOverview.status, 403)

    const adminDomList = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/admin/domains", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(adminDomList.status, 403)
  } finally {
    globalThis.fetch = origFetch
  }
})

test("cross-node routing fixes: multi-segment path strip, owned=1, primary mailbox resolution, stats, signatures, admin filters, and mapped shadow sync", async () => {
  const env = makeEnv(false)
  const calls: Array<{ url: string; method: string; body: string }> = []
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    const method = init?.method || "GET"
    const body = init?.body ? new TextDecoder().decode(init.body as Uint8Array) : ""
    calls.push({ url, method, body })

    if (url === "https://sg.example.test/api/auth/login") {
      return new Response(
        JSON.stringify({
          user: { id: "usr_k", email: "k@9o.pw", displayName: "K", role: "admin" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://sg.example.test/api/mail/mailboxes")) {
      return new Response(
        JSON.stringify({
          items: [
            { id: "mbx_bang", address: "!@9o.pw", status: "active" },
            { id: "mbx_k9o", address: "k@9o.pw", status: "active" },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://us.example.test/api/mail/mailboxes")) {
      return new Response(
        JSON.stringify({
          items: [{ id: "mbx_kcg", address: "k@cg.ax", status: "active" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://us.example.test/api/me/stats?mailboxId=mbx_kcg") {
      return new Response(JSON.stringify({ totalMessages: 42, unreadMessages: 3 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://sg.example.test/api/me/signatures/default") {
      return new Response(JSON.stringify({ signature: { content: "Best, K" } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/admin/messages?mailboxId=mbx_kcg") {
      return new Response(
        JSON.stringify({ items: [{ id: "msg_u1", mailboxId: "mbx_kcg", subject: "US Admin Hit" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/admin/users?limit=200") {
      return new Response(
        JSON.stringify({
          items: [{ id: "usr_k", email: "k@9o.pw", displayName: "K", role: "admin", disabled: false }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://us.example.test/api/internal/users/sync") {
      return new Response(JSON.stringify({ user: { id: "usr_k_us" } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/admin/mailboxes" && method === "POST") {
      return new Response(JSON.stringify({ id: "mbx_new_us", address: "ops@cg.ax" }), {
        status: 201,
        headers: { "Content-Type": "application/json" },
      })
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })
  }) as typeof fetch

  try {
    const login = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@9o.pw", password: "pw" }),
      }),
      env,
    })
    const cookieHeader = (login.headers.get("Set-Cookie") || "").split(";")[0]

    // 1. Multi-segment composite path strips BOTH messageId and labelId
    const rmLabel = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/mail/messages/us~msg_1/labels/us~lbl_2", {
        method: "DELETE",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(rmLabel.status, 200)
    assert.ok(
      calls.some(
        (c) => c.method === "DELETE" && c.url === "https://us.example.test/api/mail/messages/msg_1/labels/lbl_2"
      )
    )

    // 2. Conflicting node prefixes in path return 400
    const conflict = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/mail/messages/us~msg_1/labels/sg~lbl_2", {
        method: "DELETE",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(conflict.status, 400)

    // 3. GET /api/mail/mailboxes?owned=1 omits virtual "all" and forwards owned=1
    const ownedRes = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/mail/mailboxes?owned=1", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    const ownedData = (await ownedRes.json()) as { items: Array<{ id: string }> }
    assert.equal(ownedData.items.some((m) => m.id === "all"), false)
    assert.ok(calls.some((c) => c.url === "https://sg.example.test/api/mail/mailboxes?owned=1"))

    // 4. presign-send with mailboxId="all" resolves to k@9o.pw (not alphabetical !@9o.pw)
    const presignAll = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/gateway/presign-send", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader },
        body: JSON.stringify({ mailboxId: "all", kind: "send" }),
      }),
      env,
    })
    const presignData = (await presignAll.json()) as { payloadMailboxId: string }
    assert.equal(presignData.payloadMailboxId, "mbx_k9o")

    // 5. /api/me/stats?mailboxId=us~mbx_kcg routes stripped to US
    const statsRes = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/me/stats?mailboxId=us~mbx_kcg", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(statsRes.status, 200)
    const statsData = (await statsRes.json()) as { totalMessages: number }
    assert.equal(statsData.totalMessages, 42)

    // 6. /api/me/signatures/default?mailboxId=us~mbx_kcg drops US mailboxId when querying SG
    const sigRes = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/me/signatures/default?mailboxId=us~mbx_kcg", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(sigRes.status, 200)
    const sigData = (await sigRes.json()) as { signature?: { content?: string } }
    assert.equal(sigData.signature?.content, "Best, K")

    // 7. /api/admin/messages?mailboxId=us~mbx_kcg routes directly to US with stripped mailboxId
    const adminMsgs = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/admin/messages?mailboxId=us~mbx_kcg", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(adminMsgs.status, 200)
    const adminMsgData = (await adminMsgs.json()) as { items: Array<{ id: string }> }
    assert.equal(adminMsgData.items.length, 1)
    assert.equal(adminMsgData.items[0].id, "us~msg_u1")

    // 8. POST /api/admin/mailboxes on US resolves mapped email k@cg.ax when syncing shadow user
    const createMbx = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/admin/mailboxes", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader },
        body: JSON.stringify({ domainId: "us~dom_us1", userId: "usr_k", localPart: "ops" }),
      }),
      env,
    })
    assert.equal(createMbx.status, 201)
    const syncCall = calls.find((c) => c.url === "https://us.example.test/api/internal/users/sync")
    assert.ok(syncCall, "must sync shadow user on secondary node")
    assert.equal((JSON.parse(syncCall.body) as { email: string }).email, "k@cg.ax")
  } finally {
    globalThis.fetch = origFetch
  }
})

test("round-2 hardening: stripIdsDeep whitelist, collision guard, flat user sync, edit mailbox/push mapping, personal routing, stats quotaUsedPct, folder prefixing, admin cursor, and native mailboxId=all fast path", async () => {
  resetGatewayCachesForTest()

  // 1. stripIdsDeep must NEVER mutate arbitrary text fields starting with us~ or sg~
  const known = new Set(["us", "sg"])
  const strippedMsg = stripIdsDeep(
    {
      mailboxId: "us~mbx_1",
      subject: "us~hello world",
      text: "sg~body content",
      html: "<p>us~html</p>",
      folders: [{ id: "us~fld_1", sortOrder: 2 }],
      labelIds: ["sg~lbl_1", "custom-tag"],
    },
    known
  )
  assert.equal(strippedMsg.mailboxId, "mbx_1")
  assert.equal(strippedMsg.subject, "us~hello world")
  assert.equal(strippedMsg.text, "sg~body content")
  assert.equal(strippedMsg.html, "<p>us~html</p>")
  assert.equal(strippedMsg.folders[0].id, "fld_1")
  assert.deepEqual(strippedMsg.labelIds, ["lbl_1", "custom-tag"])

  const env = makeEnv(false)
  const calls: Array<{ url: string; method: string; body: string }> = []
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    const method = init?.method || "GET"
    const body = init?.body ? new TextDecoder().decode(init.body as Uint8Array) : ""
    calls.push({ url, method, body })

    if (url === "https://sg.example.test/api/auth/login") {
      const req = JSON.parse(body) as { email?: string }
      const email = req.email || "k@9o.pw"
      return new Response(
        JSON.stringify({
          user: {
            id: email === "k@9o.pw" ? "usr_k" : "usr_coll",
            email,
            displayName: email,
            role: email === "k@9o.pw" ? "admin" : "user",
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/admin/users/usr_bob" && method === "POST") {
      // Flat User object (matches real Go handleUpdateUser)
      return new Response(
        JSON.stringify({ id: "usr_bob", email: "bob@9o.pw", displayName: "Bob", role: "user", disabled: true }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/admin/users/usr_del" && method === "DELETE") {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://sg.example.test/api/admin/users?limit=200") {
      return new Response(
        JSON.stringify({
          items: [
            { id: "usr_k", email: "k@9o.pw", displayName: "K", role: "admin", disabled: false },
            { id: "usr_del", email: "del@9o.pw", displayName: "Del", role: "user", disabled: false },
            { id: "usr_bob", email: "bob@9o.pw", displayName: "Bob", role: "user", disabled: false },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://us.example.test/api/internal/users/sync") {
      return new Response(JSON.stringify({ user: { id: "usr_us_synced" } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/admin/mailboxes/mbx_u1" && method === "POST") {
      const req = JSON.parse(body) as { userId?: string }
      assert.equal(req.userId, "usr_us_synced", "edit mailbox must map SG userId to US shadow id")
      return new Response(JSON.stringify({ id: "mbx_u1", userId: "usr_us_synced" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/me/mailboxes/mbx_u1/push-requests" && method === "POST") {
      const req = JSON.parse(body) as { toUserId?: string }
      assert.equal(req.toUserId, "usr_us_synced", "push-request must map SG toUserId to US shadow id")
      return new Response(JSON.stringify({ id: "push_1", status: "pending" }), {
        status: 201,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/me/cleanup" && method === "POST") {
      return new Response(JSON.stringify({ ok: true, affected: 3 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/me/signatures/default?mailboxId=mbx_u1") {
      return new Response(JSON.stringify({ signature: { id: "sig_us", content: "US Sig" } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url.startsWith("https://sg.example.test/api/me/stats?mailboxId=all")) {
      return new Response(
        JSON.stringify({
          totalMessages: 10,
          unreadMessages: 2,
          starredMessages: 1,
          attachmentCount: 0,
          attachmentBytes: 0,
          storageBytes: 100,
          quotaBytes: 1000,
          quotaUsedPct: 10,
          byFolder: [{ folder: "Inbox", role: "inbox", count: 10, unread: 2, bytes: 100 }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://us.example.test/api/me/stats?mailboxId=all")) {
      return new Response(
        JSON.stringify({
          totalMessages: 5,
          unreadMessages: 1,
          starredMessages: 0,
          attachmentCount: 0,
          attachmentBytes: 0,
          storageBytes: 50,
          quotaBytes: 500,
          quotaUsedPct: 10,
          byFolder: [{ folder: "Inbox", role: "inbox", count: 5, unread: 1, bytes: 50 }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://us.example.test/api/mail/folders?mailboxId=all")) {
      return new Response(
        JSON.stringify({
          items: [
            { id: "fld_in_u", name: "Inbox", role: "inbox", unreadCount: 1, totalCount: 5 },
            { id: "fld_custom_u", name: "VIP", role: "custom", unreadCount: 1, totalCount: 2 },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://sg.example.test/api/mail/folders?mailboxId=all")) {
      return new Response(
        JSON.stringify({
          items: [{ id: "fld_in_s", name: "Inbox", role: "inbox", unreadCount: 2, totalCount: 10 }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://sg.example.test/api/admin/messages")) {
      return new Response(
        JSON.stringify({
          items: [{ id: "msg_s1", subject: "S1", receivedAt: "2026-12-27T02:00:00Z" }],
          nextCursor: "sg_cur_2",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://us.example.test/api/admin/messages")) {
      return new Response(
        JSON.stringify({
          items: [{ id: "msg_u1", subject: "U1", receivedAt: "2026-12-27T01:00:00Z" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://sg.example.test/api/mail/messages?mailboxId=all")) {
      return new Response(
        JSON.stringify({
          items: [{ id: "msg_s1", mailboxId: "mbx_s1", subject: "S1", receivedAt: "2026-12-27T02:00:00Z" }],
          totalCount: 10,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://us.example.test/api/mail/messages?mailboxId=all")) {
      return new Response(
        JSON.stringify({
          items: [{ id: "msg_u1", mailboxId: "mbx_u1", subject: "U1", receivedAt: "2026-12-27T01:00:00Z" }],
          totalCount: 5,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })
  }) as typeof fetch

  try {
    // 2. Registering mapped target email k@cg.ax on primary node is blocked (403)
    const regCollision = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@cg.ax", password: "Password123!" }),
      }),
      env,
    })
    assert.equal(regCollision.status, 403)

    // 3. Even if an account k@cg.ax existed on SG, it cannot act as k@cg.ax on US (403)
    const collLogin = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@cg.ax", password: "pw" }),
      }),
      env,
    })
    const collCookie = (collLogin.headers.get("Set-Cookie") || "").split(";")[0]
    const collHit = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/me/cleanup", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: collCookie },
        body: JSON.stringify({ mailboxId: "us~mbx_u1", target: "empty-trash" }),
      }),
      env,
    })
    assert.equal(collHit.status, 403)

    // Admin login
    const adminLogin = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@9o.pw", password: "pw" }),
      }),
      env,
    })
    const adminCookie = (adminLogin.headers.get("Set-Cookie") || "").split(";")[0]

    // 4. Flat user update and DELETE pre-lookup both sync to US
    const updUser = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/admin/users/usr_bob", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: adminCookie },
        body: JSON.stringify({ displayName: "Bob", role: "user", disabled: true }),
      }),
      env,
    })
    assert.equal(updUser.status, 200)
    assert.ok(
      calls.some(
        (c) =>
          c.url === "https://us.example.test/api/internal/users/sync" &&
          c.body.includes('"email":"bob@9o.pw"') &&
          c.body.includes('"disabled":true')
      )
    )

    const delUser = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/admin/users/usr_del", {
        method: "DELETE",
        headers: { Cookie: adminCookie },
      }),
      env,
    })
    assert.equal(delUser.status, 200)
    assert.ok(
      calls.some(
        (c) =>
          c.url === "https://us.example.test/api/internal/users/sync" &&
          c.body.includes('"email":"del@9o.pw"') &&
          c.body.includes('"disabled":true')
      )
    )

    // 5. Edit US mailbox & push-request map SG userId/toUserId
    const editMbx = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/admin/mailboxes/us~mbx_u1", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: adminCookie },
        body: JSON.stringify({ userId: "usr_bob", displayName: "Ops", quotaMb: 1024, status: "active" }),
      }),
      env,
    })
    assert.equal(editMbx.status, 200)

    const pushReq = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/me/mailboxes/us~mbx_u1/push-requests", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: adminCookie },
        body: JSON.stringify({ mailboxId: "us~mbx_u1", toUserId: "usr_bob" }),
      }),
      env,
    })
    assert.equal(pushReq.status, 201)

    // 6. Personal cleanup & US default signature route directly to US
    const cleanupRes = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/me/cleanup", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: adminCookie },
        body: JSON.stringify({ mailboxId: "us~mbx_u1", target: "empty-trash" }),
      }),
      env,
    })
    assert.equal(cleanupRes.status, 200)

    const usSig = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/me/signatures/default?mailboxId=us~mbx_u1", {
        method: "GET",
        headers: { Cookie: adminCookie },
      }),
      env,
    })
    const usSigData = (await usSig.json()) as { signature?: { id?: string; content?: string } }
    assert.equal(usSigData.signature?.id, "us~sig_us")
    assert.equal(usSigData.signature?.content, "US Sig")

    // 7. Presign-send rejects cross-node draftId mismatch; Step 13 rejects path-vs-query conflict
    const badPresign = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/gateway/presign-send", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: adminCookie },
        body: JSON.stringify({ mailboxId: "us~mbx_u1", kind: "draft_update", draftId: "sg~drf_1" }),
      }),
      env,
    })
    assert.equal(badPresign.status, 400)

    const pqConflict = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/mail/messages/us~msg_1?mailboxId=sg~mbx_1", {
        method: "GET",
        headers: { Cookie: adminCookie },
      }),
      env,
    })
    assert.equal(pqConflict.status, 400)

    // 8. Unified stats computes exact quotaUsedPct (150/1500 = 10%, NOT 20%) without fake fields
    const statsAll = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/me/stats?mailboxId=all", {
        method: "GET",
        headers: { Cookie: adminCookie },
      }),
      env,
    })
    const statsJson = (await statsAll.json()) as Record<string, unknown>
    assert.equal(statsJson.quotaUsedPct, 10)
    assert.equal("sentMessages" in statsJson, false)
    assert.equal("receivedMessages" in statsJson, false)

    // 9. Unified folders prefixes custom US folder ID
    const flds = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/mail/folders?mailboxId=all", {
        method: "GET",
        headers: { Cookie: adminCookie },
      }),
      env,
    })
    const fldJson = (await flds.json()) as { items: Array<{ id: string; name: string; totalCount: number }> }
    const vip = fldJson.items.find((f) => f.name === "VIP")
    assert.equal(vip?.id, "us~fld_custom_u")
    const inbox = fldJson.items.find((f) => f.name === "Inbox")
    assert.equal(inbox?.totalCount, 15)

    // 10. Admin messages returns merged nextCursor; native mailboxId=all returns totalCount in 2 calls
    const adm = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/admin/messages", {
        method: "GET",
        headers: { Cookie: adminCookie },
      }),
      env,
    })
    const admJson = (await adm.json()) as { items: Array<{ id: string }>; nextCursor?: string }
    assert.equal(admJson.items.length, 2)
    assert.ok(admJson.nextCursor)

    const beforeMsgs = calls.length
    const fastAll = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/mail/messages?mailboxId=all&limit=20", {
        method: "GET",
        headers: { Cookie: adminCookie },
      }),
      env,
    })
    const fastJson = (await fastAll.json()) as { items: Array<{ id: string }>; totalCount?: number }
    assert.equal(fastJson.totalCount, 15)
    assert.equal(calls.length - beforeMsgs, 2, "native mailboxId=all must use 1 call per node")
  } finally {
    globalThis.fetch = origFetch
  }
})

test("PGP endpoints route to primary node and raw message endpoint preserves RFC 822 bytes", async () => {
  const env = makeEnv(false)
  const calls: Array<{ url: string; method: string }> = []
  const rawEml = "From: a@example.com\r\nTo: k@cg.ax\r\nSubject: ...\r\n\r\nciphertext\r\n"
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    const method = init?.method || "GET"
    calls.push({ url, method })
    if (url === "https://sg.example.test/api/auth/login") {
      return new Response(
        JSON.stringify({
          user: { id: "usr_k", email: "k@9o.pw", displayName: "K", role: "admin" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/me/pgp/keys") {
      return new Response(JSON.stringify({ items: [{ id: "pgpk_1", mailboxAddress: "k@9o.pw" }] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/mail/messages/mail_raw1/raw") {
      return new Response(rawEml, {
        status: 200,
        headers: {
          "Content-Type": "message/rfc822",
          "Content-Disposition": 'attachment; filename="message.eml"',
        },
      })
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })
  }) as typeof fetch

  try {
    const login = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@9o.pw", password: "pw" }),
      }),
      env,
    })
    const cookieHeader = (login.headers.get("Set-Cookie") || "").split(";")[0]

    const pgpRes = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/me/pgp/keys", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(pgpRes.status, 200)
    assert.ok(calls.some((c) => c.url === "https://sg.example.test/api/me/pgp/keys"))

    const rawRes = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/mail/messages/us~mail_raw1/raw", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(rawRes.status, 200)
    assert.equal(rawRes.headers.get("Content-Type"), "message/rfc822")
    assert.equal(rawRes.headers.get("Content-Disposition"), 'attachment; filename="message.eml"')
    assert.equal(await rawRes.text(), rawEml)
    assert.ok(calls.some((c) => c.url === "https://us.example.test/api/mail/messages/mail_raw1/raw"))
  } finally {
    globalThis.fetch = origFetch
  }
})
