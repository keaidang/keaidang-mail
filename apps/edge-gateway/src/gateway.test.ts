import test from "node:test"
import assert from "node:assert/strict"
import { handleGatewayRequest } from "./router.ts"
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

    // Step 5: Attachment download redirects 302 to presigned origin URL
    const att = await handleGatewayRequest({
      request: new Request("https://work.9o.pw/api/mail/attachments/us~att_999", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(att.status, 302)
    const loc = att.headers.get("Location") || ""
    assert.ok(loc.startsWith("https://us.example.test/api/internal/presigned/attachments/att_999?"))
    assert.ok(loc.includes("uid=k%40cg.ax"))

    // Step 6: Presign scheduled send routes to dedicated /presigned/schedule-send endpoint and strips IDs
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
    const schedJson = (await schedTicket.json()) as {
      url: string
      nodeId: string
      payloadMailboxId: string
      payloadDraftId: string
    }
    assert.equal(schedJson.nodeId, "us")
    assert.equal(schedJson.payloadMailboxId, "mbx_us1")
    assert.equal(schedJson.payloadDraftId, "mail_drf1")
    assert.ok(schedJson.url.startsWith("https://us.example.test/api/internal/presigned/schedule-send?"))
    assert.ok(schedJson.url.includes("kind=schedule_send"))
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
