import test from "node:test"
import assert from "node:assert/strict"
import { handleGatewayRequest, resetGatewayCachesForTest } from "./router.ts"
import {
  BACKUP_EXTERNAL_ID_FIELDS,
  BACKUP_MAP_KEY_FIELDS,
  collectCompositeNodeIdsDeep,
  encodeCompositeId,
  parseCompositeId,
  prefixIdsDeep,
  stripIdsDeep,
} from "./composite-id.ts"
import { createEdgeSession, readEdgeSession, revokeAllUserSessions } from "./session.ts"
import {
  hmacSha256Hex,
  sha256Hex,
  signGatewayHeaders,
  signPresignedAttachmentURL,
  signPresignedSendURL,
} from "./signer.ts"
import {
  getKV,
  loadNodesFromEnv,
  loadUserIdentityMap,
  loadUserIdentityMapWithStatus,
  resolveAuthorizedActAsEmail,
  type EdgeEnv,
  type KVNamespaceLike,
} from "./types.ts"
import {
  checkPGPRateLimit,
  resetPGPRateLimitsForTest,
  zBase32Encode,
  parseDiscoverQuery,
  discoverPGPPublicKeys,
  validatePublicArmor,
} from "./pgp-discover.ts"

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
    NODE_SG_NAME: "Node A",
    NODE_US_ORIGIN_URL: "https://us.example.test",
    NODE_US_GATEWAY_SECRET: "us-secret-1234567890",
    NODE_US_NAME: "Node B",
    PRIMARY_AUTH_NODE: "sg",
    EDGE_SESSION_SECRET: "edge-session-master-secret-32bytes!",
    PRESIGN_HMAC_KEY: "presign-secret-32bytes-minimum!",
    USER_IDENTITY_MAP: JSON.stringify({
      "k@alpha.test": { sg: "k@alpha.test", us: "k@beta.test" },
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
    "Node B",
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
          user: { id: "usr_k", email: "k@alpha.test", displayName: "K", role: "admin", twoFactorEnabled: true },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }

    if (url === "https://sg.example.test/api/me" && method === "GET") {
      return new Response(
        JSON.stringify({ user: { id: "usr_k", email: "k@alpha.test", role: "admin", disabled: false } }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/admin/domains" && method === "GET") {
      return new Response(
        JSON.stringify({ items: [{ id: "dom_sg1", name: "alpha.test", status: "active" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://us.example.test/api/admin/domains" && method === "GET") {
      return new Response(
        JSON.stringify({ items: [{ id: "dom_us1", name: "beta.test", status: "active" }] }),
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
            { id: "mbx_sg1", address: "k@alpha.test", status: "active" },
            { id: "mbx_sg2", address: "k@gamma.test", status: "active" },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://us.example.test/api/mail/mailboxes") {
      return new Response(
        JSON.stringify({
          items: [
            { id: "mbx_us_empty", address: "k@delta.test", status: "active" },
            { id: "mbx_us1", address: "k@beta.test", status: "active" },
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
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@alpha.test", password: "secret" }),
      }),
      env,
    })
    assert.equal(step1.status, 200)
    const step1Json = (await step1.json()) as { requiresTwoFactor?: boolean; challengeToken?: string }
    assert.equal(step1Json.requiresTwoFactor, true)

    // Step 2: Submit OTP code -> mints encrypted Edge Session Cookie
    const step2 = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/login", {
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
      request: new Request("https://work.alpha.test/api/admin/domains", {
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
    // (including secondary mailboxes when the oldest mailbox on a node is empty) and maps k@alpha.test -> k@beta.test on US
    const inbox = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/messages?mailboxId=all&limit=30", {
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
    assert.equal(usCall?.actAs, "k@beta.test")

    // Step 5: Cross-root-domain attachment streams 200 with zero Location/origin leak
    const att = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/attachments/us~att_999", {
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
      request: new Request("https://work.alpha.test/api/gateway/presign-send", {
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
      request: new Request(`https://work.alpha.test${schedJson.url}`, {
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
      request: new Request("https://work.alpha.test/api/public/settings", { method: "GET" }),
      env,
    })
    assert.equal(getRes.status, 200)
    assert.equal(getAttempts, 2)
    assert.equal(nonces.length, 2)
    assert.notEqual(nonces[0], nonces[1], "retry must mint a brand-new nonce")

    const postRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@alpha.test", password: "pw" }),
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
          user: { id: "usr_e", email: "e@alpha.test", displayName: "Regular", role: "user" },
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
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "e@alpha.test", password: "pw" }),
      }),
      env,
    })
    assert.equal(login.status, 200)
    const cookieHeader = (login.headers.get("Set-Cookie") || "").split(";")[0]
    assert.equal(login.headers.get("X-Content-Type-Options"), "nosniff")
    assert.equal(login.headers.get("X-Frame-Options"), "DENY")

    // 1. /api/internal/* and /api/open/* must NEVER be proxied (404)
    const internalSync = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/internal/users/sync", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader },
        body: JSON.stringify({ email: "e@alpha.test", role: "admin" }),
      }),
      env,
    })
    assert.equal(internalSync.status, 404)

    const internalRelay = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/internal/relay-map", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(internalRelay.status, 404)

    const openApi = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/open/v1/domains", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(openApi.status, 404)

    // 2. Path traversal must be blocked (WHATWG URL normalizes /%2e%2e/ -> /api/internal/* -> 404;
    //    encoded backslash / non-normalized traversal sequences -> 400)
    const traversalNormalized = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/%2e%2e/internal/node-info", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(traversalNormalized.status, 404)

    const traversalRaw = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/foo%2e%2e%2fbar", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(traversalRaw.status, 400)

    // 3. Regular user must get 403 on admin gateway endpoints
    const nodesRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/gateway/nodes", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(nodesRes.status, 403)

    const adminAtt = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/attachments/sg~att_1", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(adminAtt.status, 403)

    const adminDomCreate = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/domains", {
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
      request: new Request("https://work.alpha.test/api/admin/overview", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(adminOverview.status, 403)

    const adminDomList = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/domains", {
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
          user: { id: "usr_k", email: "k@alpha.test", displayName: "K", role: "admin" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/me" && method === "GET") {
      return new Response(
        JSON.stringify({ user: { id: "usr_k", email: "k@alpha.test", role: "admin", disabled: false } }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://sg.example.test/api/mail/mailboxes")) {
      return new Response(
        JSON.stringify({
          items: [
            { id: "mbx_bang", address: "!@alpha.test", status: "active" },
            { id: "mbx_ka", address: "k@alpha.test", status: "active" },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://us.example.test/api/mail/mailboxes")) {
      return new Response(
        JSON.stringify({
          items: [{ id: "mbx_kb", address: "k@beta.test", status: "active" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://us.example.test/api/me/stats?mailboxId=mbx_kb") {
      return new Response(JSON.stringify({ totalMessages: 42, unreadMessages: 3 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/me/signatures/default?mailboxId=mbx_kb") {
      return new Response(JSON.stringify({ signature: null }), {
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
    if (url === "https://us.example.test/api/admin/messages?mailboxId=mbx_kb") {
      return new Response(
        JSON.stringify({ items: [{ id: "msg_u1", mailboxId: "mbx_kb", subject: "US Admin Hit" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/admin/users") {
      return new Response(
        JSON.stringify({
          items: [{ id: "usr_k", email: "k@alpha.test", displayName: "K", role: "admin", disabled: false }],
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
      return new Response(JSON.stringify({ id: "mbx_new_us", address: "ops@beta.test" }), {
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
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@alpha.test", password: "pw" }),
      }),
      env,
    })
    const cookieHeader = (login.headers.get("Set-Cookie") || "").split(";")[0]

    // 1. Multi-segment composite path strips BOTH messageId and labelId
    const rmLabel = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/messages/us~msg_1/labels/us~lbl_2", {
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
      request: new Request("https://work.alpha.test/api/mail/messages/us~msg_1/labels/sg~lbl_2", {
        method: "DELETE",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(conflict.status, 400)

    // 3. GET /api/mail/mailboxes?owned=1 omits virtual "all" and forwards owned=1
    const ownedRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/mailboxes?owned=1", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    const ownedData = (await ownedRes.json()) as { items: Array<{ id: string }> }
    assert.equal(ownedData.items.some((m) => m.id === "all"), false)
    assert.ok(calls.some((c) => c.url === "https://sg.example.test/api/mail/mailboxes?owned=1"))

    // 4. presign-send with mailboxId="all" resolves to k@alpha.test (not alphabetical !@alpha.test)
    const presignAll = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/gateway/presign-send", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader },
        body: JSON.stringify({ mailboxId: "all", kind: "send" }),
      }),
      env,
    })
    const presignData = (await presignAll.json()) as { payloadMailboxId: string }
    assert.equal(presignData.payloadMailboxId, "mbx_ka")

    // 5. /api/me/stats?mailboxId=us~mbx_kb routes stripped to US
    const statsRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/stats?mailboxId=us~mbx_kb", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(statsRes.status, 200)
    const statsData = (await statsRes.json()) as { totalMessages: number }
    assert.equal(statsData.totalMessages, 42)

    // 6. /api/me/signatures/default?mailboxId=us~mbx_kb never falls back to SG primary signature
    const sigRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/signatures/default?mailboxId=us~mbx_kb", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(sigRes.status, 200)
    const sigData = (await sigRes.json()) as { signature?: { content?: string } }
    assert.equal(sigData.signature ?? null, null)

    // 7. /api/admin/messages?mailboxId=us~mbx_kb routes directly to US with stripped mailboxId
    const adminMsgs = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/messages?mailboxId=us~mbx_kb", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(adminMsgs.status, 200)
    const adminMsgData = (await adminMsgs.json()) as { items: Array<{ id: string }> }
    assert.equal(adminMsgData.items.length, 1)
    assert.equal(adminMsgData.items[0].id, "us~msg_u1")

    // 8. POST /api/admin/mailboxes on US resolves mapped email k@beta.test when syncing shadow user
    const createMbx = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/mailboxes", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader },
        body: JSON.stringify({ domainId: "us~dom_us1", userId: "usr_k", localPart: "ops" }),
      }),
      env,
    })
    assert.equal(createMbx.status, 201)
    const syncCall = calls.find((c) => c.url === "https://us.example.test/api/internal/users/sync")
    assert.ok(syncCall, "must sync shadow user on secondary node")
    assert.equal((JSON.parse(syncCall.body) as { email: string }).email, "k@beta.test")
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
      const email = req.email || "k@alpha.test"
      return new Response(
        JSON.stringify({
          user: {
            id: email === "k@alpha.test" ? "usr_k" : "usr_coll",
            email,
            displayName: email,
            role: email === "k@alpha.test" ? "admin" : "user",
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/me" && method === "GET") {
      const headers = new Headers(init?.headers)
      const actAs = headers.get("X-Keaidang-Act-As") || "k@alpha.test"
      return new Response(
        JSON.stringify({
          user: {
            id: actAs === "k@alpha.test" ? "usr_k" : "usr_coll",
            email: actAs,
            role: actAs === "k@alpha.test" ? "admin" : "user",
            disabled: false,
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/admin/users/usr_bob" && method === "POST") {
      // Flat User object (matches real Go handleUpdateUser)
      return new Response(
        JSON.stringify({ id: "usr_bob", email: "bob@alpha.test", displayName: "Bob", role: "user", disabled: true }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/admin/users/usr_del" && method === "DELETE") {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://sg.example.test/api/admin/users") {
      return new Response(
        JSON.stringify({
          items: [
            { id: "usr_k", email: "k@alpha.test", displayName: "K", role: "admin", disabled: false },
            { id: "usr_del", email: "del@alpha.test", displayName: "Del", role: "user", disabled: false },
            { id: "usr_bob", email: "bob@alpha.test", displayName: "Bob", role: "user", disabled: false },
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
    // 2. Registering mapped target email k@beta.test on primary node is blocked (403)
    const regCollision = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@beta.test", password: "Password123!" }),
      }),
      env,
    })
    assert.equal(regCollision.status, 403)

    // 3. Even if an account k@beta.test existed on SG, it cannot act as k@beta.test on US (403)
    const collLogin = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@beta.test", password: "pw" }),
      }),
      env,
    })
    const collCookie = (collLogin.headers.get("Set-Cookie") || "").split(";")[0]
    const collHit = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/cleanup", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: collCookie },
        body: JSON.stringify({ mailboxId: "us~mbx_u1", target: "empty-trash" }),
      }),
      env,
    })
    assert.equal(collHit.status, 403)

    // Admin login
    const adminLogin = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@alpha.test", password: "pw" }),
      }),
      env,
    })
    const adminCookie = (adminLogin.headers.get("Set-Cookie") || "").split(";")[0]

    // 4. Flat user update and DELETE pre-lookup both sync to US
    const updUser = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/users/usr_bob", {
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
          c.body.includes('"email":"bob@alpha.test"') &&
          c.body.includes('"disabled":true')
      )
    )

    const delUser = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/users/usr_del", {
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
          c.body.includes('"email":"del@alpha.test"') &&
          c.body.includes('"disabled":true')
      )
    )

    // 5. Edit US mailbox & push-request map SG userId/toUserId
    const editMbx = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/mailboxes/us~mbx_u1", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: adminCookie },
        body: JSON.stringify({ userId: "usr_bob", displayName: "Ops", quotaMb: 1024, status: "active" }),
      }),
      env,
    })
    assert.equal(editMbx.status, 200)

    const pushReq = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/mailboxes/us~mbx_u1/push-requests", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: adminCookie },
        body: JSON.stringify({ mailboxId: "us~mbx_u1", toUserId: "usr_bob" }),
      }),
      env,
    })
    assert.equal(pushReq.status, 201)

    // 6. Personal cleanup & US default signature route directly to US
    const cleanupRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/cleanup", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: adminCookie },
        body: JSON.stringify({ mailboxId: "us~mbx_u1", target: "empty-trash" }),
      }),
      env,
    })
    assert.equal(cleanupRes.status, 200)

    const usSig = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/signatures/default?mailboxId=us~mbx_u1", {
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
      request: new Request("https://work.alpha.test/api/gateway/presign-send", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: adminCookie },
        body: JSON.stringify({ mailboxId: "us~mbx_u1", kind: "draft_update", draftId: "sg~drf_1" }),
      }),
      env,
    })
    assert.equal(badPresign.status, 400)

    const pqConflict = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/messages/us~msg_1?mailboxId=sg~mbx_1", {
        method: "GET",
        headers: { Cookie: adminCookie },
      }),
      env,
    })
    assert.equal(pqConflict.status, 400)

    // 8. Unified stats computes exact quotaUsedPct (150/1500 = 10%, NOT 20%) without fake fields
    const statsAll = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/stats?mailboxId=all", {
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
      request: new Request("https://work.alpha.test/api/mail/folders?mailboxId=all", {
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
      request: new Request("https://work.alpha.test/api/admin/messages", {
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
      request: new Request("https://work.alpha.test/api/mail/messages?mailboxId=all&limit=20", {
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
  const rawEml = "From: a@example.com\r\nTo: k@beta.test\r\nSubject: ...\r\n\r\nciphertext\r\n"
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    const method = init?.method || "GET"
    calls.push({ url, method })
    if (url === "https://sg.example.test/api/auth/login") {
      return new Response(
        JSON.stringify({
          user: { id: "usr_k", email: "k@alpha.test", displayName: "K", role: "admin" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/me/pgp/keys") {
      return new Response(JSON.stringify({ items: [{ id: "pgpk_1", mailboxAddress: "k@alpha.test" }] }), {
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
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@alpha.test", password: "pw" }),
      }),
      env,
    })
    const cookieHeader = (login.headers.get("Set-Cookie") || "").split(";")[0]

    const pgpRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/pgp/keys", {
        method: "GET",
        headers: { Cookie: cookieHeader },
      }),
      env,
    })
    assert.equal(pgpRes.status, 200)
    assert.ok(calls.some((c) => c.url === "https://sg.example.test/api/me/pgp/keys"))

    const rawRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/messages/us~mail_raw1/raw", {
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

test("security hardening: session cookie/secret guards, fresh admin recheck, domain index fail-closed, body/query conflict, invalid JSON, sync failure, and 403 mailbox skip", async () => {
  resetGatewayCachesForTest()
  const env = makeEnv(false)
  const calls: Array<{ url: string; method: string; body: string; iat: string | null }> = []
  let roleOnPrimary: "admin" | "user" = "admin"
  let usDomainsFail = false
  let usSyncFail = false
  let usMailboxes403 = false
  const issuedMs = Date.now() - 5000
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    const method = init?.method || "GET"
    const headers = new Headers(init?.headers)
    const body = init?.body ? new TextDecoder().decode(init.body as Uint8Array) : ""
    calls.push({ url, method, body, iat: headers.get("X-Keaidang-Session-Iat") })

    if (url === "https://sg.example.test/api/auth/login") {
      return new Response(
        JSON.stringify({ user: { id: "usr_k", email: "k@alpha.test", displayName: "K", role: "admin" } }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "X-Keaidang-Session-Issued-At": String(issuedMs),
          },
        }
      )
    }
    if (url === "https://sg.example.test/api/me") {
      return new Response(
        JSON.stringify({ user: { id: "usr_k", email: "k@alpha.test", role: roleOnPrimary, disabled: false } }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/me/password" && method === "POST") {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "X-Keaidang-Session-Issued-At": String(issuedMs + 6000),
        },
      })
    }
    if (url === "https://us.example.test/api/internal/users/sync-password" && method === "POST") {
      return new Response(
        JSON.stringify({ ok: true, found: true, revokedAfterMs: issuedMs + 6250 }),
        {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }
      )
    }
    if (url === "https://sg.example.test/api/admin/domains" && method === "GET") {
      return new Response(JSON.stringify({ items: [{ id: "dom_s1", name: "alpha.test" }] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/admin/domains" && method === "GET") {
      if (usDomainsFail) return new Response("down", { status: 503 })
      return new Response(JSON.stringify({ items: [{ id: "dom_u1", name: "beta.test" }] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://sg.example.test/api/admin/users") {
      return new Response(
        JSON.stringify({ items: [{ id: "usr_bob", email: "bob@alpha.test", displayName: "Bob", role: "user", disabled: false }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://us.example.test/api/internal/users/sync") {
      if (usSyncFail) return new Response("err", { status: 500 })
      return new Response(JSON.stringify({ user: { id: "usr_bob_us" } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://sg.example.test/api/mail/mailboxes") {
      return new Response(JSON.stringify({ items: [{ id: "mbx_s1", address: "k@alpha.test", status: "active" }] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/mail/mailboxes") {
      if (usMailboxes403) return new Response(JSON.stringify({ error: "forbidden" }), { status: 403, headers: { "Content-Type": "application/json" } })
      return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { "Content-Type": "application/json" } })
    }
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "Content-Type": "application/json" } })
  }) as typeof fetch

  try {
    const login = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@alpha.test", password: "pw" }),
      }),
      env,
    })
    const hostCookie = (login.headers.get("Set-Cookie") || "").split(";")[0]
    const plainCookie = hostCookie.replace(/^__Host-/, "")

    // HTTPS must ignore non-__Host- cookie
    const tossed = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me", { headers: { Cookie: plainCookie } }),
      env,
    })
    assert.equal(tossed.status, 401)

    // Missing EDGE_SESSION_SECRET must throw rather than falling back to node HMAC secret
    const noSecretEnv: EdgeEnv = { ...env, EDGE_SESSION_SECRET: "" }
    await assert.rejects(() =>
      handleGatewayRequest({
        request: new Request("https://work.alpha.test/api/me", { headers: { Cookie: hostCookie } }),
        env: noSecretEnv,
      })
    )

    // Session iat propagates to primary node
    const meOk = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me", { headers: { Cookie: hostCookie } }),
      env,
    })
    assert.equal(meOk.status, 200)
    assert.equal(calls.at(-1)?.iat, String(issuedMs))

    // Malformed JSON returns 400
    for (const ep of ["/api/gateway/presign-send", "/api/admin/domains", "/api/admin/mailboxes"]) {
      const bad = await handleGatewayRequest({
        request: new Request("https://work.alpha.test" + ep, {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: hostCookie },
          body: "{not-json",
        }),
        env,
      })
      assert.equal(bad.status, 400, ep + " must return 400 on malformed JSON")
    }

    // Multi-query conflict on admin list and deep JSON body conflict return 400
    const admConflict = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/messages?domainId=us~dom_u1&mailboxId=sg~mbx_s1", {
        method: "GET",
        headers: { Cookie: hostCookie },
      }),
      env,
    })
    assert.equal(admConflict.status, 400)
    const bodyConflict = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/send", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: hostCookie },
        body: JSON.stringify({ mailboxId: "us~mbx_1", labelIds: ["sg~lbl_2"] }),
      }),
      env,
    })
    assert.equal(bodyConflict.status, 400)

    // Fail-closed on domain creation when secondary node fails
    usDomainsFail = true
    const dom503 = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/domains", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: hostCookie },
        body: JSON.stringify({ name: "gamma-new.test", nodeId: "sg" }),
      }),
      env,
    })
    assert.equal(dom503.status, 503)
    usDomainsFail = false

    // Secondary user sync failure returns 502 instead of forwarding primary userId
    usSyncFail = true
    const mbx502 = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/mailboxes", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: hostCookie },
        body: JSON.stringify({ domainId: "us~dom_u1", userId: "usr_bob", localPart: "ops" }),
      }),
      env,
    })
    assert.equal(mbx502.status, 502)
    usSyncFail = false

    // 403 on secondary mailbox list must not flag degraded node header
    usMailboxes403 = true
    const mbxList = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/mailboxes", {
        method: "GET",
        headers: { Cookie: hostCookie },
      }),
      env,
    })
    assert.equal(mbxList.status, 200)
    assert.equal(mbxList.headers.get("X-Keaidang-Degraded-Nodes"), null)
    usMailboxes403 = false

    // Password change calls /api/internal/users/sync-password on secondary node and refreshes cookie iat strictly > revokedAfterMs
    const pwdRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/password", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: hostCookie },
        body: JSON.stringify({ currentPassword: "old", newPassword: "NewPassword123!" }),
      }),
      env,
    })
    assert.equal(pwdRes.status, 200)
    const rotatedCookie = (pwdRes.headers.get("Set-Cookie") || "").split(";")[0]
    assert.ok(rotatedCookie.startsWith("__Host-keaidang_edge_session="))
    const syncPwdCall = calls.find(
      (c) =>
        c.url === "https://us.example.test/api/internal/users/sync-password" &&
        c.body.includes('"email":"k@beta.test"')
    )
    assert.ok(syncPwdCall)
    assert.deepEqual(JSON.parse(syncPwdCall.body), {
      email: "k@beta.test",
      password: "NewPassword123!",
      revokedAfterMs: issuedMs + 6000,
    })
    const postPwdMe = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me", {
        headers: { Cookie: rotatedCookie },
      }),
      env,
    })
    assert.equal(postPwdMe.status, 200)
    assert.equal(calls.at(-1)?.iat, String(issuedMs + 6251))

    // Demoted admin with stale cookie gets 403 on /api/gateway/nodes, export-topology, and POST /api/admin/domains
    roleOnPrimary = "user"
    for (const [m, ep, b] of [
      ["GET", "/api/gateway/nodes", undefined],
      ["GET", "/api/gateway/export-topology", undefined],
      ["POST", "/api/admin/domains", JSON.stringify({ name: "evil.test", nodeId: "sg" })],
    ] as const) {
      const denied = await handleGatewayRequest({
        request: new Request("https://work.alpha.test" + ep, {
          method: m,
          headers: { Cookie: hostCookie, ...(b ? { "Content-Type": "application/json" } : {}) },
          body: b,
        }),
        env,
      })
      assert.equal(denied.status, 403, m + " " + ep + " must reject demoted admin")
    }
  } finally {
    globalThis.fetch = origFetch
  }
})

test("loadNodesFromEnv normalizes non-ASCII or empty node labels to SGP and BUF", () => {
  const localized = loadNodesFromEnv({
    NODE_SG_ORIGIN_URL: "https://sg.example.test",
    NODE_SG_GATEWAY_SECRET: "sg-secret-1234567890",
    NODE_SG_NAME: "节点一",
    NODE_US_ORIGIN_URL: "https://us.example.test",
    NODE_US_GATEWAY_SECRET: "us-secret-1234567890",
    NODE_US_NAME: "节点二",
  })
  assert.equal(localized.find((n) => n.id === "sg")?.name, "SGP")
  assert.equal(localized.find((n) => n.id === "us")?.name, "BUF")

  const ascii = loadNodesFromEnv({
    NODE_SG_ORIGIN_URL: "https://sg.example.test",
    NODE_SG_GATEWAY_SECRET: "sg-secret-1234567890",
    NODE_SG_NAME: "Node A",
    NODE_US_ORIGIN_URL: "https://us.example.test",
    NODE_US_GATEWAY_SECRET: "us-secret-1234567890",
    NODE_US_NAME: "Node B",
  })
  assert.equal(ascii.find((n) => n.id === "sg")?.name, "Node A")
  assert.equal(ascii.find((n) => n.id === "us")?.name, "Node B")
})

test("GET /api/me/pgp/discover validates auth, SSRF, and queries enabled sources", async () => {
  resetGatewayCachesForTest()
  const env = makeEnv(false)
  const sampleArmor = [
    "-----BEGIN PGP PUBLIC KEY BLOCK-----",
    "mQENBFtest==",
    "-----END PGP PUBLIC KEY BLOCK-----",
  ].join("\n")
  const binaryPacket = new Uint8Array([0x99, 0x01, 0x04, 0x00, 0x01, 0x02])
  const binaryHex = "990104000102"

  // Known GnuPG WKD vector: z-base-32(sha1("joe.doe"))
  const sha1Buf = await crypto.subtle.digest("SHA-1", new TextEncoder().encode("joe.doe"))
  assert.equal(zBase32Encode(new Uint8Array(sha1Buf)), "iy9q119eutrkn8s1mk4r39qejnbu3n5q")

  assert.equal(parseDiscoverQuery("not-valid"), null)
  assert.equal(parseDiscoverQuery("alice@localhost"), null)
  assert.equal(parseDiscoverQuery("alice@127.0.0.1"), null)
  assert.equal(parseDiscoverQuery("alice@internal.local"), null)

  // Unauthenticated request returns 401
  const unauthRes = await handleGatewayRequest({
    request: new Request("https://work.alpha.test/api/me/pgp/discover?q=alice@example.test"),
    env,
  })
  assert.equal(unauthRes.status, 401)

  const seenUrls: string[] = []
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url
    seenUrls.push(url)
    if (url === "https://sg.example.test/api/auth/login") {
      return new Response(
        JSON.stringify({ user: { id: "u1", email: "k@alpha.test", role: "user" } }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/me") {
      return new Response(
        JSON.stringify({
          user: {
            id: "u1",
            email: "k@alpha.test",
            role: "user",
            disabled: false,
            permissions: ["mail.access"],
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://openpgpkey.example.test/.well-known/openpgpkey/")) {
      return new Response("", { status: 404 })
    }
    if (url.startsWith("https://example.test/.well-known/openpgpkey/hu/")) {
      return new Response(binaryPacket, { status: 200 })
    }
    if (url.startsWith("https://keys.openpgp.org/vks/v1/by-email/")) {
      return new Response(sampleArmor, { status: 200 })
    }
    if (url.includes("keyserver.ubuntu.com/pks/lookup?op=index")) {
      const idx = "info:1:1\npub:0123456789ABCDEF:1:4096:1700000000::\n"
      return new Response(idx, { status: 200 })
    }
    if (url.includes("keyserver.ubuntu.com/pks/lookup?op=get")) {
      return new Response(sampleArmor, { status: 200 })
    }
    if (url.startsWith("https://cloudflare-dns.com/dns-query?")) {
      return new Response(
        JSON.stringify({ Answer: [{ type: 61, data: `\\# 6 ${binaryHex}` }] }),
        { status: 200, headers: { "Content-Type": "application/dns-json" } }
      )
    }
    return new Response("not found", { status: 404 })
  }) as typeof fetch

  try {
    const loginRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@alpha.test", password: "pw" }),
      }),
      env,
    })
    const cookie = (loginRes.headers.get("Set-Cookie") || "").split(";")[0]

    const badRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/pgp/discover?q=alice@127.0.0.1", {
        headers: { Cookie: cookie },
      }),
      env,
    })
    assert.equal(badRes.status, 400)

    const okRes = await handleGatewayRequest({
      request: new Request(
        "https://work.alpha.test/api/me/pgp/discover?q=alice@example.test&sources=wkd,openpgp,hkp,dane",
        { headers: { Cookie: cookie } }
      ),
      env,
    })
    assert.equal(okRes.status, 200)
    const body = (await okRes.json()) as {
      query: string
      queryType: string
      items: Array<{ source: string; publicKeyArmored?: string; keyDataBase64?: string }>
    }
    assert.equal(body.query, "alice@example.test")
    assert.equal(body.queryType, "email")
    assert.ok(body.items.some((i) => i.source === "wkd" && Boolean(i.keyDataBase64)))
    assert.ok(body.items.some((i) => i.source === "openpgp" && Boolean(i.publicKeyArmored)))
    assert.ok(body.items.some((i) => i.source === "hkp" && Boolean(i.publicKeyArmored)))
    assert.ok(body.items.some((i) => i.source === "dane" && Boolean(i.keyDataBase64)))
    assert.ok(seenUrls.some((u) => u.startsWith("https://openpgpkey.example.test/")))
    assert.ok(seenUrls.some((u) => u.startsWith("https://example.test/.well-known/openpgpkey/hu/")))

    const fp = "0123456789ABCDEF0123456789ABCDEF01234567"
    seenUrls.length = 0
    const fpRes = await handleGatewayRequest({
      request: new Request(
        `https://work.alpha.test/api/me/pgp/discover?q=${fp}&sources=wkd,openpgp,dane`,
        { headers: { Cookie: cookie } }
      ),
      env,
    })
    assert.equal(fpRes.status, 200)
    assert.ok(seenUrls.some((u) => u === `https://keys.openpgp.org/vks/v1/by-fingerprint/${fp}`))
    assert.ok(!seenUrls.some((u) => u.includes("openpgpkey")))
    assert.ok(!seenUrls.some((u) => u.includes("cloudflare-dns.com")))
  } finally {
    globalThis.fetch = origFetch
  }
})

test("POST /api/me/pgp/publish validates keys and calls VKS upload + request-verify", async () => {
  resetGatewayCachesForTest()
  const env = makeEnv(false)
  const pubArmor = [
    "-----BEGIN PGP PUBLIC KEY BLOCK-----",
    "mQENBFtest==",
    "-----END PGP PUBLIC KEY BLOCK-----",
  ].join("\n")
  const privArmor = [
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "lQOYBFtest==",
    "-----END PGP PRIVATE KEY BLOCK-----",
  ].join("\n")

  // Unauthenticated -> 401
  const unauth = await handleGatewayRequest({
    request: new Request("https://work.alpha.test/api/me/pgp/publish", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ publicKeyArmored: pubArmor }),
    }),
    env,
  })
  assert.equal(unauth.status, 401)

  const seenCalls: Array<{ url: string; body: string }> = []
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url
    const body = typeof init?.body === "string" ? init.body : ""
    seenCalls.push({ url, body })
    if (url === "https://sg.example.test/api/auth/login") {
      return new Response(
        JSON.stringify({ user: { id: "u1", email: "k@alpha.test", role: "user" } }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/me") {
      return new Response(
        JSON.stringify({
          user: {
            id: "u1",
            email: "k@alpha.test",
            role: "user",
            disabled: false,
            permissions: ["mail.access"],
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://sg.example.test/api/mail/mailboxes")) {
      return new Response(
        JSON.stringify({ items: [{ id: "mbx_k", address: "k@alpha.test", status: "active" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://us.example.test/api/mail/mailboxes")) {
      return new Response(JSON.stringify({ items: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://keys.openpgp.org/vks/v1/upload") {
      return new Response(
        JSON.stringify({
          key_fpr: "0123456789abcdef0123456789abcdef01234567",
          token: "tok_abc",
          status: { "k@alpha.test": "unpublished", "alice@example.test": "unpublished" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://keys.openpgp.org/vks/v1/request-verify") {
      const parsedVerify = body ? (JSON.parse(body) as { addresses?: string[] }) : {}
      assert.deepEqual(parsedVerify.addresses, ["k@alpha.test"])
      return new Response(
        JSON.stringify({
          key_fpr: "0123456789abcdef0123456789abcdef01234567",
          token: "tok_abc",
          status: { "k@alpha.test": "pending" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    return new Response("not found", { status: 404 })
  }) as typeof fetch

  try {
    const loginRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@alpha.test", password: "pw" }),
      }),
      env,
    })
    const cookie = (loginRes.headers.get("Set-Cookie") || "").split(";")[0]

    // Private key MUST be rejected before any outbound request
    seenCalls.length = 0
    const privRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/pgp/publish", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/json" },
        body: JSON.stringify({ publicKeyArmored: privArmor }),
      }),
      env,
    })
    assert.equal(privRes.status, 400)
    assert.ok(!seenCalls.some((c) => c.url.includes("keys.openpgp.org")))

    // Explicit unowned address MUST be rejected with 403 before outbound request
    seenCalls.length = 0
    const unownedRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/pgp/publish", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/json" },
        body: JSON.stringify({
          publicKeyArmored: pubArmor,
          requestVerify: true,
          addresses: ["alice@example.test"],
        }),
      }),
      env,
    })
    assert.equal(unownedRes.status, 403)
    assert.ok(!seenCalls.some((c) => c.url.includes("keys.openpgp.org")))

    // Public key with requestVerify: true triggers upload + request-verify ONLY for owned k@alpha.test
    const pubRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/pgp/publish", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/json" },
        body: JSON.stringify({ publicKeyArmored: pubArmor, requestVerify: true }),
      }),
      env,
    })
    assert.equal(pubRes.status, 200)
    const pubBody = (await pubRes.json()) as {
      keyFpr: string
      verificationRequested: boolean
      status: Record<string, string>
    }
    assert.equal(pubBody.verificationRequested, true)
    assert.equal(pubBody.status["k@alpha.test"], "pending")
    assert.equal(pubBody.keyFpr, "0123456789ABCDEF0123456789ABCDEF01234567")

    // requestVerify: false only calls upload
    seenCalls.length = 0
    const noVerifyRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/pgp/publish", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/json" },
        body: JSON.stringify({ publicKeyArmored: pubArmor, requestVerify: false }),
      }),
      env,
    })
    assert.equal(noVerifyRes.status, 200)
    assert.ok(seenCalls.some((c) => c.url === "https://keys.openpgp.org/vks/v1/upload"))
    assert.ok(!seenCalls.some((c) => c.url === "https://keys.openpgp.org/vks/v1/request-verify"))
  } finally {
    globalThis.fetch = origFetch
  }
})

test("GET /api/gateway/nodes enriches telemetry and routes backups/settings per node", async () => {
  resetGatewayCachesForTest()
  const env = makeEnv(false)
  const seenCalls: Array<{ url: string; method: string; body: string }> = []
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url
    const method = (init?.method || "GET").toUpperCase()
    const body = typeof init?.body === "string" ? init.body : ""
    seenCalls.push({ url, method, body })
    if (url.endsWith("/api/auth/login")) {
      return new Response(
        JSON.stringify({ user: { id: "u1", email: "k@alpha.test", role: "admin" } }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.endsWith("/api/me") && method === "GET") {
      return new Response(
        JSON.stringify({ user: { id: "u1", email: "k@alpha.test", role: "admin", disabled: false } }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.endsWith("/api/internal/node-info")) {
      const isSg = url.startsWith("https://sg.example.test")
      return new Response(
        JSON.stringify({
          domainCount: isSg ? 3 : 2,
          mailboxCount: isSg ? 10 : 4,
          userCount: isSg ? 5 : 1,
          hostname: isSg ? "mail-a.alpha.test" : "mail-b.beta.test",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.endsWith("/api/admin/domains")) {
      const isSg = url.startsWith("https://sg.example.test")
      return new Response(
        JSON.stringify({
          items: isSg
            ? [{ id: "d1", name: "alpha.test", status: "active" }]
            : [{ id: "d2", name: "beta.test", status: "active" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.endsWith("/api/admin/backups/destinations")) {
      const isSg = url.startsWith("https://sg.example.test")
      return new Response(
        JSON.stringify({
          revision: isSg ? "rev_sg" : "rev_us",
          items: isSg ? [{ id: "dest_1", type: "webdav", disabled: false }] : [],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.endsWith("/api/admin/maildir-sync/health")) {
      const isSg = url.startsWith("https://sg.example.test")
      return new Response(
        JSON.stringify({
          enabled: isSg,
          workerStarted: isSg,
          running: false,
          lastError: "",
        }),
        {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }
      )
    }
    if (url.endsWith("/api/admin/settings")) {
      return new Response(JSON.stringify({ publicHostname: "mail-b.beta.test" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url.endsWith("/api/admin/settings/test-smtp")) {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })
  }) as typeof fetch

  try {
    const loginRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@alpha.test", password: "pw" }),
      }),
      env,
    })
    const cookie = (loginRes.headers.get("Set-Cookie") || "").split(";")[0]

    const nodesRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/gateway/nodes", {
        headers: { Cookie: cookie },
      }),
      env,
    })
    assert.equal(nodesRes.status, 200)
    const nodesBody = (await nodesRes.json()) as {
      items: Array<{
        id: string
        isPrimary: boolean
        healthy: boolean
        domains: string[]
        backupDestinationCount: number
        activeBackupDestinationCount: number
        maildirSyncHealthy: boolean
      }>
    }
    const sg = nodesBody.items.find((n) => n.id === "sg")!
    const us = nodesBody.items.find((n) => n.id === "us")!
    assert.equal(sg.isPrimary, true)
    assert.equal(sg.backupDestinationCount, 1)
    assert.equal(sg.activeBackupDestinationCount, 1)
    assert.deepEqual(sg.domains, ["alpha.test"])
    assert.equal(sg.maildirSyncHealthy, true)
    assert.equal(us.isPrimary, false)
    assert.equal(us.backupDestinationCount, 0)
    assert.deepEqual(us.domains, ["beta.test"])
    assert.equal(us.maildirSyncHealthy, false)

    // Unknown node header rejected with 400
    const badRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/backups/destinations", {
        headers: { Cookie: cookie, "X-Keaidang-Target-Node": "nope" },
      }),
      env,
    })
    assert.equal(badRes.status, 400)

    // Backups & settings with X-Keaidang-Target-Node: us route directly to us without ID prefix
    seenCalls.length = 0
    const usBkp = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/backups/destinations", {
        headers: { Cookie: cookie, "X-Keaidang-Target-Node": "us" },
      }),
      env,
    })
    assert.equal(usBkp.status, 200)
    assert.ok(
      seenCalls.some((c) => c.url === "https://us.example.test/api/admin/backups/destinations")
    )

    seenCalls.length = 0
    const usSet = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/settings", {
        headers: { Cookie: cookie, "X-Keaidang-Target-Node": "us" },
      }),
      env,
    })
    assert.equal(usSet.status, 200)
    assert.ok(seenCalls.some((c) => c.url === "https://us.example.test/api/admin/settings"))

    seenCalls.length = 0
    const usSmtp = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/settings/test-smtp", {
        method: "POST",
        headers: {
          Cookie: cookie,
          "X-Keaidang-Target-Node": "us",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ to: "t@alpha.test" }),
      }),
      env,
    })
    assert.equal(usSmtp.status, 200)
    assert.ok(
      seenCalls.some((c) => c.url === "https://us.example.test/api/admin/settings/test-smtp")
    )
  } finally {
    globalThis.fetch = origFetch
  }
})

test("security & PR #8 hardening: V2 HMAC, mixed-case identity map, insecure HTTP, KV revocation, backup routing/download/redaction, sharesRootDomain, q param, logout 405, armor guard, cold register 503, and send-queue pagination", async () => {
  resetGatewayCachesForTest()

  // 1. V1 + V2 HMAC dual-version headers match exact canonical format
  const bodyBytes = new TextEncoder().encode('{"ok":true}')
  const sigHeaders = await signGatewayHeaders({
    secret: "test-hmac-secret",
    method: "post",
    path: "/api/mail/send",
    rawQuery: "draft=1",
    bodyBytes,
    actAs: " K@Alpha.test ",
    actAsRole: " ADMIN ",
    actAsName: " K User ",
    ensureUser: true,
    clientIP: " 203.0.113.10 ",
    sessionIat: 1700000123,
    nowUnix: 1700000200,
  })
  const bodyHex = await sha256Hex(bodyBytes)
  const nonce = sigHeaders["X-Keaidang-Nonce"]
  const expectedV2 = await hmacSha256Hex(
    "test-hmac-secret",
    [
      "v2",
      "POST",
      "/api/mail/send",
      "draft=1",
      bodyHex,
      "1700000200",
      nonce,
      "k@alpha.test",
      "admin",
      "K User",
      "true",
      "203.0.113.10",
      "1700000123",
      "1",
    ].join("\n")
  )
  assert.equal(sigHeaders["X-Keaidang-Gateway-Version"], "1")
  assert.ok(sigHeaders["X-Keaidang-Gateway-Signature"])
  assert.equal(sigHeaders["X-Keaidang-Gateway-Signature-V2"], expectedV2)
  assert.equal(sigHeaders["X-Keaidang-Act-As-Name"], "K User")
  assert.equal(sigHeaders["X-Keaidang-Client-IP"], "203.0.113.10")

  // 2. USER_IDENTITY_MAP normalizes mixed-case primary keys and resolveAuthorizedActAsEmail blocks conflicts
  const mixedMap = loadUserIdentityMap({
    USER_IDENTITY_MAP: JSON.stringify({
      "K@Alpha.TEST": { sg: "K@Alpha.test", us: "K@Beta.TEST" },
    }),
  })
  assert.equal(resolveAuthorizedActAsEmail("k@alpha.test", "us", mixedMap), "k@beta.test")
  assert.equal(resolveAuthorizedActAsEmail("k@beta.test", "us", mixedMap), null)

  // 3. loadNodesFromEnv enforces ALLOW_INSECURE_HTTP for remote HTTP while permitting localhost/127.0.0.1
  const blockedHttp = loadNodesFromEnv({
    NODE_SG_ORIGIN_URL: "http://sg.example.test",
    NODE_SG_GATEWAY_SECRET: "sg-secret",
    NODE_US_ORIGIN_URL: "http://127.0.0.1:8080",
    NODE_US_GATEWAY_SECRET: "us-secret",
    PRESIGN_HMAC_KEY: "presign-key",
  })
  assert.equal(blockedHttp.some((n) => n.id === "sg"), false)
  assert.equal(blockedHttp.some((n) => n.id === "us"), true)
  const allowedHttp = loadNodesFromEnv({
    NODE_SG_ORIGIN_URL: "http://sg.example.test",
    NODE_SG_GATEWAY_SECRET: "sg-secret",
    PRESIGN_HMAC_KEY: "presign-key",
    ALLOW_INSECURE_HTTP: "true",
  })
  assert.equal(allowedHttp.some((n) => n.id === "sg"), true)

  // 4. Backup composite ID prefix/strip preserves Google Drive folderId and prefixes map keys + destination_id
  const known = new Set(["sg", "us"])
  const prefixedBackup = prefixIdsDeep(
    {
      items: [
        {
          id: "bkj_1",
          destinationId: "dst_1",
          drive: { folderId: "1AbC_dEf_999" },
          locations: [{ id: "dst_1", folderId: "1AbC_dEf_999" }],
          results: [{ destination_id: "dst_1", state: "succeeded" }],
          transfers: { dst_1: { state: "uploading" } },
          pruned: { dst_1: { jobId: "bkj_2", state: "deleted" } },
          restore: { sourceJobId: "bkj_0", destinationId: "dst_1" },
          planId: "plan_a",
        },
      ],
    },
    "us",
    "BUF",
    false,
    { skipFields: BACKUP_EXTERNAL_ID_FIELDS, prefixMapKeyFields: BACKUP_MAP_KEY_FIELDS }
  )
  const bkItem = prefixedBackup.items[0] as Record<string, unknown>
  assert.equal(bkItem.id, "us~bkj_1")
  assert.equal(bkItem.destinationId, "us~dst_1")
  assert.equal((bkItem.drive as { folderId: string }).folderId, "1AbC_dEf_999")
  assert.equal((bkItem.locations as Array<{ id: string; folderId: string }>)[0].id, "us~dst_1")
  assert.equal((bkItem.locations as Array<{ id: string; folderId: string }>)[0].folderId, "1AbC_dEf_999")
  assert.equal((bkItem.results as Array<{ destination_id: string }>)[0].destination_id, "us~dst_1")
  assert.ok("us~dst_1" in (bkItem.transfers as Record<string, unknown>))
  assert.equal(((bkItem.pruned as Record<string, { jobId: string }>)["us~dst_1"]).jobId, "us~bkj_2")
  assert.equal((bkItem.restore as { sourceJobId: string }).sourceJobId, "us~bkj_0")
  assert.equal(bkItem.planId, "us~plan_a")

  const strippedBackup = stripIdsDeep(
    { destinationIds: ["us~dst_1"], drive: { folderId: "1AbC_dEf_999" }, sourceJobId: "us~bkj_0" },
    known
  )
  assert.deepEqual(strippedBackup.destinationIds, ["dst_1"])
  assert.equal(strippedBackup.drive.folderId, "1AbC_dEf_999")
  assert.equal(strippedBackup.sourceJobId, "bkj_0")

  // 5. validatePublicArmor & discoverPGPPublicKeys reject private key blocks and truncated armor
  const pubWithPriv = [
    "-----BEGIN PGP PUBLIC KEY BLOCK-----",
    "mQENBFtest==",
    "-----END PGP PUBLIC KEY BLOCK-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "lQOYBFtest==",
    "-----END PGP PRIVATE KEY BLOCK-----",
  ].join("\n")
  assert.equal(validatePublicArmor(pubWithPriv, false), null)
  assert.equal(validatePublicArmor("-----BEGIN PGP PUBLIC KEY BLOCK-----\ntruncated", false), null)

  // 6. KV session revocation handles >20 sessions, rejects stateless v1.* when KV is active, and revokes by userId
  const kvEnv = makeEnv(true)
  const sessions: string[] = []
  for (let i = 0; i < 25; i++) {
    const created = await createEdgeSession(
      new Request("https://work.alpha.test/api/auth/login"),
      kvEnv,
      { id: "usr_many", email: "many@alpha.test", role: "user" }
    )
    sessions.push(created.setCookieHeader.split(";")[0])
  }
  const statelessEnv = { ...kvEnv, KEAIDANG_ROUTING_KV: undefined, KV: undefined }
  const forgedStateless = await createEdgeSession(
    new Request("https://work.alpha.test/api/auth/login"),
    statelessEnv,
    { id: "usr_many", email: "many@alpha.test", role: "user" }
  )
  const rejectedStateless = await readEdgeSession(
    new Request("https://work.alpha.test/api/me", {
      headers: { Cookie: forgedStateless.setCookieHeader.split(";")[0] },
    }),
    kvEnv
  )
  assert.equal(rejectedStateless, null)
  await revokeAllUserSessions(kvEnv, "", "usr_many")
  for (const c of sessions) {
    const r = await readEdgeSession(
      new Request("https://work.alpha.test/api/me", { headers: { Cookie: c } }),
      kvEnv
    )
    assert.equal(r, null)
  }

  // 7. End-to-end gateway tests
  const env = makeEnv(false)
  const calls: Array<{ url: string; method: string; body: string }> = []
  let failPrimaryOverview = false
  let failUsRelayMap = false
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url
    const method = (init?.method || "GET").toUpperCase()
    const body = init?.body ? new TextDecoder().decode(init.body as Uint8Array) : ""
    calls.push({ url, method, body })

    if (url.startsWith("https://openpgpkey.example.test/") || url.startsWith("https://example.test/.well-known/")) {
      return new Response(pubWithPriv, { status: 200 })
    }
    if (url.startsWith("https://keys.openpgp.org/vks/v1/by-email/")) {
      return new Response("-----BEGIN PGP PUBLIC KEY BLOCK-----\ntruncated", { status: 200 })
    }
    if (url.endsWith("/api/auth/login")) {
      return new Response(
        JSON.stringify({ user: { id: "u1", email: "k@alpha.test", role: "admin" } }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.endsWith("/api/me") && method === "GET") {
      return new Response(
        JSON.stringify({ user: { id: "u1", email: "k@alpha.test", role: "admin", disabled: false } }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/internal/relay-map") {
      return new Response(JSON.stringify({ domains: ["alpha.test"] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/internal/relay-map") {
      if (failUsRelayMap) return new Response("down", { status: 503 })
      return new Response(JSON.stringify({ domains: ["beta.test"] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://sg.example.test/api/admin/overview") {
      if (failPrimaryOverview) return new Response("err", { status: 500 })
      return new Response(JSON.stringify({ users: 1, domains: 1 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/admin/overview") {
      return new Response(JSON.stringify({ domains: 2 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/admin/backups/jobs" && method === "POST") {
      return new Response(JSON.stringify({ id: "bkj_new" }), {
        status: 202,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url === "https://us.example.test/api/admin/backups/jobs/bkj_1?download=1") {
      return new Response(JSON.stringify({ id: "bkj_1", restore: { destinationId: "dst_1" } }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Content-Disposition": 'attachment; filename="bkj_1.json"',
          "Cache-Control": "no-store",
        },
      })
    }
    if (url === "https://us.example.test/api/admin/backups/drive/client") {
      return new Response(
        JSON.stringify({
          source: "database",
          configured: true,
          redirectUri: "https://us.example.test/api/admin/backups/drive/oauth/callback",
          publicBaseUrl: "https://us.example.test",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://sg.example.test/api/mail/send-queue?mailboxId=all")) {
      const u = new URL(url)
      if (!u.searchParams.get("cursor")) {
        const items = Array.from({ length: 30 }, (_, idx) => ({
          id: `sq_s_${idx}`,
          createdAt: new Date(Date.UTC(2026, 11, 27, 0, 60 - idx * 2)).toISOString(),
        }))
        return new Response(JSON.stringify({ items, nextCursor: "sg_p2" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      }
      return new Response(
        JSON.stringify({
          items: [{ id: "sq_s_30", createdAt: new Date(Date.UTC(2026, 11, 26, 23, 0)).toISOString() }],
          nextCursor: "",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.startsWith("https://us.example.test/api/mail/send-queue?mailboxId=all")) {
      const items = Array.from({ length: 30 }, (_, idx) => ({
        id: `sq_u_${idx}`,
        createdAt: new Date(Date.UTC(2026, 11, 27, 0, 59 - idx * 2)).toISOString(),
      }))
      return new Response(JSON.stringify({ items, nextCursor: "" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url.startsWith("https://sg.example.test/api/mail/messages?q=us%7Epromo")) {
      return new Response(JSON.stringify({ items: [{ id: "msg_q1" }] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })
  }) as typeof fetch

  try {
    // discoverPGPPublicKeys must drop private-key and truncated armor
    const badDisc = await discoverPGPPublicKeys("alice@example.test", "wkd,openpgp")
    assert.equal((badDisc.body.items as unknown[]).length, 0)

    // GET /api/auth/logout -> 405
    const getLogout = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/logout", { method: "GET" }),
      env,
    })
    assert.equal(getLogout.status, 405)

    // Cold-cache /api/auth/register fails closed (503) when secondary relay-map fails
    failUsRelayMap = true
    const reg503 = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "new@beta.test", password: "Password123!" }),
      }),
      env,
    })
    assert.equal(reg503.status, 503)
    failUsRelayMap = false

    const login = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@alpha.test", password: "pw" }),
      }),
      env,
    })
    const cookie = (login.headers.get("Set-Cookie") || "").split(";")[0]

    // Backup header vs query nodeId conflict -> 400
    const nodeConflict = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/backups/destinations?nodeId=sg", {
        headers: { Cookie: cookie, "X-Keaidang-Target-Node": "us" },
      }),
      env,
    })
    assert.equal(nodeConflict.status, 400)

    // Backup POST strips composite IDs in body and prefixes response ID
    const bkpPost = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/backups/jobs", {
        method: "POST",
        headers: {
          Cookie: cookie,
          "Content-Type": "application/json",
          "X-Keaidang-Target-Node": "us",
        },
        body: JSON.stringify({ destinationIds: ["us~dst_1"], artifactId: "us~art_1" }),
      }),
      env,
    })
    assert.equal(bkpPost.status, 202)
    const bkpSent = calls.find((c) => c.url === "https://us.example.test/api/admin/backups/jobs" && c.method === "POST")
    assert.ok(bkpSent)
    const sentBody = JSON.parse(bkpSent.body) as { destinationIds: string[]; artifactId: string }
    assert.deepEqual(sentBody.destinationIds, ["dst_1"])
    assert.equal(sentBody.artifactId, "art_1")
    assert.equal(((await bkpPost.json()) as { id: string }).id, "us~bkj_new")

    // Backup ?download=1 preserves Content-Disposition and skips prefixIdsDeep
    const bkpDl = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/backups/jobs/us~bkj_1?download=1", {
        headers: { Cookie: cookie, "X-Keaidang-Target-Node": "us" },
      }),
      env,
    })
    assert.equal(bkpDl.status, 200)
    assert.equal(bkpDl.headers.get("Content-Disposition"), 'attachment; filename="bkj_1.json"')
    const dlBody = (await bkpDl.json()) as { id: string; restore: { destinationId: string } }
    assert.equal(dlBody.id, "bkj_1")
    assert.equal(dlBody.restore.destinationId, "dst_1")

    // Secondary GET /api/admin/backups/drive/client redacts redirectUri and publicBaseUrl
    const driveClient = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/backups/drive/client", {
        headers: { Cookie: cookie, "X-Keaidang-Target-Node": "us" },
      }),
      env,
    })
    assert.equal(driveClient.status, 200)
    const driveText = await driveClient.text()
    assert.equal(driveText.includes("us.example.test"), false)
    assert.equal((JSON.parse(driveText) as { redirectUri: string }).redirectUri, "")

    // Admin overview fails closed when primary node fails
    failPrimaryOverview = true
    const ovFail = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/overview", {
        headers: { Cookie: cookie },
      }),
      env,
    })
    assert.equal(ovFail.status, 500)
    failPrimaryOverview = false

    // Free-text query q=us~promo is untouched and stays routed to primary
    const qRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/messages?q=us~promo", {
        headers: { Cookie: cookie },
      }),
      env,
    })
    assert.equal(qRes.status, 200)
    assert.ok(calls.some((c) => c.url.startsWith("https://sg.example.test/api/mail/messages?q=us%7Epromo")))

    // sharesRootDomain rejects pages.dev cross-subdomain, IPv4 pseudo-suffix match, and scheme mismatch
    const pagesEnv: EdgeEnv = {
      ...env,
      NODE_SG_ORIGIN_URL: "https://b.pages.dev",
      ALLOW_INSECURE_HTTP: "true",
    }
    const pagesTicket = await handleGatewayRequest({
      request: new Request("https://a.pages.dev/api/gateway/presign-send", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/json" },
        body: JSON.stringify({ mailboxId: "sg~mbx_1", kind: "send" }),
      }),
      env: pagesEnv,
    })
    assert.equal(((await pagesTicket.json()) as { mode: string }).mode, "stream")

    const plainLogin = await handleGatewayRequest({
      request: new Request("http://work.example.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@alpha.test", password: "pw" }),
      }),
      env,
    })
    const plainCookie = (plainLogin.headers.get("Set-Cookie") || "").split(";")[0]
    const schemeTicket = await handleGatewayRequest({
      request: new Request("http://work.example.test/api/gateway/presign-send", {
        method: "POST",
        headers: { Cookie: plainCookie, "Content-Type": "application/json" },
        body: JSON.stringify({ mailboxId: "sg~mbx_1", kind: "send" }),
      }),
      env,
    })
    assert.equal(schemeTicket.status, 200)
    assert.equal(((await schemeTicket.json()) as { mode: string }).mode, "stream")

    const ipEnv: EdgeEnv = {
      ...env,
      NODE_SG_ORIGIN_URL: "https://5.2.3.4",
    }
    const ipTicket = await handleGatewayRequest({
      request: new Request("https://1.2.3.4/api/gateway/presign-send", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/json" },
        body: JSON.stringify({ mailboxId: "sg~mbx_1", kind: "send" }),
      }),
      env: ipEnv,
    })
    assert.equal(ipTicket.status, 200)
    assert.equal(((await ipTicket.json()) as { mode: string }).mode, "stream")

    // send-queue mailboxId=all paginates across 2 nodes with zero skipped items (61 total: 30 + 30 + 1)
    const sq1 = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/send-queue?mailboxId=all", {
        headers: { Cookie: cookie },
      }),
      env,
    })
    const sq1Json = (await sq1.json()) as { items: Array<{ id: string }>; nextCursor?: string }
    assert.equal(sq1Json.items.length, 30)
    assert.ok(sq1Json.nextCursor)
    const sq2 = await handleGatewayRequest({
      request: new Request(
        `https://work.alpha.test/api/mail/send-queue?mailboxId=all&cursor=${encodeURIComponent(sq1Json.nextCursor!)}`,
        { headers: { Cookie: cookie } }
      ),
      env,
    })
    const sq2Json = (await sq2.json()) as { items: Array<{ id: string }>; nextCursor?: string }
    assert.equal(sq2Json.items.length, 30)
    assert.ok(sq2Json.nextCursor)
    const sq3 = await handleGatewayRequest({
      request: new Request(
        `https://work.alpha.test/api/mail/send-queue?mailboxId=all&cursor=${encodeURIComponent(sq2Json.nextCursor!)}`,
        { headers: { Cookie: cookie } }
      ),
      env,
    })
    const sq3Json = (await sq3.json()) as { items: Array<{ id: string }>; nextCursor?: string }
    assert.equal(sq3Json.items.length, 1)
    assert.equal(sq3Json.nextCursor, undefined)
    const allSqIds = new Set([...sq1Json.items, ...sq2Json.items, ...sq3Json.items].map((x) => x.id))
    assert.equal(allSqIds.size, 61)
  } finally {
    globalThis.fetch = origFetch
  }
})

test("round-2 audit fixes: register Email casing, CJK displayName header safety, multiple armor blocks, pgpRateLimits cap, and case-insensitive ID stripping", async () => {
  resetGatewayCachesForTest()
  resetPGPRateLimitsForTest()

  // 1. Multiple concatenated public key blocks rejected by validatePublicArmor
  const twoPubBlocks = [
    "-----BEGIN PGP PUBLIC KEY BLOCK-----",
    "mQENBFfirst==",
    "-----END PGP PUBLIC KEY BLOCK-----",
    "-----BEGIN PGP PUBLIC KEY BLOCK-----",
    "mQENBFsecond==",
    "-----END PGP PUBLIC KEY BLOCK-----",
  ].join("\n")
  assert.equal(validatePublicArmor(twoPubBlocks, false), null)
  assert.equal(validatePublicArmor(twoPubBlocks, true), null)

  // 2. pgpRateLimits hard cap fails closed at 4096 active entries and recovers after window expiry
  const baseMs = 1_700_000_000_000
  for (let i = 0; i < 4096; i++) {
    assert.equal(checkPGPRateLimit(`user-${i}@example.test`, "discover", baseMs), true)
  }
  assert.equal(checkPGPRateLimit("overflow@example.test", "discover", baseMs), false)
  assert.equal(checkPGPRateLimit("overflow@example.test", "discover", baseMs + 61_000), true)
  resetPGPRateLimitsForTest()

  // 3. Case-insensitive ID stripping & conflict detection (while prefixIdsDeep stays exact-case)
  const known = new Set(["sg", "us"])
  const foundNodes = collectCompositeNodeIdsDeep(
    { MailboxId: "us~mbx_1", LABELIDS: ["sg~lbl_2"], subject: "us~ignore" },
    known
  )
  assert.deepEqual(Array.from(foundNodes).sort(), ["sg", "us"])
  const strippedVariant = stripIdsDeep(
    { MailboxId: "us~mbx_1", LABELIDS: ["sg~lbl_2", "keep"], subject: "us~hello" },
    known
  )
  assert.equal(strippedVariant.MailboxId, "mbx_1")
  assert.deepEqual(strippedVariant.LABELIDS, ["lbl_2", "keep"])
  assert.equal(strippedVariant.subject, "us~hello")
  const untouchedPrefix = prefixIdsDeep({ MailboxId: "mbx_1" }, "us")
  assert.equal(untouchedPrefix.MailboxId, "mbx_1")

  // 4. signGatewayHeaders strips control chars and omits non-ASCII actAsName
  const ctrlHeaders = await signGatewayHeaders({
    secret: "s",
    method: "GET",
    path: "/api/me",
    rawQuery: "",
    bodyBytes: new Uint8Array(),
    actAsName: " A\r\n\x00B ",
    nowUnix: 1700000200,
  })
  assert.equal(ctrlHeaders["X-Keaidang-Act-As-Name"], "AB")

  // 5. Register casing bypass + CJK displayName authenticated request
  const env = makeEnv(false)
  let capturedActAsName: string | null | undefined
  let capturedSigV2 = ""
  let capturedTs = ""
  let capturedNonce = ""
  let capturedIat = ""
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    const headers = new Headers(init?.headers)
    if (url === "https://sg.example.test/api/auth/login") {
      return new Response(
        JSON.stringify({
          user: { id: "usr_cjk", email: "k@alpha.test", displayName: "测试管理员", role: "admin" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url === "https://sg.example.test/api/me") {
      capturedActAsName = headers.get("X-Keaidang-Act-As-Name")
      capturedSigV2 = headers.get("X-Keaidang-Gateway-Signature-V2") || ""
      capturedTs = headers.get("X-Keaidang-Timestamp") || ""
      capturedNonce = headers.get("X-Keaidang-Nonce") || ""
      capturedIat = headers.get("X-Keaidang-Session-Iat") || ""
      return new Response(
        JSON.stringify({ user: { id: "usr_cjk", email: "k@alpha.test", displayName: "测试管理员", role: "admin" } }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })
  }) as typeof fetch

  try {
    const upperEmailReg = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ Email: "k@beta.test", password: "Password123!" }),
      }),
      env,
    })
    assert.equal(upperEmailReg.status, 403)

    const dupEmailReg = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ Email: "k@beta.test", email: "ok@alpha.test", password: "Password123!" }),
      }),
      env,
    })
    assert.equal(dupEmailReg.status, 400)

    const cjkLogin = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@alpha.test", password: "pw" }),
      }),
      env,
    })
    assert.equal(cjkLogin.status, 200)
    const cjkCookie = (cjkLogin.headers.get("Set-Cookie") || "").split(";")[0]

    const cjkMe = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me", {
        headers: { Cookie: cjkCookie },
      }),
      env,
    })
    assert.equal(cjkMe.status, 200)
    assert.equal(capturedActAsName, null)
    const emptyBodyHex = await sha256Hex(new Uint8Array())
    const expectedV2 = await hmacSha256Hex(
      "sg-secret-1234567890",
      [
        "v2",
        "GET",
        "/api/me",
        "",
        emptyBodyHex,
        capturedTs,
        capturedNonce,
        "k@alpha.test",
        "admin",
        "",
        "",
        "",
        capturedIat,
        "1",
      ].join("\n")
    )
    assert.equal(capturedSigV2, expectedV2)
  } finally {
    globalThis.fetch = origFetch
  }
})

test("invite-gated secondary domains discovery and cross-node registration", async () => {
  const env = makeEnv(false)
  const origFetch = globalThis.fetch
  const calls: Array<{ url: string; method: string; body: Record<string, unknown> }> = []
  let failUsAvailability = false
  let sgRegisterCalled = false

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    const method = (init?.method || "GET").toUpperCase()
    const rawBody =
      typeof init?.body === "string"
        ? init.body
        : init?.body instanceof Uint8Array
          ? new TextDecoder().decode(init.body)
          : init?.body instanceof ArrayBuffer
            ? new TextDecoder().decode(new Uint8Array(init.body))
            : ""
    let body: Record<string, unknown> = {}
    try {
      body = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {}
    } catch {
      body = {}
    }
    calls.push({ url, method, body })

    if (url.endsWith("/api/internal/relay-map")) {
      const domains = url.includes("sg.example.test") ? ["alpha.test"] : ["beta.test", "gamma.test"]
      return new Response(JSON.stringify({ domains }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url.includes("sg.example.test/api/internal/registration-invites/verify")) {
      const code = String(body.inviteCode || "").toUpperCase()
      return code === "INV-OK"
        ? new Response(JSON.stringify({ valid: true }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
        : new Response(JSON.stringify({ error: "邀请码无效或可用次数已耗尽" }), {
            status: 403,
            headers: { "Content-Type": "application/json" },
          })
    }
    if (url.includes("us.example.test/api/internal/registration/domains")) {
      return new Response(
        JSON.stringify({
          domains: [
            { id: "dom_beta", name: "beta.test" },
            { id: "dom_gamma", name: "gamma.test" },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.includes("us.example.test/api/internal/registration/check-availability")) {
      return failUsAvailability
        ? new Response(JSON.stringify({ error: "该邮箱前缀已被使用，请换一个前缀" }), {
            status: 409,
            headers: { "Content-Type": "application/json" },
          })
        : new Response(JSON.stringify({ ok: true }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
    }
    if (url.includes("sg.example.test/api/internal/registration/create-primary-user")) {
      const headers = new Headers(init?.headers)
      assert.equal(headers.get("X-Keaidang-Act-As"), null)
      sgRegisterCalled = true
      assert.equal("skipMailbox" in body, false)
      assert.equal("domainId" in body, false)
      assert.equal("localPart" in body, false)
      return new Response(
        JSON.stringify({
          user: {
            id: "usr_new",
            email: body.email,
            displayName: body.displayName || "alice",
            role: "user",
          },
          quotaMb: 2048,
        }),
        {
          status: 201,
          headers: {
            "Content-Type": "application/json",
            "X-Keaidang-Session-Issued-At": String(Date.now()),
          },
        }
      )
    }
    if (url.includes("us.example.test/api/internal/registration/provision-mailbox")) {
      assert.equal(body.domainId, "dom_beta")
      assert.equal(body.localPart, "alice")
      assert.equal(body.email, "alice@beta.test")
      assert.equal(body.quotaMb, 2048)
      return new Response(
        JSON.stringify({ ok: true, userId: "usr_us", mailboxId: "mbx_us", address: "alice@beta.test" }),
        { status: 201, headers: { "Content-Type": "application/json" } }
      )
    }
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 })
  }) as typeof fetch

  try {
    // 1. GET rejected with 405
    const getRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/public/invite-domains", { method: "GET" }),
      env,
    })
    assert.equal(getRes.status, 405)

    // 2. Invalid invite code returns 403 and leaks no secondary domains
    const badRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/public/invite-domains", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.10" },
        body: JSON.stringify({ inviteCode: "NOPE" }),
      }),
      env,
    })
    assert.equal(badRes.status, 403)
    const badText = await badRes.text()
    assert.equal(badText.includes("beta.test"), false)

    // 3. Valid invite code unlocks secondary domains with composite IDs
    const okRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/public/invite-domains", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.10" },
        body: JSON.stringify({ inviteCode: "inv-ok" }),
      }),
      env,
    })
    assert.equal(okRes.status, 200)
    const okJson = (await okRes.json()) as { valid: boolean; domains: Array<{ id: string; name: string }> }
    assert.equal(okJson.valid, true)
    assert.deepEqual(okJson.domains, [
      { id: "us~dom_beta", name: "beta.test" },
      { id: "us~dom_gamma", name: "gamma.test" },
    ])

    // 4. Cross-node mismatch (sg~ domainId with beta.test email) -> 400
    const mismatchRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "alice@beta.test",
          domainId: "sg~dom_alpha",
          localPart: "alice",
          inviteCode: "INV-OK",
          password: "Password123!",
        }),
      }),
      env,
    })
    assert.equal(mismatchRes.status, 400)

    // 5. Conflict on secondary node aborts BEFORE calling primary register
    failUsAvailability = true
    sgRegisterCalled = false
    const conflictRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "alice@beta.test",
          domainId: "us~dom_beta",
          localPart: "alice",
          inviteCode: "INV-OK",
          password: "Password123!",
        }),
      }),
      env,
    })
    assert.equal(conflictRes.status, 409)
    assert.equal(sgRegisterCalled, false)

    // 6. Valid secondary registration provisions primary (create-primary-user) + secondary mailbox
    failUsAvailability = false
    sgRegisterCalled = false
    const regRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "alice@beta.test",
          displayName: "Alice",
          domainId: "us~dom_beta",
          localPart: "alice",
          inviteCode: "INV-OK",
          password: "Password123!",
        }),
      }),
      env,
    })
    assert.equal(regRes.status, 201)
    assert.equal(sgRegisterCalled, true)
    assert.equal((regRes.headers.get("Set-Cookie") || "").includes("keaidang_edge_session"), true)
    assert.equal(
      calls.some((c) => c.url.includes("us.example.test/api/internal/registration/provision-mailbox")),
      true
    )
  } finally {
    globalThis.fetch = origFetch
  }
})

test("round-3 security fixes: canonical register, rollback saga, sync-password, 2FA rotation, secondary PGP, presign iat, corrupt KV, unsafe paths, identity map, nodeMxHost, and degraded header gating", async () => {
  resetGatewayCachesForTest()

  // 1. Presigned URLs include iat (ms) right after exp in canonical HMAC and query string
  const nowUnix = 1700000500
  const expectedExp = String(nowUnix + 90)
  const expectedIat = String(nowUnix * 1000)
  const attUrl = new URL(
    await signPresignedAttachmentURL({
      originUrl: "https://sg.example.test",
      presignSecret: "presign-key",
      rawAttachmentId: "att_42",
      uid: "K@Alpha.test",
      adminFlag: "1",
      nowUnix,
    })
  )
  assert.equal(attUrl.searchParams.get("exp"), expectedExp)
  assert.equal(attUrl.searchParams.get("iat"), expectedIat)
  assert.equal(
    attUrl.searchParams.get("sig"),
    await hmacSha256Hex(
      "presign-key",
      ["GET", "att", "att_42", expectedExp, expectedIat, "k@alpha.test", "1"].join("\n")
    )
  )

  const sendUrl = new URL(
    await signPresignedSendURL({
      originUrl: "https://us.example.test",
      presignSecret: "presign-key",
      rawMailboxId: "mbx_99",
      kind: "schedule_send",
      draftId: "drf_7",
      uid: "K@Beta.test",
      nowUnix,
    })
  )
  assert.equal(sendUrl.searchParams.get("exp"), expectedExp)
  assert.equal(sendUrl.searchParams.get("iat"), expectedIat)
  assert.equal(
    sendUrl.searchParams.get("sig"),
    await hmacSha256Hex(
      "presign-key",
      ["POST", "send", "mbx_99", "schedule_send", "drf_7", expectedExp, expectedIat, "k@beta.test"].join("\n")
    )
  )

  // 2. getKV requires delete(); corrupt KV revoked_after* fails closed
  const noDeleteEnv: EdgeEnv = {
    KEAIDANG_ROUTING_KV: {
      async get() {
        return null
      },
      async put() {},
    } as unknown as KVNamespaceLike,
  }
  assert.equal(getKV(noDeleteEnv), null)

  const kvStore = new Map<string, string>()
  const kvTtls = new Map<string, number | undefined>()
  const trackingKV: KVNamespaceLike = {
    async get(key) {
      return kvStore.get(key) ?? null
    },
    async put(key, val, opts) {
      kvStore.set(key, val)
      kvTtls.set(key, opts?.expirationTtl)
    },
    async delete(key) {
      kvStore.delete(key)
    },
  }
  const kvEnv: EdgeEnv = {
    ...makeEnv(false),
    KEAIDANG_ROUTING_KV: trackingKV,
  }
  const createdSession = await createEdgeSession(
    new Request("https://work.alpha.test/api/auth/login"),
    kvEnv,
    { id: "usr_kv", email: "kv@alpha.test", role: "user" }
  )
  const kvCookie = createdSession.setCookieHeader.split(";")[0]
  kvStore.set("revoked_after:kv@alpha.test", "not-a-timestamp")
  assert.equal(
    await readEdgeSession(
      new Request("https://work.alpha.test/api/me", { headers: { Cookie: kvCookie } }),
      kvEnv
    ),
    null
  )
  await assert.rejects(() =>
    createEdgeSession(new Request("https://work.alpha.test/api/auth/login"), kvEnv, {
      id: "usr_kv",
      email: "kv@alpha.test",
      role: "user",
    })
  )
  kvStore.delete("revoked_after:kv@alpha.test")
  kvStore.set("revoked_after_uid:usr_kv", "corrupt")
  assert.equal(
    await readEdgeSession(
      new Request("https://work.alpha.test/api/me", { headers: { Cookie: kvCookie } }),
      kvEnv
    ),
    null
  )
  kvStore.delete("revoked_after_uid:usr_kv")

  // 3. Malformed USER_IDENTITY_MAP & duplicate (nodeId, targetEmail) collisions fail closed with 503
  assert.equal(loadUserIdentityMapWithStatus({ USER_IDENTITY_MAP: "{bad" }).malformed, true)
  const dupMapStatus = loadUserIdentityMapWithStatus({
    USER_IDENTITY_MAP: JSON.stringify({
      "a@alpha.test": { us: "shared@beta.test" },
      "b@alpha.test": { us: "shared@beta.test" },
    }),
  })
  assert.equal(dupMapStatus.malformed, true)
  assert.equal(dupMapStatus.map["a@alpha.test"], undefined)
  assert.equal(dupMapStatus.map["b@alpha.test"], undefined)
  const badMapRes = await handleGatewayRequest({
    request: new Request("https://work.alpha.test/api/public/settings"),
    env: { ...makeEnv(false), USER_IDENTITY_MAP: "{bad" },
  })
  assert.equal(badMapRes.status, 503)

  // 4. End-to-end tests with trackingKV + NODE_US_MX_HOST
  const env: EdgeEnv = {
    ...kvEnv,
    NODE_SG_MX_HOST: "mx-sg.alpha.test",
    NODE_US_MX_HOST: "mx-us.beta.test",
  }
  const origFetch = globalThis.fetch
  const calls: Array<{ url: string; method: string; headers: Headers; body: string }> = []
  let failUsProvision = false
  let failRollback = false
  let failUsDomains = false
  let failUsSyncPassword = false
  let failUsMailboxes = false
  const t0 = Date.now()

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    const method = (init?.method || "GET").toUpperCase()
    const headers = new Headers(init?.headers)
    const body =
      typeof init?.body === "string"
        ? init.body
        : init?.body instanceof Uint8Array
          ? new TextDecoder().decode(init.body)
          : ""
    calls.push({ url, method, headers, body })

    if (url.endsWith("/api/favicon.ico")) {
      return new Response("icon", {
        status: 200,
        headers: { "Content-Type": "image/x-icon", "Cache-Control": "public, max-age=120" },
      })
    }
    if (url.endsWith("/api/internal/relay-map")) {
      const domains = url.includes("sg.example.test") ? ["alpha.test"] : ["beta.test"]
      return new Response(JSON.stringify({ domains }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url.includes("sg.example.test/api/auth/register")) {
      return new Response(JSON.stringify({ user: { id: "usr_p1", email: "new@alpha.test", role: "user" } }), {
        status: 201,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url.includes("sg.example.test/api/internal/registration-invites/verify")) {
      return new Response(JSON.stringify({ valid: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url.includes("us.example.test/api/internal/registration/domains")) {
      if (failUsDomains) return new Response("down", { status: 503 })
      return new Response(JSON.stringify({ domains: [{ id: "dom_beta", name: "beta.test" }] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url.includes("us.example.test/api/internal/registration/check-availability")) {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url.includes("sg.example.test/api/internal/registration/create-primary-user")) {
      return new Response(
        JSON.stringify({
          user: { id: "usr_sec1", email: "bob@beta.test", displayName: "Bob", role: "user" },
          quotaMb: 2048,
        }),
        {
          status: 201,
          headers: {
            "Content-Type": "application/json",
            "X-Keaidang-Session-Issued-At": String(t0),
          },
        }
      )
    }
    if (url.includes("us.example.test/api/internal/registration/provision-mailbox")) {
      if (failUsProvision) return new Response("boom", { status: 500 })
      return new Response(JSON.stringify({ ok: true }), {
        status: 201,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url.includes("sg.example.test/api/internal/registration/rollback-primary-user")) {
      if (failRollback) return new Response("fail", { status: 500 })
      return new Response(JSON.stringify({ ok: true, rolledBack: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }
    if (url.includes("sg.example.test/api/auth/login")) {
      const parsed = body ? (JSON.parse(body) as { email?: string }) : {}
      const isAdmin = parsed.email === "k@alpha.test"
      return new Response(
        JSON.stringify({
          user: {
            id: isAdmin ? "usr_k" : "usr_u",
            email: isAdmin ? "k@alpha.test" : "u@alpha.test",
            role: isAdmin ? "admin" : "user",
            twoFactorEnabled: false,
          },
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "X-Keaidang-Session-Issued-At": String(t0),
          },
        }
      )
    }
    if (url.includes("sg.example.test/api/me") && method === "GET") {
      const actAs = headers.get("X-Keaidang-Act-As") || ""
      return new Response(
        JSON.stringify({
          user: {
            id: actAs === "k@alpha.test" ? "usr_k" : "usr_u",
            email: actAs || "u@alpha.test",
            role: actAs === "k@alpha.test" ? "admin" : "user",
            disabled: false,
            permissions: ["mail.access"],
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.includes("sg.example.test/api/me/2fa/enable") && method === "POST") {
      return new Response(
        JSON.stringify({ user: { id: "usr_u", email: "u@alpha.test", twoFactorEnabled: true } }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "X-Keaidang-Session-Issued-At": String(t0 + 2000),
          },
        }
      )
    }
    if (url.includes("sg.example.test/api/me/2fa/disable") && method === "POST") {
      return new Response(
        JSON.stringify({ user: { id: "usr_u", email: "u@alpha.test", twoFactorEnabled: false } }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "X-Keaidang-Session-Issued-At": String(t0 + 4000),
          },
        }
      )
    }
    if (url.includes("sg.example.test/api/admin/users/usr_u/password") && method === "POST") {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "X-Keaidang-Session-Issued-At": String(t0 + 5000),
        },
      })
    }
    if (url.includes("sg.example.test/api/admin/users") && method === "GET") {
      return new Response(
        JSON.stringify({
          items: [{ id: "usr_u", email: "u@alpha.test", displayName: "U", role: "user", disabled: false }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.includes("us.example.test/api/internal/users/sync-password")) {
      if (failUsSyncPassword) return new Response("down", { status: 500 })
      const parsedBody = body ? (JSON.parse(body) as { revokedAfterMs?: number }) : {}
      return new Response(
        JSON.stringify({ ok: true, found: true, revokedAfterMs: parsedBody.revokedAfterMs || 0 }),
        {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }
      )
    }
    if (url.includes("us.example.test/api/internal/users/revoke-sessions")) {
      const parsedBody = body ? (JSON.parse(body) as { revokedAfterMs?: number }) : {}
      return new Response(
        JSON.stringify({ ok: true, found: true, revokedAfterMs: parsedBody.revokedAfterMs || 0 }),
        {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }
      )
    }
    if (url.includes("sg.example.test/api/mail/mailboxes")) {
      return new Response(
        JSON.stringify({ items: [{ id: "mbx_s1", address: "u@alpha.test", status: "active" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.includes("us.example.test/api/mail/mailboxes")) {
      if (failUsMailboxes) return new Response("down", { status: 503 })
      return new Response(
        JSON.stringify({ items: [{ id: "mbx_u1", address: "u@beta.test", status: "active" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    }
    if (url.includes("sg.example.test/api/internal/pgp/keys")) {
      return new Response(JSON.stringify({ id: "pgpk_sec1" }), {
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
    // hasUnsafePath rejects %2e, %25, //, and encoded /api/% prefixes
    for (const badPath of [
      "/api/mail/a%2eb",
      "/api/mail/a%252e",
      "/api/mail//messages",
      "/api/%69nternal/users/sync",
    ]) {
      const bad = await handleGatewayRequest({
        request: new Request(`https://work.alpha.test${badPath}`),
        env,
      })
      assert.equal(bad.status, 400, `${badPath} must return 400`)
    }

    // /api/favicon.ico passes through origin Cache-Control
    const fav = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/favicon.ico"),
      env,
    })
    assert.equal(fav.headers.get("Cache-Control"), "public, max-age=120")

    // Duplicate-cased Password field rejected with 400
    const dupPwd = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "new@alpha.test",
          password: "Password123!",
          Password: "OtherPassword123!",
        }),
      }),
      env,
    })
    assert.equal(dupPwd.status, 400)

    // Empty KV domain index {} triggers rebuild and writes expirationTtl: 300
    kvStore.set("route:domains:index", "{}")
    const primaryReg = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "new@alpha.test",
          password: "Password123!",
          skipMailbox: true,
          SkipMailbox: true,
        }),
      }),
      env,
    })
    assert.equal(primaryReg.status, 201)
    assert.equal(kvTtls.get("route:domains:index"), 300)
    const sentPrimaryReg = calls.find((c) => c.url.includes("sg.example.test/api/auth/register"))
    assert.ok(sentPrimaryReg)
    const sentPrimaryObj = JSON.parse(sentPrimaryReg.body) as Record<string, unknown>
    assert.equal("skipMailbox" in sentPrimaryObj, false)
    assert.equal("SkipMailbox" in sentPrimaryObj, false)

    // Secondary invite-domains marks degraded: true without leaking node IDs
    failUsDomains = true
    const degradedInv = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/public/invite-domains", {
        method: "POST",
        headers: { "Content-Type": "application/json", "EO-Client-IP": "198.51.100.77" },
        body: JSON.stringify({ inviteCode: "INV-OK" }),
      }),
      env,
    })
    assert.equal(degradedInv.status, 200)
    const degJson = (await degradedInv.json()) as { degraded?: boolean; domains: unknown[] }
    assert.equal(degJson.degraded, true)
    assert.equal(JSON.stringify(degJson).includes('"us"'), false)
    failUsDomains = false

    // Secondary registration rollback on provision-mailbox failure (rollback succeeds vs fails)
    failUsProvision = true
    failRollback = false
    const rbOk = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "bob@beta.test",
          displayName: "Bob",
          domainId: "us~dom_beta",
          localPart: "bob",
          inviteCode: "INV-OK",
          password: "Password123!",
        }),
      }),
      env,
    })
    assert.equal(rbOk.status, 502)
    assert.equal(((await rbOk.json()) as { error: string }).error, "副节点邮箱开通失败，请稍后重试")
    const rollbackCall = calls.find((c) =>
      c.url.includes("sg.example.test/api/internal/registration/rollback-primary-user")
    )
    assert.ok(rollbackCall)
    assert.equal(rollbackCall.headers.get("X-Keaidang-Act-As"), null)
    assert.deepEqual(JSON.parse(rollbackCall.body), {
      userId: "usr_sec1",
      email: "bob@beta.test",
      inviteCode: "INV-OK",
    })

    failRollback = true
    const rbFail = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "bob@beta.test",
          displayName: "Bob",
          domainId: "us~dom_beta",
          localPart: "bob",
          inviteCode: "INV-OK",
          password: "Password123!",
        }),
      }),
      env,
    })
    assert.equal(rbFail.status, 502)
    assert.equal(
      ((await rbFail.json()) as { error: string }).error,
      "账号已创建，但副节点邮箱开通失败，请联系管理员"
    )
    failUsProvision = false
    failRollback = false

    // User login, nodeMxHost, non-admin degraded header suppression, 2FA rotation, and secondary PGP creation
    const userLogin = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "u@alpha.test", password: "Password123!" }),
      }),
      env,
    })
    const userCookie = (userLogin.headers.get("Set-Cookie") || "").split(";")[0]

    const mbxOk = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/mailboxes", {
        headers: { Cookie: userCookie },
      }),
      env,
    })
    const mbxData = (await mbxOk.json()) as { items: Array<{ id: string; nodeMxHost?: string }> }
    assert.equal(mbxData.items.find((m) => m.id === "us~mbx_u1")?.nodeMxHost, "mx-us.beta.test")

    failUsMailboxes = true
    const nonAdminDegraded = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/mail/mailboxes", {
        headers: { Cookie: userCookie },
      }),
      env,
    })
    assert.equal(nonAdminDegraded.headers.get("X-Keaidang-Degraded-Nodes"), null)
    failUsMailboxes = false

    // 2FA enable rotates cookie (twoFactorEnabled=true, issuedAt=t0+2001) and revokes secondary sessions
    const tfaOn = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/2fa/enable", {
        method: "POST",
        headers: { Cookie: userCookie, "Content-Type": "application/json" },
        body: JSON.stringify({ code: "123456" }),
      }),
      env,
    })
    assert.equal(tfaOn.status, 200)
    const tfaOnCookie = (tfaOn.headers.get("Set-Cookie") || "").split(";")[0]
    const tfaOnSession = await readEdgeSession(
      new Request("https://work.alpha.test/api/me", { headers: { Cookie: tfaOnCookie } }),
      env
    )
    assert.equal(tfaOnSession?.twoFactorEnabled, true)
    assert.equal(tfaOnSession?.issuedAt, t0 + 2001)
    assert.ok(
      calls.some(
        (c) =>
          c.url.includes("us.example.test/api/internal/users/revoke-sessions") &&
          c.body.includes(`"revokedAfterMs":${t0 + 2000}`)
      )
    )

    // 2FA disable rotates cookie back (twoFactorEnabled=false, issuedAt=t0+4001)
    const tfaOff = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/2fa/disable", {
        method: "POST",
        headers: { Cookie: tfaOnCookie, "Content-Type": "application/json" },
        body: JSON.stringify({ code: "123456", currentPassword: "Password123!" }),
      }),
      env,
    })
    assert.equal(tfaOff.status, 200)
    const tfaOffCookie = (tfaOff.headers.get("Set-Cookie") || "").split(";")[0]
    const tfaOffSession = await readEdgeSession(
      new Request("https://work.alpha.test/api/me", { headers: { Cookie: tfaOffCookie } }),
      env
    )
    assert.equal(tfaOffSession?.twoFactorEnabled, false)
    assert.equal(tfaOffSession?.issuedAt, t0 + 4001)

    // Secondary PGP key creation forwards machine-only to /api/internal/pgp/keys with canonical allow-list
    const pgpCreate = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/me/pgp/keys", {
        method: "POST",
        headers: { Cookie: tfaOffCookie, "Content-Type": "application/json" },
        body: JSON.stringify({
          ownerEmail: "spoofed@evil.test",
          mailboxAddress: "u@beta.test",
          fingerprint: "ABCD",
          keyId: "1234",
          algorithm: "RSA4096",
          publicKeyArmored: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----",
          encryptedPrivateKeyArmored: "enc",
          isDefault: true,
          expiresAt: "2030-01-01T00:00:00Z",
        }),
      }),
      env,
    })
    assert.equal(pgpCreate.status, 201)
    const pgpCreateBody = (await pgpCreate.json()) as { id?: string }
    assert.equal(pgpCreateBody.id, "pgpk_sec1")
    const pgpCall = calls.find((c) => c.url.includes("sg.example.test/api/internal/pgp/keys"))
    assert.ok(pgpCall)
    assert.equal(pgpCall.headers.get("X-Keaidang-Act-As"), null)
    assert.deepEqual(JSON.parse(pgpCall.body), {
      ownerEmail: "u@alpha.test",
      mailboxAddress: "u@beta.test",
      fingerprint: "ABCD",
      keyId: "1234",
      algorithm: "RSA4096",
      publicKeyArmored: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----",
      encryptedPrivateKeyArmored: "enc",
      isDefault: true,
      expiresAt: "2030-01-01T00:00:00Z",
    })

    // Admin password reset syncs password to secondary and emits X-Keaidang-Degraded-Nodes on failure
    const adminLogin = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "k@alpha.test", password: "Password123!" }),
      }),
      env,
    })
    const adminCookie = (adminLogin.headers.get("Set-Cookie") || "").split(";")[0]
    failUsSyncPassword = true
    const resetRes = await handleGatewayRequest({
      request: new Request("https://work.alpha.test/api/admin/users/usr_u/password", {
        method: "POST",
        headers: { Cookie: adminCookie, "Content-Type": "application/json" },
        body: JSON.stringify({ password: "ResetPassword123!" }),
      }),
      env,
    })
    assert.equal(resetRes.status, 200)
    assert.equal(resetRes.headers.get("X-Keaidang-Degraded-Nodes"), "us")
  } finally {
    globalThis.fetch = origFetch
  }
})