/**
 * Auto mode's server-side classifier review: the client's beta and
 * `safeguards` context reach the CLI subprocess through its env.
 */

import { describe, it, expect, beforeEach, afterEach, setSystemTime } from "bun:test"

import { installSdkMock } from "./sdkMock"
import { installLoggerMock } from "./loggerMock"
import { installMcpToolsMock } from "./mcpToolsMock"
import { assistantMessage, resolveMockSdkSessionId } from "./helpers"

const {
  attachSafeguardResults,
  MAX_EXTRA_BODY_BYTES,
  mergeSafeguardResults,
  safeguardResultsOf,
  safeguardReviewEnv,
  safeguardReviewFromRequest,
} = await import("../proxy/safeguards")

const BETA = "dangerous-tool-use-2026-09-03"
const CONTEXT = [{ type: "dangerous_tool_use", classifier_context: { v: 1, permission_mode: "auto" } }]

const verdicts = (toolUses: Record<string, string>) => [{
  type: "dangerous_tool_use",
  status: {
    type: "available",
    tool_uses: Object.fromEntries(Object.entries(toolUses).map(([id, outcome]) => [id, { type: "evaluated", outcome }])),
  },
}]

describe("safeguardReviewFromRequest", () => {
  it("asks for nothing without the beta or the field", () => {
    expect(safeguardReviewFromRequest(undefined, {})).toBeUndefined()
    expect(safeguardReviewFromRequest("claude-code-20250219,oauth-2025-04-20", { messages: [] })).toBeUndefined()
  })

  it("keeps only the review's beta values, once each", () => {
    expect(safeguardReviewFromRequest(`claude-code-20250219, ${BETA},${BETA}`, { safeguards: CONTEXT }))
      .toEqual({ betas: [BETA], safeguards: CONTEXT })
  })

  it("mirrors a client that sends the beta without the context", () => {
    expect(safeguardReviewFromRequest(BETA, { messages: [] })).toEqual({ betas: [BETA] })
  })

  it("mirrors a client that sends the context without the beta", () => {
    expect(safeguardReviewFromRequest(undefined, { safeguards: CONTEXT })).toEqual({ betas: [], safeguards: CONTEXT })
  })
})

describe("safeguardReviewEnv", () => {
  it("adds nothing for a request that asks for nothing", () => {
    expect(safeguardReviewEnv(undefined, {})).toEqual({ kind: "none" })
  })

  it("puts the beta and the context in the CLI env", () => {
    expect(safeguardReviewEnv({ betas: [BETA], safeguards: CONTEXT }, {})).toEqual({
      kind: "env",
      env: { ANTHROPIC_BETAS: BETA, CLAUDE_CODE_EXTRA_BODY: JSON.stringify({ safeguards: CONTEXT }) },
    })
  })

  it("keeps the operator's own betas and extra body", () => {
    const result = safeguardReviewEnv({ betas: [BETA], safeguards: CONTEXT }, {
      ANTHROPIC_BETAS: "context-1m-2025-08-07",
      CLAUDE_CODE_EXTRA_BODY: JSON.stringify({ service_tier: "auto" }),
    })
    expect(result).toEqual({
      kind: "env",
      env: {
        ANTHROPIC_BETAS: `context-1m-2025-08-07,${BETA}`,
        CLAUDE_CODE_EXTRA_BODY: JSON.stringify({ service_tier: "auto", safeguards: CONTEXT }),
      },
    })
  })

  it("sends only the beta when the client sent only the beta", () => {
    expect(safeguardReviewEnv({ betas: [BETA] }, {})).toEqual({ kind: "env", env: { ANTHROPIC_BETAS: BETA } })
  })

  it("skips the context rather than overwrite an operator extra body it cannot merge", () => {
    expect(safeguardReviewEnv({ betas: [BETA], safeguards: CONTEXT }, { CLAUDE_CODE_EXTRA_BODY: "not json" }))
      .toEqual({ kind: "skipped", reason: "extra-body-not-an-object" })
    expect(safeguardReviewEnv({ betas: [BETA], safeguards: CONTEXT }, { CLAUDE_CODE_EXTRA_BODY: "[1]" }))
      .toEqual({ kind: "skipped", reason: "extra-body-not-an-object" })
  })

  it("skips a context too large for one environment string", () => {
    const huge = [{ type: "dangerous_tool_use", classifier_context: { pad: "x".repeat(MAX_EXTRA_BODY_BYTES) } }]
    expect(safeguardReviewEnv({ betas: [BETA], safeguards: huge }, {})).toEqual({ kind: "skipped", reason: "too-large" })
  })
})

describe("verdicts on message_delta", () => {
  it("reads them from the delta of a message_delta only", () => {
    const results = verdicts({ toolu_a: "not_flagged" })
    expect(safeguardResultsOf({ type: "message_delta", delta: { stop_reason: "tool_use", safeguard_results: results } })).toEqual(results)
    expect(safeguardResultsOf({ type: "message_delta", delta: { stop_reason: "tool_use" } })).toBeUndefined()
    expect(safeguardResultsOf({ type: "message_start", message: { safeguard_results: results } })).toBeUndefined()
  })

  it("pools per-call verdicts across turns and keeps the later one for a repeated call", () => {
    const merged = mergeSafeguardResults(
      verdicts({ toolu_a: "not_flagged", toolu_b: "not_flagged" }),
      verdicts({ toolu_b: "flagged", toolu_c: "not_flagged" }),
    )
    expect(merged).toEqual(verdicts({ toolu_a: "not_flagged", toolu_b: "flagged", toolu_c: "not_flagged" }))
  })

  it("never invents a verdict", () => {
    expect(mergeSafeguardResults(undefined, undefined)).toBeUndefined()
    const results = verdicts({ toolu_a: "flagged" })
    expect(mergeSafeguardResults(results, undefined)).toEqual(results)
    const event = { type: "message_delta", delta: { stop_reason: "tool_use" } }
    expect(attachSafeguardResults(event, undefined)).toEqual({ type: "message_delta", delta: { stop_reason: "tool_use" } })
  })

  it("keeps the later result when a status is not available", () => {
    const unavailable = [{ type: "dangerous_tool_use", status: { type: "unavailable" } }]
    expect(mergeSafeguardResults(verdicts({ toolu_a: "not_flagged" }), unavailable)).toEqual(unavailable)
  })

  it("attaches pooled verdicts to a message_delta's delta", () => {
    const results = verdicts({ toolu_a: "not_flagged" })
    const event: Record<string, unknown> = { type: "message_delta", delta: { stop_reason: "tool_use" } }
    expect(attachSafeguardResults(event, results))
      .toEqual({ type: "message_delta", delta: { stop_reason: "tool_use", safeguard_results: results } })
  })
})

let queryEnvs: Array<Record<string, string | undefined>> = []
let queryResumes: Array<string | undefined> = []
/** When set, every resumed query is refused with this error. */
let refuseResume: string | undefined

installSdkMock(() => ({
  query: (opts: any) => {
    queryEnvs.push(opts.options?.env || {})
    queryResumes.push(opts.options?.resume)
    const sessionId = resolveMockSdkSessionId(opts.options, "sdk-1")
    return (async function* () {
      if (refuseResume && opts.options?.resume) throw new Error(refuseResume)
      yield { ...assistantMessage([{ type: "text", text: "ok" }]), session_id: sessionId }
    })()
  },
  createSdkMcpServer: () => ({ type: "sdk", name: "test", instance: {} }),
  tool: () => ({}),
}), "safeguards.test.ts")

installLoggerMock(() => ({
  claudeLog: () => {},
  withClaudeLogContext: (_ctx: any, fn: any) => fn(),
}))

installMcpToolsMock(() => ({
  createOpencodeMcpServer: () => ({ type: "sdk", name: "opencode", instance: {} }),
}))

const { createProxyServer, clearSessionCache } = await import("../proxy/server")

const proxies: ReturnType<typeof createProxyServer>[] = []
function post(body: Record<string, unknown>, headers: Record<string, string> = {}) {
  const proxy = createProxyServer({ port: 0, host: "127.0.0.1", silent: true })
  proxies.push(proxy)
  return proxy.app.fetch(new Request("http://localhost/v1/messages", {
    method: "POST",
    headers: { "Content-Type": "application/json", "user-agent": "claude-cli/2.1.346", ...headers },
    body: JSON.stringify(body),
  }))
}

const message = (extra: Record<string, unknown> = {}) => ({
  model: "sonnet", max_tokens: 50, stream: false, messages: [{ role: "user", content: "hi" }], ...extra,
})

describe("the auto-mode review reaches the subprocess env", () => {
  let savedBetas: string | undefined
  let savedExtraBody: string | undefined

  beforeEach(async () => {
    await clearSessionCache()
    queryEnvs = []
    queryResumes = []
    refuseResume = undefined
    savedBetas = process.env.ANTHROPIC_BETAS
    savedExtraBody = process.env.CLAUDE_CODE_EXTRA_BODY
    delete process.env.ANTHROPIC_BETAS
    delete process.env.CLAUDE_CODE_EXTRA_BODY
  })

  afterEach(async () => {
    for (const proxy of proxies.splice(0)) await proxy.closeBackend?.()
    if (savedBetas === undefined) delete process.env.ANTHROPIC_BETAS
    else process.env.ANTHROPIC_BETAS = savedBetas
    if (savedExtraBody === undefined) delete process.env.CLAUDE_CODE_EXTRA_BODY
    else process.env.CLAUDE_CODE_EXTRA_BODY = savedExtraBody
  })

  it("adds nothing to a request that does not ask for review", async () => {
    const res = await post(message(), { "anthropic-beta": "claude-code-20250219" })
    expect(res.status).toBe(200)
    expect(queryEnvs[0]!.ANTHROPIC_BETAS).toBeUndefined()
    expect(queryEnvs[0]!.CLAUDE_CODE_EXTRA_BODY).toBeUndefined()
  })

  it("forwards the beta and the context of a request that asks for review", async () => {
    const res = await post(message({ safeguards: CONTEXT }), { "anthropic-beta": `claude-code-20250219,${BETA}` })
    expect(res.status).toBe(200)
    expect(queryEnvs[0]!.ANTHROPIC_BETAS).toBe(BETA)
    expect(JSON.parse(queryEnvs[0]!.CLAUDE_CODE_EXTRA_BODY!)).toEqual({ safeguards: CONTEXT })
  })

  it("merges with the operator's inherited betas and extra body", async () => {
    process.env.ANTHROPIC_BETAS = "context-1m-2025-08-07"
    process.env.CLAUDE_CODE_EXTRA_BODY = JSON.stringify({ service_tier: "auto" })
    const res = await post(message({ safeguards: CONTEXT }), { "anthropic-beta": BETA })
    expect(res.status).toBe(200)
    expect(queryEnvs[0]!.ANTHROPIC_BETAS).toBe(`context-1m-2025-08-07,${BETA}`)
    expect(JSON.parse(queryEnvs[0]!.CLAUDE_CODE_EXTRA_BODY!)).toEqual({ service_tier: "auto", safeguards: CONTEXT })
  })

  it("leaves the operator's extra body untouched when it cannot merge", async () => {
    process.env.CLAUDE_CODE_EXTRA_BODY = "not json"
    const res = await post(message({ safeguards: CONTEXT }), { "anthropic-beta": BETA })
    expect(res.status).toBe(200)
    expect(queryEnvs[0]!.CLAUDE_CODE_EXTRA_BODY).toBe("not json")
    expect(queryEnvs[0]!.ANTHROPIC_BETAS).toBeUndefined()
  })

  it.each([
    ["Extra Usage", "JSON", "Out of extra usage", false],
    ["Extra Usage", "SSE", "Out of extra usage", true],
    ["lost session", "JSON", "No conversation found with session ID: gone", false],
    ["lost session", "SSE", "No conversation found with session ID: gone", true],
  ] as const)("keeps the review on a cold side-call fork and its fresh replay (%s, %s)", async (_refusal, _transport, error, stream) => {
    const savedDelay = process.env.MERIDIAN_BUSY_RETRY_DELAY_MS
    process.env.MERIDIAN_BUSY_RETRY_DELAY_MS = "0"
    const session = "safeguards-session"
    const headers = { "x-meridian-agent": "pi", "anthropic-beta": BETA }
    const metadata = { user_id: JSON.stringify({ session_id: session }) }
    const first = { role: "user", content: "read the config" }
    try {
      const turn = await post(message({ metadata, messages: [first] }), { ...headers, "x-claude-code-session-id": session })
      expect(turn.status).toBe(200)
      await turn.text()
      queryEnvs = []
      queryResumes = []
      // Past the one-hour cache, so the side call's fork is a cold one.
      setSystemTime(new Date(Date.now() + 61 * 60_000))
      refuseResume = error
      const side = await post(message({
        metadata, stream, safeguards: CONTEXT,
        messages: [first, { role: "assistant", content: "ok" }, { role: "user", content: "recap" }],
      }), { ...headers, "x-claude-code-session-id": `${session}:side:1` })
      expect(side.status).toBe(200)
      await side.text()
    } finally {
      setSystemTime()
      if (savedDelay === undefined) delete process.env.MERIDIAN_BUSY_RETRY_DELAY_MS
      else process.env.MERIDIAN_BUSY_RETRY_DELAY_MS = savedDelay
    }

    expect(queryResumes[0]).toBeDefined()
    expect(queryEnvs[0]!.FORCE_PROMPT_CACHING_5M).toBeUndefined()
    expect(queryResumes.at(-1)).toBeUndefined()
    expect(queryEnvs.at(-1)!.FORCE_PROMPT_CACHING_5M).toBe("1")
    for (const env of queryEnvs) {
      expect(env.ANTHROPIC_BETAS).toBe(BETA)
      expect(JSON.parse(env.CLAUDE_CODE_EXTRA_BODY!)).toEqual({ safeguards: CONTEXT })
    }
  })
})
