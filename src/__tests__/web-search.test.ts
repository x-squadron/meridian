/** Claude Code's WebSearch request, detected and answered — pure functions, no mocks. */
import { describe, expect, it } from "bun:test"
import { isClaudeCodeAuxiliaryRequest } from "../proxy/adapters/claudecode"
import { isWebSearchRequest, limitWebSearchInput, messageAsSse, webSearchBlocks, webSearchDomains } from "../proxy/webSearch"
import { parseSSE } from "./helpers"

const search = { type: "web_search_20250305", name: "web_search", max_uses: 8 }
const toolResult = (output: unknown, isError = false) => ({
  type: "user",
  message: { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_1", content: "text", is_error: isError }] },
  tool_use_result: output,
})

describe("isWebSearchRequest", () => {
  it("accepts a request whose only tool is the native search, whatever its date", () => {
    expect(isWebSearchRequest({ tools: [search] })).toBe(true)
    expect(isWebSearchRequest({ tools: [{ ...search, type: "web_search_20260209" }] })).toBe(true)
  })

  it("refuses a search beside other tools, web_fetch, custom tools and malformed bodies", () => {
    for (const body of [
      undefined, null, {}, { tools: null }, { tools: [] }, { tools: [null] },
      { tools: [search, { name: "Read", input_schema: {} }] },
      { tools: [{ type: "web_fetch_20250910", name: "web_fetch" }] },
      { tools: [{ name: "web_search", input_schema: {} }] },
    ]) expect(isWebSearchRequest(body)).toBe(false)
  })
})

describe("domain limits", () => {
  it("replaces the model's domains with the client's", () => {
    const domains = webSearchDomains({ tools: [{ ...search, allowed_domains: ["nodejs.org", 3, ""] }] })
    expect(domains).toEqual({ allowed_domains: ["nodejs.org"] })
    expect(limitWebSearchInput({ query: "q", allowed_domains: ["evil.com"], blocked_domains: ["x.com"] }, domains))
      .toEqual({ query: "q", allowed_domains: ["nodejs.org"] })
  })

  it("adds none when the client set none", () => {
    expect(limitWebSearchInput({ query: "q", allowed_domains: ["a.com"] }, webSearchDomains({ tools: [search] }))).toEqual({ query: "q" })
  })
})

describe("webSearchBlocks", () => {
  it("returns the query and links in the native tool's blocks", () => {
    expect(webSearchBlocks(toolResult({
      query: "node release",
      results: [{ tool_use_id: "srvtoolu_x", content: [{ title: "Node", url: "https://nodejs.org" }, { url: "https://a.b" }] }, "summary"],
    }))).toEqual([
      { type: "server_tool_use", id: "srvtoolu_1", name: "web_search", input: { query: "node release" } },
      { type: "web_search_tool_result", tool_use_id: "srvtoolu_1", content: [
        { type: "web_search_result", title: "Node", url: "https://nodejs.org", encrypted_content: "", page_age: null },
        { type: "web_search_result", title: "https://a.b", url: "https://a.b", encrypted_content: "", page_age: null },
      ] },
    ])
  })

  it("reports a failed search as an error, not as no results", () => {
    expect(webSearchBlocks(toolResult("Error: boom", true))[1]).toEqual({
      type: "web_search_tool_result", tool_use_id: "srvtoolu_1", content: { type: "web_search_tool_result_error", error_code: "unavailable" },
    })
  })

  it("ignores every other message", () => {
    for (const message of [undefined, { type: "assistant", message: { content: [] } }, { type: "user", message: { content: "hi" } }]) {
      expect(webSearchBlocks(message)).toEqual([])
    }
  })
})

describe("messageAsSse", () => {
  it("streams each block so that a client rebuilds the same message", () => {
    const events = parseSSE(messageAsSse({
      content: [{ type: "server_tool_use", id: "s", name: "web_search", input: { query: "q" } }, { type: "text", text: "Hello\n\n\"x\"" }],
      stop_reason: "end_turn", usage: { input_tokens: 1, output_tokens: 2 },
    }))
    expect(events.map(({ event }) => event)).toEqual([
      "message_start", "content_block_start", "content_block_delta", "content_block_stop",
      "content_block_start", "content_block_delta", "content_block_stop", "message_delta", "message_stop",
    ])
    expect(JSON.parse((events[2]!.data as { delta: { partial_json: string } }).delta.partial_json)).toEqual({ query: "q" })
    expect((events[5]!.data as { delta: { text: string } }).delta.text).toBe("Hello\n\n\"x\"")
  })
})

it("keeps a search out of the conversation that made it, streamed or classed as a turn", () => {
  const body = { stream: true, tools: [search], metadata: { user_id: JSON.stringify({ session_id: "1b2b21f1-bc89-4994-afb2-b3628a87feba" }) } }
  expect(isClaudeCodeAuxiliaryRequest(undefined, body, undefined, true)).toBe(true)
  expect(isClaudeCodeAuxiliaryRequest("main", body)).toBe(true)
})
