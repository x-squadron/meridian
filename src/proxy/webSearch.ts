/**
 * Claude Code's WebSearch, run on the client's behalf.
 *
 * Claude Code's WebSearch tool sends a side request whose only tool is
 * Anthropic's native `web_search_*` server tool. The Agent SDK path has no
 * server tools, but the SDK's own WebSearch works on a Claude Max account. So
 * the SDK runs the search, and its result goes back in the blocks the client
 * reads from the native tool: `server_tool_use`, then `web_search_tool_result`.
 *
 * Pure — no I/O.
 */

/** The SDK's built-in search tool. */
export const SDK_WEB_SEARCH_TOOL = "WebSearch"

const WEB_SEARCH_TYPE = /^web_search_\d+$/

interface WebSearchLink { title: string; url: string }

export type WebSearchBlock =
  | { type: "server_tool_use"; id: string; name: "web_search"; input: { query: string } }
  | {
    type: "web_search_tool_result"
    tool_use_id: string
    content:
      | Array<{ type: "web_search_result"; title: string; url: string; encrypted_content: string; page_age: null }>
      | { type: "web_search_tool_result_error"; error_code: "unavailable" }
  }

export interface WebSearchDomains {
  allowed_domains?: string[]
  blocked_domains?: string[]
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const strings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === "string" && item !== "") : []

/** The request's native search tool, when that is the only tool it carries. */
function soleWebSearchTool(body: unknown): Record<string, unknown> | undefined {
  if (!isRecord(body) || !Array.isArray(body.tools) || body.tools.length !== 1) return undefined
  const tool: unknown = body.tools[0]
  return isRecord(tool) && typeof tool.type === "string" && WEB_SEARCH_TYPE.test(tool.type) ? tool : undefined
}

export function isWebSearchRequest(body: unknown): boolean {
  return soleWebSearchTool(body) !== undefined
}

/** The domain limits the client put on its search tool. */
export function webSearchDomains(body: unknown): WebSearchDomains {
  const tool = soleWebSearchTool(body)
  const allowed = strings(tool?.allowed_domains)
  const blocked = strings(tool?.blocked_domains)
  return {
    ...(allowed.length > 0 ? { allowed_domains: allowed } : {}),
    ...(blocked.length > 0 ? { blocked_domains: blocked } : {}),
  }
}

/** The SDK tool's input under the client's limits, which replace any the model chose. */
export function limitWebSearchInput(input: unknown, domains: WebSearchDomains): Record<string, unknown> {
  const { allowed_domains: _allowed, blocked_domains: _blocked, ...rest } = isRecord(input) ? input : {}
  return { ...rest, ...domains }
}

function linksOf(results: unknown): WebSearchLink[] {
  if (!Array.isArray(results)) return []
  return results.flatMap((result: unknown) => isRecord(result) && Array.isArray(result.content) ? result.content : [])
    .flatMap((link: unknown) => isRecord(link) && typeof link.url === "string"
      ? [{ url: link.url, title: typeof link.title === "string" ? link.title : link.url }]
      : [])
}

/**
 * The client's blocks for one SDK `user` message, or none when the message is
 * not a tool result. `tool_use_result` is the SDK's structured output: the
 * query and its links, or an error string when the search failed.
 */
export function webSearchBlocks(message: unknown): WebSearchBlock[] {
  if (!isRecord(message) || message.type !== "user" || !isRecord(message.message)) return []
  const content = message.message.content
  const result: unknown = Array.isArray(content)
    ? content.find((block: unknown) => isRecord(block) && block.type === "tool_result")
    : undefined
  if (!isRecord(result) || typeof result.tool_use_id !== "string") return []
  const output = isRecord(message.tool_use_result) ? message.tool_use_result : undefined
  const id = `srvtoolu_${result.tool_use_id.replace(/^toolu_/, "")}`
  return [
    { type: "server_tool_use", id, name: "web_search", input: { query: typeof output?.query === "string" ? output.query : "" } },
    {
      type: "web_search_tool_result",
      tool_use_id: id,
      content: result.is_error === true || !output
        ? { type: "web_search_tool_result_error", error_code: "unavailable" }
        : linksOf(output.results).map(({ title, url }) => ({
          type: "web_search_result", title, url, encrypted_content: "", page_age: null,
        })),
    },
  ]
}

interface CompleteMessage {
  content: ReadonlyArray<Record<string, unknown>>
  stop_reason: string
  usage: Record<string, unknown>
}

/** A finished message as the event stream the client asked for. */
export function messageAsSse(message: CompleteMessage): string {
  const { content, stop_reason, usage } = message
  const events: Array<{ type: string } & Record<string, unknown>> = [{
    type: "message_start",
    message: { ...message, content: [], stop_reason: null, stop_sequence: null, usage: { ...usage, output_tokens: 0 } },
  }]
  content.forEach((block, index) => {
    const [start, delta] = block.type === "text"
      ? [{ ...block, text: "" }, { type: "text_delta", text: block.text }]
      : block.type === "server_tool_use"
        ? [{ ...block, input: {} }, { type: "input_json_delta", partial_json: JSON.stringify(block.input) }]
        : [block, undefined]
    events.push({ type: "content_block_start", index, content_block: start })
    if (delta) events.push({ type: "content_block_delta", index, delta })
    events.push({ type: "content_block_stop", index })
  })
  events.push({ type: "message_delta", delta: { stop_reason, stop_sequence: null }, usage }, { type: "message_stop" })
  return events.map((event) => `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`).join("")
}
