/**
 * Auto mode's server-side classifier review (Claude Code). Leaf module, pure.
 *
 * In auto mode Claude Code asks the API to review its tool calls: an
 * `anthropic-beta: dangerous-tool-use-*` value with a `safeguards` body field
 * that carries the client's classifier context. The API answers per tool call
 * in `delta.safeguard_results` of the final message_delta. The CLI subprocess
 * builds the upstream request, so the pair reaches it through
 * ANTHROPIC_BETAS and CLAUDE_CODE_EXTRA_BODY. See proxy-core SPEC, Decisions.
 */

/** Beta values that ask the API for the review. */
export const SAFEGUARD_BETA_PREFIX = "dangerous-tool-use-"

/**
 * Upper bound for the CLAUDE_CODE_EXTRA_BODY value. Linux refuses to start a
 * process when one environment string exceeds 128 KiB (MAX_ARG_STRLEN), so a
 * larger context is dropped rather than allowed to fail the request.
 */
export const MAX_EXTRA_BODY_BYTES = 120_000

/** What a client request asks for, exactly as the client sent it. */
export interface SafeguardReview {
  /** The review's `anthropic-beta` values. Empty when the client sent none. */
  betas: string[]
  /** The `safeguards` body field, forwarded verbatim. Absent when not sent. */
  safeguards?: unknown
}

export type SafeguardEnvResult =
  | { kind: "none" }
  | { kind: "env"; env: Record<string, string> }
  | { kind: "skipped"; reason: "extra-body-not-an-object" | "too-large" }

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value)

/**
 * The review a client request asks for, or undefined when it asks for none.
 * Each half is mirrored as sent: Claude Code keeps the beta and stops sending
 * `safeguards` once it falls back to local classification, and a direct
 * connection would see exactly that.
 */
export function safeguardReviewFromRequest(betaHeader: string | undefined, body: unknown): SafeguardReview | undefined {
  const betas = [...new Set((betaHeader ?? "")
    .split(",")
    .map((beta) => beta.trim())
    .filter((beta) => beta.startsWith(SAFEGUARD_BETA_PREFIX)))]
  const hasSafeguards = isRecord(body) && body.safeguards !== undefined
  if (betas.length === 0 && !hasSafeguards) return undefined
  return hasSafeguards ? { betas, safeguards: body.safeguards } : { betas }
}

/**
 * The CLI env that carries a review upstream, merged with the values the CLI
 * would otherwise inherit so an operator's own betas and extra body survive.
 */
export function safeguardReviewEnv(
  review: SafeguardReview | undefined,
  inherited: Record<string, string | undefined>,
): SafeguardEnvResult {
  if (!review) return { kind: "none" }
  const env: Record<string, string> = {}

  if (review.betas.length > 0) {
    const existing = (inherited.ANTHROPIC_BETAS ?? "").split(",").map((beta) => beta.trim()).filter(Boolean)
    env.ANTHROPIC_BETAS = [...new Set([...existing, ...review.betas])].join(",")
  }

  if ("safeguards" in review) {
    let extraBody: Record<string, unknown> = {}
    const raw = inherited.CLAUDE_CODE_EXTRA_BODY
    if (raw !== undefined && raw.trim() !== "") {
      let parsed: unknown
      try {
        parsed = JSON.parse(raw)
      } catch {
        return { kind: "skipped", reason: "extra-body-not-an-object" }
      }
      if (!isRecord(parsed)) return { kind: "skipped", reason: "extra-body-not-an-object" }
      extraBody = parsed
    }
    const value = JSON.stringify({ ...extraBody, safeguards: review.safeguards })
    if (Buffer.byteLength(value, "utf8") > MAX_EXTRA_BODY_BYTES) return { kind: "skipped", reason: "too-large" }
    env.CLAUDE_CODE_EXTRA_BODY = value
  }

  return Object.keys(env).length > 0 ? { kind: "env", env } : { kind: "none" }
}

/** The verdicts a message_delta stream event carries, if any. */
export function safeguardResultsOf(event: unknown): unknown {
  if (!isRecord(event) || event.type !== "message_delta" || !isRecord(event.delta)) return undefined
  return event.delta.safeguard_results
}

/**
 * Combine the verdicts of two upstream turns that end up in one client
 * response. Results of the same `type` whose statuses are both `available`
 * pool their per-call verdicts; anything else keeps the later result.
 */
export function mergeSafeguardResults(previous: unknown, next: unknown): unknown {
  if (next === undefined) return previous
  if (previous === undefined || !Array.isArray(previous) || !Array.isArray(next)) return next
  const merged: unknown[] = [...previous]
  for (const entry of next) {
    const at = merged.findIndex((existing) => isRecord(existing) && isRecord(entry) && existing.type === entry.type)
    if (at === -1) {
      merged.push(entry)
      continue
    }
    const existing = merged[at]
    if (
      isRecord(existing) && isRecord(entry)
      && isRecord(existing.status) && isRecord(entry.status)
      && existing.status.type === "available" && entry.status.type === "available"
      && isRecord(existing.status.tool_uses) && isRecord(entry.status.tool_uses)
    ) {
      merged[at] = {
        ...entry,
        status: { ...entry.status, tool_uses: { ...existing.status.tool_uses, ...entry.status.tool_uses } },
      }
    } else {
      merged[at] = entry
    }
  }
  return merged
}

/** Put verdicts on a message_delta event's `delta`. Mutates and returns the event. */
export function attachSafeguardResults<T>(event: T, results: unknown): T {
  if (results === undefined || !isRecord(event) || event.type !== "message_delta") return event
  const record: Record<string, unknown> = event
  const delta = isRecord(record.delta) ? record.delta : {}
  delta.safeguard_results = results
  record.delta = delta
  return event
}
