import type { RateLimit } from "./usage-schema";
import { historicalTime } from "./completion-time";
import { needsNumberReviver } from "../contract-json";
import { parseUniqueJson } from "../json-keys";

const empty = {
  inputTokens: 0,
  cachedInputTokens: 0,
  cacheWriteInputTokens: 0,
  outputTokens: 0,
  reasoningOutputTokens: 0,
  totalTokens: 0,
};
export const tokenFields = Object.keys(empty) as (keyof typeof empty)[];

export type Tokens = typeof empty & {
  cacheWriteInputTokensReported?: boolean;
};

export interface RolloutUsage {
  parentThreadId?: string;
  tokens: Tokens;
  warnings: Set<string>;
  tokensUpdatedAt?: bigint;
  rateLimits: Map<string, RateLimit>;
}

export class UsageError extends Error {
  constructor(message = "Scan cost includes invalid measured token usage.") {
    super(message);
  }
}

export function emptyTokens(): Tokens {
  return { ...empty };
}

export function addTokens(total: Tokens, addition: Tokens) {
  for (const key of tokenFields) {
    total[key] += addition[key];
    if (!Number.isSafeInteger(total[key])) throw new UsageError();
  }
  if (addition.cacheWriteInputTokensReported === false)
    total.cacheWriteInputTokensReported = false;
}

export function uncachedInput(tokens: Tokens) {
  return (
    tokens.inputTokens - tokens.cachedInputTokens - tokens.cacheWriteInputTokens
  );
}

export function hasTokenBreakdown(tokens: Tokens) {
  return (
    uncachedInput(tokens) >= 0 &&
    tokens.totalTokens === tokens.inputTokens + tokens.outputTokens
  );
}

// Usage receipts compare UTC instants at microsecond precision.
export function timestamp(value: unknown): bigint | undefined {
  if (typeof value !== "string" || value.endsWith("z")) return;
  const parts = historicalTime(value);
  if (!parts || parts.second < -62135596800 || parts.second >= 253402300800)
    return;
  return (
    BigInt(parts.second) * 1_000_000n +
    BigInt(parts.fraction.slice(0, 6).padEnd(6, "0"))
  );
}

export function isoformat(time: bigint) {
  const fraction = ((time % 1_000_000n) + 1_000_000n) % 1_000_000n;
  const date = new Date(Number((time - fraction) / 1000n)).toISOString();
  return (
    date.slice(0, 19) +
    (fraction ? "." + String(fraction).padStart(6, "0") : "") +
    "+00:00"
  );
}

const decoder = new TextDecoder("utf-8", { fatal: true });

function decodeUsage(line: Buffer) {
  // The rollout reader accepts the byte encodings specified for JSON.
  const little = line[0] === 0xff && line[1] === 0xfe;
  const big = line[0] === 0xfe && line[1] === 0xff;
  if (
    line.length >= 4 &&
    ((line[0] === 0 && line[1] === 0) ||
      ((little || line[1] === 0) && line[2] === 0 && line[3] === 0))
  ) {
    if (line.length % 4) throw new SyntaxError("Invalid UTF-32 record.");
    const le = little || line[0] !== 0;
    let out = "";
    for (let i = 0; i < line.length; i += 4) {
      const point = le ? line.readUInt32LE(i) : line.readUInt32BE(i);
      if (i === 0 && point === 0xfeff) continue;
      if (point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff))
        throw new SyntaxError("Invalid UTF-32 record.");
      out += String.fromCodePoint(point);
    }
    return out;
  }
  if (little || big || line[0] === 0 || line[1] === 0)
    return new TextDecoder(little || line[1] === 0 ? "utf-16le" : "utf-16be", {
      fatal: true,
    }).decode(line);
  return decoder.decode(line);
}

export function parseUsageJson(line: Buffer | string, strict = false): unknown {
  const stored = typeof line === "string";
  const text = stored
    ? line.toWellFormed().replace(/^\ufeff/u, "")
    : decodeUsage(line);
  if (!needsNumberReviver(text)) return parseUniqueJson(text);
  return parseUniqueJson(
    text,
    (key, value: unknown, context?: { source?: string }) => {
      // Decimal and exponential spellings are not integer counters. Rollouts
      // and historical reads can retain independent fields. Billing cannot.
      if (typeof value !== "number") return value;
      const counter =
        key.endsWith("_tokens") ||
        key === "window_minutes" ||
        key === "resets_at" ||
        (stored && /(?:Tokens|Count|windowMinutes|resetsAt)$/u.test(key));
      if (
        counter &&
        (!Number.isSafeInteger(value) || /[.eE]/u.test(context?.source ?? ""))
      ) {
        if (strict) throw new UsageError();
        return null;
      }
      if (strict && !Number.isFinite(value)) throw new UsageError();
      return value;
    },
  );
}
