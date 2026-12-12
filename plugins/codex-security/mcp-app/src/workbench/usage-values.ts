import { completionTime } from "./migrations";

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

export interface LimitWindow {
  usedPercent: number;
  windowMinutes: number | null;
  resetsAt: number | null;
}

export interface RateLimit {
  limitId: string;
  observedAt: string;
  primary: LimitWindow | null;
  secondary: LimitWindow | null;
}

export interface RolloutUsage {
  tokens: Tokens;
  warnings: Set<string>;
  tokensUpdatedAt?: bigint;
  rateLimits: Map<string, RateLimit>;
}

export class UsageRequiresPython extends Error {}

export function emptyTokens(): Tokens {
  return { ...empty };
}

export function addTokens(total: Tokens, addition: Tokens) {
  for (const key of tokenFields) {
    total[key] += addition[key];
    if (!Number.isSafeInteger(total[key])) throw new UsageRequiresPython();
  }
  if (addition.cacheWriteInputTokensReported === false)
    total.cacheWriteInputTokensReported = false;
}

export function uncachedInput(tokens: Tokens) {
  return (
    tokens.inputTokens - tokens.cachedInputTokens - tokens.cacheWriteInputTokens
  );
}

// Python compares aware UTC datetimes at microsecond precision.
export function timestamp(value: unknown): bigint | undefined {
  if (typeof value !== "string" || value.endsWith("z")) return;
  const parts = completionTime(value);
  if (parts === "legacy") throw new UsageRequiresPython();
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

export function parseUsageJson(line: Buffer, stored = false): unknown {
  if (
    !stored &&
    (line[0] === 0 || line[1] === 0 || line[0] === 0xff || line[0] === 0xfe)
  )
    throw new UsageRequiresPython(); // json.loads also accepts UTF-16 and UTF-32 bytes.
  const text = decoder.decode(line);
  try {
    return JSON.parse(
      text,
      (key, value: unknown, context?: { source?: string }) => {
        // A decimal spelled 1.0 passes JS integer checks but Python rejects it
        // as a token count. Never silently round a budget measurement.
        if (
          typeof value === "number" &&
          (key.endsWith("_tokens") ||
            key === "window_minutes" ||
            key === "resets_at" ||
            (stored &&
              /(?:Tokens|Count|windowMinutes|resetsAt)$/u.test(key))) &&
          (!Number.isSafeInteger(value) ||
            !context?.source ||
            /[.eE]/u.test(context.source))
        )
          throw new UsageRequiresPython();
        if (
          stored &&
          typeof value === "number" &&
          Math.abs(value) > Number.MAX_SAFE_INTEGER
        )
          throw new UsageRequiresPython();
        return value;
      },
    );
  } catch (error) {
    if (error instanceof SyntaxError && /NaN|Infinity/u.test(text))
      throw new UsageRequiresPython();
    throw error;
  }
}
