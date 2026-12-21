/** @internal */
export { isSafeNonNegativeInteger } from "./token-usage.js";

/** @internal */
export function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

/** @internal */
export function parseJson(read: () => string): unknown {
  try {
    return JSON.parse(read());
  } catch {
    return null;
  }
}

/** @internal Some providers wrap JSON in a Markdown code block. */
export function unwrapJsonFence(raw: string): string {
  const trimmed = raw.trim();
  const closing = "\n```";
  // Check the closing fence separately so a missing one cannot cause the
  // body to be rescanned for each blank line after the opening fence.
  if (!trimmed.endsWith(closing)) return raw;
  const block = trimmed.slice(0, -closing.length);
  const opening = /^```(?:json)?\s*\n/iu.exec(block);
  return opening ? block.slice(opening[0].length) : raw;
}

/** @internal */
export const findingEntry = <T extends { findingId: string }>(
  finding: T,
): [string, T] => [finding.findingId, finding];

/** @internal Optional observers must not block or interrupt their operation. */
export function notify(callback: () => unknown): void {
  try {
    const result = callback();
    if (result !== undefined) void Promise.resolve(result).catch(() => {});
  } catch {}
}
