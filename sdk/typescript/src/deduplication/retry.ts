import { setTimeout } from "node:timers/promises";

const MAX_TIMER_DELAY_MS = 2_147_483_647;

export function isRetryableHttpStatus(status: number): boolean {
  return [408, 429, 500, 502, 503, 504].includes(status);
}

function httpDate(hint: string, now: number): number {
  const normalized = hint.replace("23:59:60", "23:59:59");
  const leapSecond = normalized === hint ? 0 : 1000;
  let canonical = normalized;
  const asctime =
    /^(\w{3}) (\w{3}) ( \d|\d{2}) (\d{2}:\d{2}:\d{2}) (\d{4})$/u.exec(
      normalized,
    );
  const rfc850 =
    /^(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), (\d{2})-(\w{3})-(\d{2}) (\d{2}:\d{2}:\d{2}) GMT$/u.exec(
      normalized,
    );
  if (asctime) {
    const [, weekday, month, day, time, year] = asctime;
    canonical = `${weekday}, ${day!.replace(" ", "0")} ${month} ${year} ${time} GMT`;
  } else if (rfc850) {
    const [, weekday, day, month, year, time] = rfc850;
    const cutoff = new Date(now);
    cutoff.setUTCFullYear(cutoff.getUTCFullYear() + 50);
    const century = Math.floor(cutoff.getUTCFullYear() / 100) * 100;
    const dateIn = (century: number) =>
      `${weekday!.slice(0, 3)}, ${day} ${month} ${century + Number(year)} ${time} GMT`;
    canonical = dateIn(century);
    if (Date.parse(canonical) + leapSecond > cutoff.getTime())
      canonical = dateIn(century - 100);
  }
  const date = new Date(canonical);
  if (leapSecond && new Date(date.getTime() + leapSecond).getUTCDate() !== 1)
    return NaN;
  return canonical.length === 29 && date.toUTCString() === canonical
    ? date.getTime() + leapSecond
    : NaN;
}

export function retryAfterDateDelay(
  hint: string,
  date?: string | null,
): number {
  const now = Date.now();
  const serverDate = httpDate(date ?? "", now);
  const reference = Number.isNaN(serverDate) ? now : serverDate;
  return Math.max(0, httpDate(hint, reference) - reference);
}

export function retryDelay(
  attempt: number,
  random = Math.random,
  hint?: { retryAfter?: string | null; serverDate?: string | null },
): number {
  const delayMs = 1_000 * 2 ** (attempt - 1) * (1 + random());
  if (!hint?.retryAfter) return delayMs;
  const seconds = Number(hint.retryAfter);
  const serverDelay = Number.isFinite(seconds)
    ? seconds * 1000
    : retryAfterDateDelay(hint.retryAfter, hint.serverDate);
  return Number.isFinite(serverDelay)
    ? Math.max(delayMs, serverDelay)
    : delayMs;
}

export async function waitForRetry(
  delayMs: number,
  signal?: AbortSignal,
): Promise<void> {
  signal?.throwIfAborted();
  try {
    while (delayMs > MAX_TIMER_DELAY_MS) {
      await setTimeout(MAX_TIMER_DELAY_MS, undefined, { signal });
      delayMs -= MAX_TIMER_DELAY_MS;
    }
    await setTimeout(delayMs, undefined, { signal });
  } catch (error) {
    signal?.throwIfAborted();
    throw error;
  }
}
