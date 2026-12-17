import { promisify } from "node:util";
import { gunzip } from "node:zlib";
import { z } from "zod";
import type { LeadRequest } from "./dependency-leads.js";

const decompress = promisify(gunzip);
const fraction = z.number().min(0).max(1);
const epss = z.object({
  date: z.iso.date(),
  score: fraction,
  percentile: fraction,
});
type EpssScores = Record<string, z.infer<typeof epss>>;

// Use FIRST's previous complete UTC day. The bulk URL reveals no package or CVE IDs.
export async function fetchEpss(
  cves: ReadonlySet<string>,
  signal: AbortSignal,
  request: LeadRequest = fetch,
): Promise<EpssScores | undefined> {
  signal.throwIfAborted();
  if (!cves.size) return;
  const date = new Date(Date.now() - 86_400_000).toISOString().slice(0, 10);
  const url = `https://raw.githubusercontent.com/empiricalsec/epss_scores/main/${date.slice(0, 4)}/epss_scores-${date}.csv.gz`;
  try {
    const response = await request(url, {
      redirect: "error",
      signal: AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
    });
    if (!response.ok) {
      await response.body?.cancel();
      return;
    }
    const csv = await decompress(Buffer.from(await response.arrayBuffer()));
    return matchingScores(csv.toString("utf8"), date, cves);
  } catch {
    // EPSS is optional. A failed download or corrupt archive must not stop discovery.
    return;
  } finally {
    signal.throwIfAborted();
  }
}

function matchingScores(csv: string, date: string, cves: ReadonlySet<string>) {
  const lines = csv.split(/\r?\n/u);
  if (
    !lines[0]?.includes(`score_date:${date}`) ||
    lines[1] !== "cve,epss,percentile"
  )
    return;
  const scores: EpssScores = {};
  const decimal = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/u;
  for (const line of lines) {
    const [cve, score, percentile, extra] = line.split(",");
    if (
      !cve ||
      !cves.has(cve) ||
      extra !== undefined ||
      !decimal.test(score?.trim() ?? "") ||
      !decimal.test(percentile?.trim() ?? "")
    )
      continue;
    const value = epss.safeParse({
      date,
      score: Number(score),
      percentile: Number(percentile),
    });
    if (value.success) scores[cve] = value.data;
  }
  if (Object.keys(scores).length) return scores;
}
