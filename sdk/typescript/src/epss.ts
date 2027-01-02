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
  const [model, columns] = csv.split(/\r?\n/u, 2);
  if (
    !model?.includes(`score_date:${date}`) ||
    columns !== "cve,epss,percentile"
  )
    return;
  const scores: EpssScores = {};
  // The daily archive contains hundreds of thousands of unrelated CVEs.
  // Visit one row at a time and split only the requested scores.
  let start = 0;
  while (start < csv.length) {
    const newline = csv.indexOf("\n", start);
    const end = newline < 0 ? csv.length : newline;
    const line = csv.slice(start, end);
    start = end + 1;
    const comma = line.indexOf(",");
    if (comma < 1) continue;
    const cve = line.slice(0, comma);
    if (!cves.has(cve)) continue;
    const [, score, percentile] = line.split(",", 3);
    if (!score?.trim() || !percentile?.trim()) continue;
    const value = epss.safeParse({
      date,
      score: Number(score),
      percentile: Number(percentile),
    });
    if (value.success) scores[cve] = value.data;
  }
  if (Object.keys(scores).length) return scores;
}
