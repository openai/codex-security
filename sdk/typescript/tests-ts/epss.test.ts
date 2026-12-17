import { gzipSync } from "node:zlib";
import { expect, test } from "bun:test";
import { fetchEpss } from "../src/epss.js";

const cves = new Set(["CVE-2099-1000", "CVE-2099-1001", "CVE-2099-1002"]);

test("matches the daily FIRST archive locally without disclosing the CVE list", async () => {
  const requests: { url: string; body: RequestInit["body"] }[] = [];
  let date = "";
  const scores = await fetchEpss(
    cves,
    new AbortController().signal,
    async (url, { body }) => {
      requests.push({ url, body });
      date = /epss_scores-(\d{4}-\d{2}-\d{2})/.exec(url)![1]!;
      const csv = [
        `#model_version:v4,score_date:${date}T00:00:00+0000`,
        "cve,epss,percentile",
        "CVE-2099-1000,0,0",
        "CVE-2099-1001,2.1e-3,0.4",
        "CVE-2099-1002,,0.7",
        "CVE-2099-9999,0.9,0.99",
      ].join("\r\n");
      return new Response(gzipSync(csv));
    },
  );
  expect(requests).toEqual([
    {
      url: `https://raw.githubusercontent.com/empiricalsec/epss_scores/main/${date.slice(0, 4)}/epss_scores-${date}.csv.gz`,
      body: undefined,
    },
  ]);
  expect(scores).toEqual({
    "CVE-2099-1000": { date, score: 0, percentile: 0 },
    "CVE-2099-1001": { date, score: 0.0021, percentile: 0.4 },
  });
});

test("ignores malformed EPSS rows without shifting scores or dropping valid peers", async () => {
  const scores = await fetchEpss(
    cves,
    new AbortController().signal,
    async (url) => {
      const date = /epss_scores-(\d{4}-\d{2}-\d{2})/.exec(url)![1]!;
      return new Response(
        gzipSync(
          [
            "#model_version:v4,score_date:" + date + "T00:00:00+0000",
            "cve,epss,percentile",
            "CVE-2099-1000,0,1,0.7",
            "CVE-2099-1001,0x1,0.9",
            "CVE-2099-1002,0.05,0.4",
          ].join("\n"),
        ),
      );
    },
  );
  expect(Object.keys(scores ?? {})).toEqual(["CVE-2099-1002"]);
});

test("skips an unavailable archive but respects cancellation", async () => {
  const controller = new AbortController();
  let requested = false;
  await fetchEpss(new Set(), controller.signal, async () => {
    requested = true;
    return new Response();
  });
  expect(requested).toBe(false);
  for (const response of [
    new Response(null, { status: 503 }),
    new Response("bad gzip"),
  ]) {
    expect(
      await fetchEpss(cves, controller.signal, async () => response),
    ).toBeUndefined();
  }
  await expect(
    fetchEpss(cves, controller.signal, async () => {
      controller.abort(new Error("scan canceled"));
      throw controller.signal.reason;
    }),
  ).rejects.toThrow("scan canceled");
});
