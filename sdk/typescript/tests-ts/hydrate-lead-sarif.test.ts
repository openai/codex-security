import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, mock, test } from "bun:test";
import { hydrateLeadSarif } from "../src/hydrate-lead-sarif.js";
import { readScanLeads } from "../src/scan-leads.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures("hydrate-leads-");
afterEach(cleanup);

const cve = "CVE-2099-1234";
const go = "GO-2099-1234";
const ghsa = "GHSA-aaaa-bbbb-cccc";
const osv = "https://api.osv.dev/v1/vulns/";
const result = { ruleId: cve, message: { text: "Check this dependency." } };
const driver = { name: "osv-scanner", rules: [{ id: cve }] };
const run = { tool: { driver }, results: [result] };
const pkg = { ecosystem: "Go", name: "example.org/codec" };
const affected = {
  package: pkg,
  ranges: [
    { type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.3.0" }] },
  ],
  ecosystem_specific: {
    imports: [{ path: pkg.name, symbols: ["Server.Decode"] }],
  },
};

async function fixture(...runs: object[]) {
  const repo = await temporaryDirectory();
  const root = await temporaryDirectory();
  const file = join(root, "input.sarif");
  const report = { version: "2.1.0", runs };
  await writeFile(file, JSON.stringify(report));
  return { repo, root, file, report };
}

test("resolves a CVE and its aliases once and indexes affected functions for both alerts", async () => {
  const second = {
    ruleIndex: 0,
    message: { text: `Package '${pkg.name}@1.2.0' is vulnerable to '${cve}'.` },
  };
  const otherVersion = {
    package: pkg,
    versions: ["2.0.0"],
    ecosystem_specific: {
      imports: [{ path: pkg.name, symbols: ["Server.Encode"] }],
    },
  };
  const { file, root, repo, report } = await fixture({
    ...run,
    results: [result, second],
  });
  await writeFile(join(repo, "go.mod"), `require ${pkg.name} v1.2.0\n`);
  const calls: string[] = [];
  const hydrated = await hydrateLeadSarif(repo, file, {
    includeSource: false,
    async fetch(url) {
      calls.push(url);
      return Response.json(
        url === osv + cve
          ? { id: cve, aliases: [go] }
          : { id: go, aliases: [cve], affected: [affected, otherVersion] },
      );
    },
  });
  expect(calls).toEqual([osv + cve, osv + go]);
  expect(hydrated).toMatchObject({ resolved: 1, matched: 2, sources: 0 });
  expect(JSON.parse(await readFile(file, "utf8"))).toEqual(report);
  const enriched = join(root, "enriched.sarif");
  await writeFile(enriched, JSON.stringify(hydrated.report));
  const inputs = await readScanLeads({ sarif: enriched }, repo);
  expect(inputs.summary.leads).toBe(2);
  const stage = await temporaryDirectory();
  await inputs.stage(stage, new AbortController().signal);
  const read = (name: string) => readFile(join(stage, name), "utf8");
  const index = JSON.parse(await read("index.jsonl"));
  const terms = (await read(index.terms)).split("\n");
  expect(terms).toContain("Decode");
  expect(terms).not.toContain("Encode");
  const rows = (await read(index.leads)).trim().split("\n");
  for (const [i, row] of rows.entries()) {
    const lead = JSON.parse(row);
    expect(lead.id).toBe(`${cve}@0:${i}`);
    const detail = JSON.parse(await read(lead.detail));
    expect(detail.message).toEqual(i ? second.message : result.message);
    expect(detail.relatedLocations).toContainEqual(
      expect.objectContaining({
        message: { text: expect.stringContaining("Server.Decode") },
      }),
    );
    expect(JSON.stringify(detail.relatedLocations)).not.toContain(
      "Server.Encode",
    );
  }
});

test("direct OSV IDs with fixed or unresolved versions never trigger source retrieval", async () => {
  const ids = [go, ghsa, "RUSTSEC-2099-1234", "PYSEC-2099-123"];
  const { file, repo } = await fixture({
    tool: { driver: { name: driver.name } },
    results: ids.map((ruleId) => ({ ...result, ruleId })),
  });
  await writeFile(join(repo, "go.mod"), `require ${pkg.name} v1.3.0\n`);
  const calls: string[] = [];
  const enriched = await hydrateLeadSarif(repo, file, {
    includeSource: true,
    async fetch(url) {
      calls.push(url);
      const id = url.slice(osv.length);
      return Response.json({
        id,
        affected: [id === go ? affected : { package: pkg }],
      });
    },
  });
  expect(calls.sort()).toEqual(ids.map((id) => osv + id).sort());
  expect(enriched).toMatchObject({
    resolved: ids.length,
    matched: 0,
    sources: 0,
  });
});

test("uses GitHub fallback ranges when OSV lacks the CVE", async () => {
  const { file, repo } = await fixture(run);
  await writeFile(join(repo, "requirements.txt"), "test-codec==1.2.0\n");
  const enriched = await hydrateLeadSarif(repo, file, {
    includeSource: false,
    async fetch(url) {
      if (url === osv + cve) return Response.json({ code: 5 }, { status: 404 });
      return Response.json([
        {
          ghsa_id: ghsa,
          cve_id: cve,
          identifiers: [],
          html_url: `https://github.com/advisories/${ghsa}`,
          summary: "Decoder issue",
          description: "Affected when parsing documents.",
          vulnerabilities: [
            {
              package: { ecosystem: "pip", name: "Test_Codec" },
              vulnerable_version_range: "< 1.3",
            },
          ],
        },
      ]);
    },
  });
  expect(enriched).toMatchObject({ resolved: 1, matched: 1 });
  expect(JSON.stringify(enriched.report)).toContain(ghsa);
});

test("lookup failure leaves the original alert available and reports a warning", async () => {
  const { file, repo, report } = await fixture(run);
  const enriched = await hydrateLeadSarif(repo, file, {
    async fetch() {
      throw new Error("unreachable");
    },
  });
  expect(enriched.report).toEqual(report);
  expect(enriched.resolved).toBe(0);
  expect(enriched.warnings.join("\n")).toContain(cve);
});

test("skips inactive alerts, unrecognized rules and other scanners", async () => {
  const { file, repo, report } = await fixture(
    {
      ...run,
      results: [
        { ...result, suppressions: [{ kind: "external", status: "accepted" }] },
        { ...result, baselineState: "absent" },
        { ...result, kind: "pass" },
        {
          ruleId: "unknown",
          message: { text: `${cve} https://example.invalid/summary` },
        },
      ],
    },
    { ...run, tool: { driver: { ...driver, name: "Other" } } },
  );
  const fetch = mock(async () => Response.json({ id: cve }));
  const enriched = await hydrateLeadSarif(repo, file, { fetch });
  expect(enriched.report).toEqual(report);
  expect(fetch).not.toHaveBeenCalled();
});

test("validates the entire report and honors cancellation before contacting a service", async () => {
  const invalid = await fixture(run, {
    ...run,
    invocations: [{ executionSuccessful: false }],
  });
  const valid = await fixture(run);
  const fetch = mock(async () => Response.json({ id: cve }));
  await expect(
    hydrateLeadSarif(invalid.repo, invalid.file, { fetch }),
  ).rejects.toThrow();
  const signal = AbortSignal.abort(new Error("cancel hydration"));
  await expect(
    hydrateLeadSarif(valid.repo, valid.file, { fetch, signal }),
  ).rejects.toThrow("cancel hydration");
  expect(fetch).not.toHaveBeenCalled();
});

test("only attaches release source to matching results and preserves existing artifact indexes", async () => {
  const commit = "c".repeat(40);
  const revision = `https://proxy.golang.org/${pkg.name}/@v/v1.2.0.info`;
  const uri = `https://raw.githubusercontent.com/example/codec/${commit}/server.go`;
  const original = { location: { uri: "go.mod" } };
  const loc = (index: number) => ({
    physicalLocation: { artifactLocation: { index } },
  });
  const alert = {
    ...result,
    message: { text: `Package '${pkg.name}@1.2.0' is vulnerable to '${cve}'.` },
    relatedLocations: [loc(0)],
  };
  const other = {
    ...result,
    message: {
      text: `Package 'example.org/other@1.2.0' is vulnerable to '${cve}'.`,
    },
  };
  const { file, repo, root } = await fixture({
    ...run,
    artifacts: [original],
    results: [alert, other, alert],
  });
  await writeFile(join(repo, "go.mod"), `require ${pkg.name} v1.2.0\n`);
  const calls: string[] = [];
  const source = "func (s Server) Decode() {}";
  const options = {
    async fetch(url: string) {
      calls.push(url);
      if (url === osv + cve)
        return Response.json({ id: cve, affected: [affected] });
      if (url === revision)
        return Response.json({
          Version: "v1.2.0",
          Origin: {
            VCS: "git",
            URL: "https://github.com/example/codec",
            Hash: commit,
          },
        });
      if (url === uri) return new Response(source);
      throw new Error("unexpected lookup");
    },
  };
  const resultFile = await hydrateLeadSarif(repo, file, options);
  expect(calls).toEqual([osv + cve, revision, uri]);
  expect(resultFile).toMatchObject({ resolved: 1, matched: 2, sources: 1 });
  const path = join(root, "out.sarif");
  await writeFile(path, JSON.stringify(resultFile.report));
  const saved = JSON.parse(await readFile(path, "utf8")).runs[0];
  expect(saved.artifacts).toEqual([
    original,
    { location: { uri }, contents: { text: source } },
  ]);
  expect(saved.results[1]).toEqual(other);
  for (const i of [0, 2]) {
    expect(saved.results[i].relatedLocations[0]).toEqual(loc(0));
    expect(saved.results[i].relatedLocations.at(-1)).toMatchObject(loc(1));
  }
  const scan = await readScanLeads({ sarif: path }, repo);
  expect(scan.summary).toMatchObject({ leads: 3, sources: 1 });

  const repeated = await hydrateLeadSarif(repo, path, options);
  expect(repeated.report).toEqual(resultFile.report);
  expect(repeated).toMatchObject({ resolved: 1, matched: 2, sources: 0 });
});

test("an old location cannot silently point at newly appended source", async () => {
  const { repo, file } = await fixture({
    ...run,
    results: [
      {
        ...result,
        locations: [{ physicalLocation: { artifactLocation: { index: 0 } } }],
      },
    ],
  });
  const fetch = mock(async () => Response.json({ id: cve }));
  await expect(hydrateLeadSarif(repo, file, { fetch })).rejects.toThrow(
    /artifact index/,
  );
  expect(fetch).not.toHaveBeenCalled();
});
