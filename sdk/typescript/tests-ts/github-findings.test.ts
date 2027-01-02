import { wireJson } from "../src/record.js";
import { expect, test } from "bun:test";
import { runInNewContext } from "node:vm";
import { importGitHubCodeScanningAlerts } from "../src/github.js";
import { importGitHubAdvisories } from "../src/github-advisories.js";
import {
  CLOUD_EVIDENCE_BYTES,
  validateExternalEvidence,
} from "../src/external-import-contract.js";
import {
  normalizeGitHubCodeScanningAlerts as alerts,
  normalizeGitHubAdvisories as advisories,
} from "../src/github-findings.js";
import type { ImportedGitHubCodeScanningAlert } from "../src/github.js";
import { projectStoredFinding } from "../src/stored-finding-projection.js";

import {
  githubClient,
  importedAlert,
  importedAdvisory,
} from "./support/github-import-fixtures.js";

function alertWith(fields: Record<string, unknown>, ref?: string) {
  const row = importedAlert(ref);
  Object.assign(row.alert, fields);
  return row;
}

test.each(["local", "cloud"] as const)(
  "GitHub update dates reject impossible days and retain valid siblings (%s)",
  (target) => {
    const invalid = "2026-02-29T23:30:00-02:00";
    const leap = "2024-02-29T23:30:00.789-02:00";
    const result = alerts(
      [
        alertWith({ updated_at: invalid }),
        alertWith({ updated_at: leap }, "refs/heads/other"),
        alertWith({ updated_at: null }, "refs/heads/undated"),
      ],
      target,
    );
    expect(result.excluded).toMatchObject([
      { position: 1, reason: expect.stringContaining("updated_at") },
    ]);
    expect(
      result.findings.map(({ evidence }) => evidence.source_updated_at),
    ).toEqual([Date.UTC(2024, 2, 1, 1, 30) / 1000, null]);
    const advisory = importedAdvisory();
    Object.assign(advisory.advisory, { updated_at: invalid });
    expect(advisories([advisory], target).excluded).toMatchObject([
      { position: 1, reason: expect.stringContaining("updated_at") },
    ]);
  },
);

test("takes the ref and occurrence from the record's own export at its selection index", () => {
  const row = importedAlert();
  const keys: string[] = [];
  Object.setPrototypeOf(row, {
    toJSON(key: string) {
      keys.push(key);
      return importedAlert("refs/heads/" + key);
    },
  });
  const output = alerts([importedAlert(), row]);
  expect(output.findings[1]?.evidence.branch).toBe("refs/heads/1");
  expect(keys).toEqual(["1"]);
});

test("refs exported as the same selected branch collide", () => {
  const row = importedAlert("refs/heads/review");
  Object.setPrototypeOf(row.alert.most_recent_instance, {
    toJSON() {
      return { ref: "refs/heads/main" };
    },
  });
  expect(() => alerts([row, importedAlert()])).toThrow(
    "Duplicate source finding id",
  );
});

test("snapshots a stateful ref once per row across valid and oversized siblings", () => {
  let reads = 0;
  const instance = {
    get ref() {
      return "refs/heads/" + ++reads;
    },
  };
  const row = alertWith({ most_recent_instance: instance });
  const large = alertWith({
    most_recent_instance: instance,
    pad: "x".repeat(256 * 1024),
  });
  const result = alerts([row, large, row]);
  expect(result.excluded).toMatchObject([
    { position: 2, reason: expect.stringContaining("256 KiB") },
  ]);
  expect(result.findings.map(({ evidence }) => evidence.branch)).toEqual([
    "refs/heads/1",
    "refs/heads/3",
  ]);
  expect(result.findings[1]!.evidence.source_data).toMatchObject({
    alert: { most_recent_instance: { ref: "refs/heads/3" } },
  });
  expect(reads).toBe(3);
});

test("an exported summary hides its repeated subgraph", () => {
  let graph: unknown = {
    metric: 2 ** 53,
    get unused() {
      throw Error("hidden subgraph read");
    },
  };
  for (let i = 0; i < 28; i++) graph = { left: graph, right: graph };
  const row = alertWith({ extension: { graph, toJSON: () => "summary" } });
  expect(alerts([row]).findings[0]?.evidence.source_data).toMatchObject({
    alert: { extension: "summary" },
  });
});

test.each(["cloud", "local"] as const)(
  "checks exported JSON numbers and isolates invalid siblings on %s",
  (target) => {
    const raw = wireJson.rawJSON;
    const score = Object.assign(new Number(2 ** 53), {
      toJSON: (key: string) => (key === "score" ? "9007199254740992" : 7),
    });
    class Samples extends Array<number> {
      toJSON() {
        return { count: this.length };
      }
    }
    const extension = {
      score,
      get alias() {
        return score;
      },
      metric: raw("10.00E-8"),
      boxed: Object.assign(new Number(3), { hidden: Infinity }),
      warning: Object.assign(new Error("warning"), { code: "W1" }),
      samples: new Samples(1, 2),
      bytes: Buffer.from([1, 2]),
    };
    const invalid = [
      raw("1.0000000000000001"),
      runInNewContext("new Number(2 ** 53)"),
      Object.assign(new Number(7), { toJSON: () => 2 ** 53 }),
      { toJSON: () => NaN },
    ];
    const result = alerts(
      [
        alertWith({ extension }),
        ...invalid.map((metric, index) =>
          alertWith({ metric }, "refs/heads/" + index),
        ),
      ],
      target,
    );
    extension.warning.code = "later";
    expect(result.findings[0]?.evidence.source_data).toMatchObject({
      alert: {
        extension: {
          score: "9007199254740992",
          alias: 7,
          metric: 1e-7,
          boxed: 3,
          warning: { code: "W1" },
          samples: { count: 2 },
          bytes: { type: "Buffer", data: [1, 2] },
        },
      },
    });
    expect(
      result.excluded.map(({ position, reason }) => [position, reason]),
    ).toEqual([
      [2, expect.stringContaining("loses precision")],
      [3, expect.stringContaining("safe integer")],
      [4, expect.stringContaining("safe integer")],
      [5, expect.stringContaining("finite JSON")],
    ]);
  },
);

test("applies the Cloud byte limit to numbers returned by a vendor serializer", () => {
  const score = Object.assign(new Number(1), { toJSON: () => 123456 });
  const extension = { pad: "", formatted: { toJSON: () => ({ score }) } };
  const row = alertWith({ extension });
  const read = () => alerts([row]);
  const evidence = read().findings[0]!.evidence;
  extension.pad = "x".repeat(
    256 * 1024 - Buffer.byteLength(JSON.stringify(evidence)),
  );
  expect(read().findings).toHaveLength(1);
  extension.pad += "x";
  expect(read().excluded[0]?.reason).toContain("256 KiB");
});

test("Cloud rejects over-depth exported GitHub rows before reading shared leaves", () => {
  let reads = 0;
  let graph: unknown = {
    get value() {
      reads++;
      return 1;
    },
  };
  for (let i = 0; i < 7; i++) graph = { left: graph, right: graph };
  for (let i = 0; i < 22; i++) graph = { next: graph };
  const row = alertWith({ extension: graph });

  const output = alerts([row]);
  expect(output.excluded[0]?.reason).toBe(
    "Evidence exceeds the Cloud JSON depth limit of 20.",
  );
  expect(reads).toBe(0);
  expect(alerts([row], "local").findings).toHaveLength(1);
});

test("a failed GitHub serializer retains an own URL without reading a URL getter", () => {
  const row = importedAlert();
  let calls = 0;
  Object.assign(row, {
    toJSON() {
      calls++;
      throw new Error("synthetic export failure");
    },
  });
  expect(alerts([row]).excluded).toEqual([
    {
      position: 1,
      source_finding_id: row.url,
      reason: "synthetic export failure",
    },
  ]);
  let urlReads = 0;
  Object.defineProperty(row, "url", {
    get() {
      urlReads++;
      return "unused";
    },
  });
  expect(alerts([row]).excluded[0]?.source_finding_id).toBeNull();
  expect(urlReads).toBe(0);
  expect(calls).toBe(2);
});

const mainId =
  "github.com/example/project/code-scanning/12/f921bd05e68b03740c450e565e0e6173e546193170b2dd404ddb6f153e9b5bf3";

test("maps the selected instance and applies repository-wide dismissal", () => {
  const imported = importedAlert();
  imported.alert.state = "fixed";
  Object.assign(imported.alert.rule, {
    tags: Object.defineProperty([], "0", { value: "external/cwe/cwe-089" }),
  });
  const read = () => alerts([imported]).findings[0]!;
  expect(read()).toMatchObject({
    source_finding_id: mainId,
    evidence: {
      title: "Untrusted query input",
      severity: "high",
      branch: "refs/heads/main",
      code_revision: "a".repeat(40),
      source_updated_at: 1767312000,

      locations: [{ path: "src/query.ts", line: 12 }],
      details: {
        kind: "sast",
        repository: { url: "https://github.com/example/project" },
        source_status: "open",
        scanner_origin: "Synthetic Scanner",
        weakness_ids: ["CWE-89"],
        code: { end_line: 14 },
      },
    },
  });

  imported.alert.state = "dismissed";
  imported.alert.most_recent_instance.commit_sha = "b".repeat(40);
  expect(read()).toMatchObject({
    source_finding_id: mainId,
    evidence: { details: { source_status: "dismissed" } },
  });
});

test("keeps first-seen order when every Semgrep ID also has a CodeQL tag", () => {
  const row = importedAlert();
  row.alert.rule.tags = [
    "CWE-79: XSS",
    "external/cwe/cwe-089",
    "external/cwe/cwe-079",
  ];
  expect(alerts([row]).findings[0]?.evidence.details?.weakness_ids).toEqual([
    "CWE-79",
    "CWE-89",
  ]);
});

test("counts each CodeQL and Semgrep CWE once at the Cloud limit", () => {
  const row = importedAlert();
  const others = Array.from({ length: 97 }, (_, i) => `CWE-${2000 + i}`);
  row.alert.rule.tags = [
    "security",
    "CWE-089: SQL Injection",
    "external/cwe/cwe-089",
    "external/cwe/cwe-1004",
    "CWE-79: Improper Neutralization of Input",
    "CWE-89: SQL Injection",
    "OWASP-A03:2021 - Injection",
    "LOW CONFIDENCE",
    ...others,
  ];
  const expected = ["CWE-89", "CWE-1004", "CWE-79", ...others];
  for (const target of ["local", "cloud"] as const) {
    const { evidence } = alerts([row], target).findings[0]!;
    expect(evidence.details?.weakness_ids).toEqual(expected);
  }
});

test("preserves the original alert and CodeQL IDs when Semgrep IDs exceed the Cloud limit", () => {
  const extension = { pad: "" };
  const row = alertWith({ extension });
  row.alert.rule.tags = ["external/cwe/cwe-089", "CWE-79: XSS"];
  const base = alerts([row]).findings[0]!.evidence;
  base.details!.weakness_ids = ["CWE-89"];
  extension.pad = "x".repeat(
    CLOUD_EVIDENCE_BYTES - Buffer.byteLength(JSON.stringify(base)),
  );

  const cloud = alerts([row]);
  expect(cloud.excluded).toEqual([]);
  const { evidence } = cloud.findings[0]!;
  expect(evidence.details?.weakness_ids).toEqual(["CWE-89"]);
  expect(evidence.source_data).toEqual({ ...row });
  const local = alerts([row], "local").findings[0]!;
  expect(local.evidence.details?.weakness_ids).toEqual(["CWE-89", "CWE-79"]);
  const stored = {
    provider: "github" as const,
    sourceFindingId: local.source_finding_id,
    evidence: local.evidence,
  };
  expect(projectStoredFinding(stored, []).findings).toEqual(cloud.findings);
  // Replay may only remap an exact copy of the original finding.
  expect(
    projectStoredFinding({ ...stored, sourceFindingId: "other" }, []).findings,
  ).toEqual([]);

  extension.pad += "x";
  expect(alerts([row]).excluded[0]?.reason).toContain("256 KiB");
});

test("identities distinguish the selected ref and repository across legacy HTML routes", () => {
  const id = (input: ImportedGitHubCodeScanningAlert) =>
    alerts([input]).findings[0]!.source_finding_id;
  const row = importedAlert();
  row.url = row.alert.html_url =
    "https://github.com/example/project/code-scanning/12";
  expect(id(row)).toBe(mainId);
  expect(id(importedAlert("refs/heads/review"))).not.toBe(mainId);
  row.url = row.alert.html_url =
    "https://github.com/example/other/code-scanning/12";
  row.repository = "example/other";
  expect(id(row)).toStartWith("github.com/example/other/code-scanning/12/");
  row.number = row.alert.number = 13;
  expect(alerts([row]).excluded[0]?.reason).toContain(
    "does not match the selected repository and alert",
  );
});

test("SARIF levels do not fabricate security severity and malformed siblings remain explicit exclusions", () => {
  const noRating = importedAlert();
  delete noRating.alert.rule.security_severity_level;
  const badRepository = importedAlert("refs/heads/other");
  badRepository.repository = "example/wrong";
  const rows = [badRepository, noRating];
  rows.length = 3;
  const result = alerts(rows);
  expect(result.read).toBe(3);
  expect(result.findings).toHaveLength(1);
  expect(result.findings[0]!.evidence.severity).toBe("unknown");
  expect(result.excluded).toEqual([
    {
      position: 1,
      source_finding_id: badRepository.url,
      reason:
        "GitHub alert URL does not match the selected repository and alert.",
    },
    {
      position: 3,
      source_finding_id: null,
      reason: "GitHub finding must be an object.",
    },
  ]);
});

test("malformed repository and GHSA aliases exclude only the affected rows", () => {
  const row = importedAdvisory();
  row.advisory.ghsa_id = "GHſA-2345-6789-cfgh";
  const alias = { ...importedAdvisory(), repository: "example/Kit" };
  const result = advisories([alias, row, importedAdvisory()]);
  expect(result.findings).toHaveLength(1);
  expect(result.excluded[0]?.reason).toContain("OWNER/REPO");
  expect(result.excluded[1]?.reason).toContain("matching GHSA IDs");
});

test("repository and global disclosures for the same GHSA keep separate provenance", () => {
  const repo = importedAdvisory(),
    global = importedAdvisory("global");
  const known = repo.advisory.vulnerabilities![0]!;
  Object.assign(repo.advisory, {
    vulnerabilities: [
      { ...known, package: null },
      { ...known, package: { name: null, ecosystem: "npm" } },
      known,
    ],
  });
  const { findings } = advisories([repo, global]);
  expect(findings.map((row) => row.source_finding_id)).toEqual([
    "github.com/example/project/security-advisory/GHSA-2345-6789-CFGH",
    "github.com/global/security-advisory/GHSA-2345-6789-CFGH",
  ]);
  for (const row of findings) {
    expect(row.evidence).toMatchObject({
      advisory_ids: [repo.ghsaId, "CVE-2026-0001"],
      locations: [],
      packages: [
        {
          name: "example-package",
          ecosystem: "npm",
          vulnerable_version_range: ">= 1.0.0, < 1.2.3",
          installed_version: null,
          manifest_path: null,
          fixed_versions: ["1.2.3"],
        },
      ],
    });
    expect(row.evidence.packages).toHaveLength(1);
  }
  expect(findings[0]!.evidence).toMatchObject({
    source_data: repo,
    details: {
      repository: { url: "https://github.com/example/project" },
      advisory: { source: "repository" },
    },
  });
  expect(findings[1]!.evidence.details).not.toHaveProperty("repository");
  global.advisory.vulnerabilities = null;
  global.githubHost = "git.example.test";
  repo.githubHost = global.githubHost;
  const result = advisories([repo, global]);
  expect(result.excluded[0]?.reason).toContain(
    "does not match the selected source",
  );
  expect(result.findings[0]).toMatchObject({
    source_finding_id:
      "git.example.test/global/security-advisory/GHSA-2345-6789-CFGH",
    evidence: { url: global.url, packages: [] },
  });
});

test.each([
  ["7.5.11, 8.1.6", ["7.5.11", "8.1.6"]],
  ["v1.30.2,1.29.5-rc.1 ", ["v1.30.2", "1.29.5-rc.1"]],
  [" 1.2.3", [" 1.2.3"]],
  ["7.5.*, 8.1.6", ["7.5.*, 8.1.6"]],
  ["7.5.11, 8.1.x", ["7.5.11, 8.1.x"]],
  [">=5.3.6, <5.4.0", [">=5.3.6, <5.4.0"]],
  ["14.2.30, >= 15.2.2", ["14.2.30, >= 15.2.2"]],
  ["2.10.3, 2.9.8, and 2.8.12", ["2.10.3, 2.9.8, and 2.8.12"]],
])("reads the advisory patched versions %j", (patched, expected) => {
  const advisory = importedAdvisory();
  Object.assign(advisory.advisory.vulnerabilities![0]!, {
    patched_versions: patched,
  });
  const { evidence } = advisories([advisory]).findings[0]!;
  expect(evidence).toMatchObject({
    packages: [{ fixed_versions: expected }],
    source_data: advisory,
  });
});

test("external evidence requires the repository context appropriate to the disclosure", () => {
  const repository = { url: "https://github.com/example/project" };
  for (const [details, error] of [
    [
      { kind: "sast" },
      "Repository finding evidence requires its source repository",
    ],
    [{ kind: "advisory" }, "Advisory evidence requires its source context"],
    [
      { kind: "advisory", advisory: { source: "global" }, repository },
      "Global advisory evidence cannot claim",
    ],
    [
      { kind: "advisory", advisory: { source: "repository" } },
      "Repository advisory evidence requires",
    ],
    [
      { kind: "sast", repository, advisory: { source: "repository" } },
      "Advisory source context requires advisory evidence",
    ],
  ] as const)
    expect(() =>
      validateExternalEvidence({
        title: "Finding",
        severity: "unknown",
        details,
      }),
    ).toThrow(error);
});

test("GitHub collection preserves an explicit HTTPS default port through finding identity", async () => {
  const host = "git.example.test:443";
  const alert = importedAlert("refs/heads/main", host);
  const advisory = importedAdvisory();
  advisory.advisory.html_url = advisory.url.replace("github.com", host);
  const dependency = (body: unknown) => ({
    environment: {},
    createGitHub: async (selected: string) => {
      expect(selected).toBe(host);
      return githubClient(() => Response.json(body));
    },
  });
  const source = { repository: "example/project", githubHost: host };
  const code = alerts(
    await importGitHubCodeScanningAlerts(
      { ...source, alertNumbers: [12] },
      dependency(alert.alert),
    ),
  );
  const disclosed = advisories(
    await importGitHubAdvisories(
      { ...source, advisoryIds: [advisory.ghsaId] },
      dependency(advisory.advisory),
    ),
  );
  for (const result of [code, disclosed]) {
    const row = result.findings[0]!;
    expect(row.evidence.details?.repository?.url).toBe(
      "https://git.example.test:443/example/project",
    );
    expect(row.source_finding_id).toStartWith(
      "git.example.test:443/example/project/",
    );
  }
});
