import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { expect, test } from "bun:test";
import {
  dependabotRepository,
  normalizeGitHubDependabotAlerts as normalize,
} from "../src/github-dependabot-findings.js";
import { readGitHubFindings } from "../src/github-findings.js";
import { githubDependabotAlert } from "./support/github-dependabot-fixtures.js";
import {
  importedAdvisory,
  importedAlert,
} from "./support/github-import-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

function replay(
  source_data: Record<string, unknown> | undefined,
  source_finding_id = "opaque",
  url?: string | null,
) {
  return dependabotRepository({
    source_finding_id,
    evidence: { title: "Example", severity: "unknown", url, source_data },
  });
}

test("only exported array entries count as numeric evidence", () => {
  const hidden = Object.assign([1], { label: new Number(Infinity) });
  const selection = normalize([
    { ...githubDependabotAlert(), samples: hidden },
    { ...githubDependabotAlert(2), samples: [hidden.label] },
  ]);
  expect(
    JSON.stringify(selection.findings[0]!.evidence.source_data?.["samples"]),
  ).toBe("[1]");
  expect(selection.excluded).toMatchObject([
    { position: 2, reason: expect.stringContaining("finite JSON numbers") },
  ]);
});

test("projects the matched vulnerability even when the optional dependency package is absent", () => {
  const alert = { ...githubDependabotAlert(), source: "extra" };
  Reflect.deleteProperty(alert.dependency, "package");
  const path = "legacy\\client/package-lock.json";
  alert.dependency.manifest_path = path;
  alert.dependency.version_requirement = "= 1.2.0";
  alert.security_advisory.vulnerabilities.unshift({
    ...alert.security_vulnerability,
    package: { ecosystem: "npm", name: "unrelated" },
  });
  const original = structuredClone(alert);
  const finding = normalize(alert).findings[0]!;
  expect(finding).toMatchObject({
    source_finding_id: "github.com/example/project/dependabot/1",
    evidence: {
      title: alert.security_advisory.summary,
      severity: "high",
      url: alert.html_url,
      source_updated_at: 1767225600,
      packages: [
        {
          name: "synthetic-widget",
          ecosystem: "npm",
          manifest_path: path,
          installed_version: null,
          vulnerable_version_range: "< 2.0.1",
          fixed_versions: ["2.0.1"],
        },
      ],
      advisory_ids: ["GHSA-2345-6789-cfgh", "CVE-2099-12345"],
      locations: [{ path: path, line: null }],
      branch: null,
      code_revision: null,
    },
  });
  expect(finding.evidence.packages).toHaveLength(1);

  alert.security_advisory.identifiers.length = 0;
  expect(finding.evidence.source_data).toEqual(original);
  expect(finding.evidence).not.toHaveProperty("details");
});

test("requires advisory coverage of the package, ecosystem, range and GHSA", () => {
  const alert = githubDependabotAlert(),
    advisory = alert.security_advisory,
    match = alert.security_vulnerability;
  for (const change of [
    { package: { ...match.package, name: "other" } },
    { package: { ...match.package, ecosystem: "pip" } },
    { vulnerable_version_range: ">= 10" },
  ]) {
    advisory.vulnerabilities = [{ ...match, ...change }];
    expect(() => normalize(alert)).toThrow("advisory does not cover");
  }
  advisory.vulnerabilities = [match];
  for (const value of ["GHSA-2222-3333-4444", "GHſA-2345-6789-cfgh"]) {
    advisory.identifiers = [{ type: "GHSA", value }];
    expect(() => normalize(alert)).toThrow("disagree on the GHSA");
  }
});

test("matches equivalent Python distribution names and retains the reported spellings", () => {
  const alert = githubDependabotAlert();
  alert.dependency.manifest_path = "requirements.txt";
  alert.dependency.package = { ecosystem: "pip", name: "Example_Pkg" };
  alert.security_vulnerability.package = {
    ecosystem: "pip",
    name: "example-pkg",
  };
  alert.security_advisory.vulnerabilities[0]!.package = {
    ecosystem: "pip",
    name: "EXAMPLE..pkg",
  };
  const finding = normalize(alert).findings[0]!;
  expect(finding.evidence.packages![0]).toMatchObject({
    name: "example-pkg",
    ecosystem: "pip",
  });
  expect(finding.evidence.source_data).toEqual(alert);

  alert.dependency.package.name = "examplepkg";
  expect(() => normalize(alert)).toThrow(/packages disagree/);
  alert.dependency.package.name = "Example_Pkg";
  for (const pkg of [
    alert.dependency.package,
    alert.security_vulnerability.package,
    alert.security_advisory.vulnerabilities[0]!.package,
  ])
    pkg.ecosystem = "npm";
  expect(() => normalize(alert)).toThrow(/packages disagree/);
});

test("rejects manifest paths pointing to a URI, a directory or a foreign file", () => {
  const alert = githubDependabotAlert();
  for (const path of [
    "file:outside",
    "git+ssh://example.test/lock",
    "project/.",
    "project/",
    "../other/lock",
  ]) {
    alert.dependency.manifest_path = path;
    expect(() => normalize(alert)).toThrow("repository-relative file");
  }
});

test("retains each alert's own state while an advisory is withdrawn", () => {
  const states = ["open", "fixed", "dismissed", "auto_dismissed"];
  const alerts = states.map((state, index) => {
    const alert = githubDependabotAlert(index + 1);
    alert.state = state;
    alert.security_advisory.withdrawn_at = alert.updated_at;
    alert.security_vulnerability.first_patched_version = null;
    return alert;
  });
  const { findings } = normalize(alerts);
  expect(
    findings.map(({ evidence }) => evidence.source_data?.["state"]),
  ).toEqual(states);
  expect(findings[0]!.evidence.packages![0]!.fixed_versions).toEqual([]);
});

test("selection rejects duplicate alert numbers and multiple repositories across pages", () => {
  const alert = githubDependabotAlert(1, "Example/Project");
  expect(() => normalize([[alert], [githubDependabotAlert()]])).toThrow(
    "Duplicate source finding",
  );
  for (const other of [
    githubDependabotAlert(2, "example/another"),
    githubDependabotAlert(2, "example/project", "git.example.test"),
  ])
    expect(() => normalize([alert, other])).toThrow(
      "one GitHub host and repository",
    );
});

test.each(["github.com", "tenant.ghe.com", "git.éxample.test:443"])(
  "identifies %s alerts from native, web and REST links",
  (host) => {
    const alert = githubDependabotAlert(17, "Example/Project", host);
    const repository = "https://" + host + "/example/project";
    const row = {
      ...alert,
      repository: {
        full_name: "example/project",
        html_url: repository,
        url: alert.url.replace("/dependabot/alerts/17", ""),
      },
    };
    expect(normalize(row).findings[0]?.source_finding_id).toBe(
      host + "/example/project/dependabot/17",
    );
    expect(replay(row, "alert-17")).toBe(repository);
    for (const link of [alert.url, alert.html_url]) {
      const url = link.replace("Example/Project", "%45xample/%50roject");
      expect(replay(undefined, "alert-17", url + "/?q#ref")).toBe(repository);
    }
  },
);

test("checks partial metadata against the projected URL and structured ID", () => {
  const host = "git.example.test:443";
  const raw = githubDependabotAlert(17, "example/kit", host);
  const repository = `https://${host}/example/kit`;
  const id = `${host}/example/kit/dependabot/17`;
  expect(replay(undefined, id, raw.html_url)).toBe(repository);
  expect(replay(raw, "opaque", raw.url + "/docs")).toBe(repository);
  const alias = githubDependabotAlert(17, "example/Kit", host);
  expect(() => replay(alias)).toThrow("OWNER/REPO");
  const invalid = ["Kit", "%E2%84%AAit", "%2f", "%", "%2e%2e", "%5c", "%252f"];
  for (const link of [raw.html_url, raw.url]) {
    for (const slug of invalid) {
      const url = link.replace("kit", slug);
      expect(() => replay(raw, id, url)).toThrow("OWNER/REPO");
    }
    const other = link.replace("example/kit", "tmp/%2e%2e/example/other");
    expect(() => replay(raw, id, other)).toThrow("alert URL");
  }
  const partial = { html_url: raw.html_url.replace("/17", "/017") };
  expect(() => replay(partial, id, raw.url)).toThrow("alert URL");
  for (const wrong of [
    id.replace(":443", ""),
    id.replace("kit", "other"),
    id.replace("dependabot", "code-scanning"),
    id.replace("17", "18"),
    "",
  ])
    expect(() => replay(raw, wrong)).toThrow("source finding ID");
  const mismatch = { security_vulnerability: {}, number: 18 };
  expect(() => replay(mismatch, id, raw.url)).toThrow("alert number");
  const declared = { full_name: "example/kit" };
  for (const change of [
    { full_name: "example/other" },
    { full_name: "example/Kit" },
    { html_url: repository.replace("kit", "Kit") },
    { html_url: repository + "/other" },
    { url: repository },
  ])
    expect(() =>
      replay({ ...raw, repository: { ...declared, ...change } }),
    ).toThrow("metadata conflicts");
});

test.each([{ ...importedAlert() }, { ...importedAdvisory() }])(
  "rejects Dependabot claims on a $source record",
  (other) => {
    const raw = { ...githubDependabotAlert(), source: other.source };
    const id = "github.com/example/project/dependabot/1";
    expect(() => normalize(raw)).toThrow("source family");
    expect(() => replay(other, id, raw.url)).toThrow("source family");
    expect(() => replay(other, id)).toThrow("needs the original alert");
    expect(replay(other)).toBeUndefined();
  },
);

test("native API and web links must name the same unambiguous repository alert", () => {
  const alert = githubDependabotAlert(1, "example/project", "git.test:443");
  const { url: api, html_url: web } = alert;
  for (const url of [
    api + "?next",
    api.replace("/api/v3", ""),
    api.replace(":443", ""),
    api.replace("git.test", "api.github.com"),
    api.replace("project", "other"),
    api.replace("/alerts/1", "/alerts/2"),
  ])
    expect(() => normalize({ ...alert, url })).toThrow("API url and html_url");
  for (const html_url of [
    web + "#state",
    web.replace("project", "%70roject"),
    web.replace("https://", "https://login@"),
    web.replace("/example/project/", "/example/../"),
    web.replace("project", "project%2Fother"),
    web.replace("/dependabot/1", "/dependabot/2"),
  ])
    expect(() => normalize({ ...alert, html_url })).toThrow(
      "html_url must identify",
    );
});

test("flattens slurped pages beyond 500 alerts including empty pages", () => {
  const page = Array.from({ length: 500 }, (_, i) =>
    githubDependabotAlert(i + 1),
  );
  const { findings } = normalize([page, [], [githubDependabotAlert(501)]]);
  expect(findings).toHaveLength(501);
  expect(findings[500]!.source_finding_id).toBe(
    "github.com/example/project/dependabot/501",
  );
});

test("rejects incomplete alerts before admitting a page", () => {
  const raw = githubDependabotAlert();
  for (const [change, error] of [
    [{ number: 2 ** 53 }, "positive safe integer"],
    [{ dependency: null }, "Dependabot dependency"],
    [{ dependency: { package: null } }, "dependency package"],
    [{ security_advisory: { ghsa_id: "invalid" } }, "must identify a GHSA"],
    [{ security_vulnerability: undefined }, "expected object"],
    [
      {
        security_vulnerability: {
          ...raw.security_vulnerability,
          first_patched_version: {},
        },
      },
      "identifier",
    ],
    [{ updated_at: "invalid" }, "valid timestamp"],
    [{ state: "closed" }, "alert state"],
  ] as const)
    expect(() => normalize({ ...raw, ...change })).toThrow(error);
  for (const invalid of [[[raw], [null]], [[[raw]]], { alerts: [raw] }])
    expect(() => normalize(invalid)).toThrow("complete native Dependabot");
});

test("Cloud excludes oversized evidence and identities that can be kept locally", () => {
  const oversized = { ...githubDependabotAlert(), extra: "x".repeat(270000) };
  const longId = githubDependabotAlert(1, "example/" + "x".repeat(510));
  for (const [alert, reason] of [
    [oversized, "256 KiB"],
    [longId, "512"],
  ] as const) {
    expect(normalize(alert).excluded[0]?.reason).toContain(reason);
    expect(normalize(alert, "local").findings[0]?.evidence.source_data).toEqual(
      alert,
    );
  }
});

test("file reader dispatches Dependabot pages and rejects ambiguous selections", async () => {
  await using dir = await scopedTemporaryDirectory("dependabot-");
  const file = join(dir.path, "input");
  const read = async (data: string | Buffer) => {
    await writeFile(file, data);
    return readGitHubFindings(file);
  };
  const first = githubDependabotAlert(1),
    second = githubDependabotAlert(2);
  const pages = [[first], [second]];
  for (const data of [
    pages.map((page) => JSON.stringify(page)).join("\n"),
    gzipSync(JSON.stringify(pages)),
  ])
    expect(
      (await read(data)).findings.map((row) => row.source_finding_id),
    ).toEqual([
      "github.com/example/project/dependabot/1",
      "github.com/example/project/dependabot/2",
    ]);
  expect(await read("[[]]")).toEqual({ read: 0, findings: [], excluded: [] });
  await expect(read(JSON.stringify([importedAlert(), first]))).rejects.toThrow(
    "complete native Dependabot",
  );
  await expect(read(JSON.stringify([first, [second]]))).rejects.toThrow(
    "mix alert records and page arrays",
  );

  const legacy = ["dependabot/alerts", "security/dependabot"].map(
    (repository) => {
      const row = importedAlert();
      row.url = row.alert.html_url = row.url.replace(
        row.repository,
        repository,
      );
      row.repository = repository;
      return row;
    },
  );
  const result = await read(JSON.stringify([legacy[0], [], legacy[1]]));
  expect(result.findings.map((row) => row.source_finding_id)).toEqual([
    expect.stringContaining("/dependabot/alerts/code-scanning/12/"),
    expect.stringContaining("/security/dependabot/code-scanning/12/"),
  ]);
  expect(result.excluded).toMatchObject([{ position: 2 }]);
});

test("a rolled calendar date leaves both alerts and the native value intact", () => {
  const updated_at = "2026-04-31T00:00:00Z";
  const { findings } = normalize([
    { ...githubDependabotAlert(1), updated_at },
    { ...githubDependabotAlert(2), updated_at: "2024-02-29T23:30:00-0100" },
  ]);
  expect(findings[0]?.evidence).toMatchObject({
    source_updated_at: null,
    source_data: { updated_at },
  });
  expect(findings[1]?.evidence.source_updated_at).toBe(
    Date.UTC(2024, 2, 1, 0, 30) / 1000,
  );
});
