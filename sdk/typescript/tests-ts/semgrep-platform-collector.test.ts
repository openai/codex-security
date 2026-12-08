import { expect, mock, test } from "bun:test";
import { parse as parseYaml } from "yaml";
import {
  collectSemgrepPlatformFindings,
  type SemgrepPlatformOptions,
} from "../src/semgrep-platform-collector.js";
import { main } from "../src/cli.js";
import {
  normalizeSelectedSemgrepPlatformFindings,
  normalizeSemgrepPlatformFindings,
  selectSemgrepPlatformFindings,
  semgrepPlatformFindingRepository,
} from "../src/semgrep-platform-findings.js";
import { selectLocalExternalFindings } from "../src/external-findings-local.js";
import { normalizeSemgrepFindings } from "../src/semgrep-findings.js";
import { dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { projectedSemgrepSarif } from "./support/semgrep-import-fixtures.js";
import { localReportFixture } from "./external-findings-local-helpers.js";

const url = "https://github.com/example/service";
const project = { name: "example/service", id: 77, url };
const options = {
  project: project.name,
  deployment: "example",
  ref: "refs/heads/topic",
};
const environment = {
  SEMGREP_APP_TOKEN: "synthetic",
};
const fullPage = Array.from({ length: 3000 }, (_, index) => ({
  id: index + 1,
}));

/** Serve a project lookup followed by consecutive findings responses. */
function responses(...pages: Response[]) {
  const pending = [Response.json({ project }), ...pages];
  return {
    environment,
    fetch: async () => {
      const next = pending.shift();
      if (!next) throw new Error("Unexpected additional request");
      return next;
    },
  };
}

function collectPages(...pages: Response[]) {
  return collectSemgrepPlatformFindings(options, responses(...pages));
}

function projectFetch(project: unknown, findings: unknown[]) {
  return async (endpoint: URL) =>
    Response.json(
      endpoint.pathname.endsWith("/findings") ? { findings } : { project },
    );
}

const selectionFormat = "semgrep-platform-selection/v1";
const fullFormat = "semgrep-platform-findings/v2";
const source = { provider: "semgrep" as const, sourceKey: "example/topic" };
const checkout = (remote = url) =>
  localReportFixture("semgrep.json", source, { remote });
const native = {
  id: 9,
  ref: options.ref,
  rule_name: "example.rule",
  repository: { url },
};

function collect(
  projectUrl: string,
  rows: unknown[],
  overrides: Partial<SemgrepPlatformOptions> = {},
) {
  const requested = { ...options, ...overrides };
  return collectSemgrepPlatformFindings(requested, {
    environment,
    fetch: projectFetch(
      { ...project, name: requested.project, url: projectUrl },
      rows,
    ),
  });
}

function select<T extends { id: number }>(projectUrl: string, row: T) {
  return selectSemgrepPlatformFindings({
    ...options,
    projectResponse: JSON.stringify({
      project: { ...project, url: projectUrl },
    }),
    findingsResponses: JSON.stringify({ findings: [row] }),
    findingIds: [String(row.id)],
  });
}

function backlog(
  project: { name: string; url: string; id: string },
  findings: string[],
  repositoryAliases: string[],
) {
  return {
    ...options,
    project,
    format: fullFormat,
    product: "sast",
    repositoryAliases,
    findingCount: findings.length,
    findings,
  };
}

test.each([
  ["https://git.example.test/team/tool%23one", undefined, /repository path/],
  ["https://git.example.test/team/tool%3Fone", undefined, /repository path/],
  [url, "", /repository/],
] as const)(
  "project %s with finding URL %p keeps valid backlog evidence but cannot supply a selection",
  async (repo, claim, error) => {
    const row = {
      ...native,
      repository: { ...project, url: claim ?? repo },
      severity: "informational",
      location: { file_path: "src/app.ts", line: 2 },
    };
    const report = await collect(repo, [row]);
    expect(() => select(repo, row)).toThrow(error);
    expect(() =>
      normalizeSemgrepPlatformFindings({ ...report, format: selectionFormat }),
    ).toThrow(error);
    const [finding] = normalizeSemgrepPlatformFindings(report).findings;
    expect(finding?.evidence).toMatchObject({
      severity: "informational",
      locations: [{ path: "src/app.ts", line: 2 }],
      source_data: { format: fullFormat },
    });
    expect(semgrepPlatformFindingRepository(finding!, "semgrep")).toBe(repo);
  },
);

test("an opaque bulk finding ID still requires the original native occurrence ID", async () => {
  const report = await collectPages(
    Response.json({ findings: [{ id: 9, rule_name: "example.rule" }] }),
  );
  const row = normalizeSemgrepFindings(report, {}, "local").findings[0]!;
  row.source_finding_id = "assigned-id";
  expect(semgrepPlatformFindingRepository(row, "semgrep")).toBe(url);
  row.evidence.source_data!["semgrepPlatformFindingJson"] = "{}";
  expect(() => semgrepPlatformFindingRepository(row, "semgrep")).toThrow(
    /exact, positive Semgrep Platform ID/,
  );
});

test("a marked Platform report keeps its scope even when the checkout has both remotes", async () => {
  const fork = url + "-fork";
  await using fixture = await checkout();
  fixture.git("remote", "add", "fork", fork);
  const report = await collect(url, [{ id: 9, rule_name: "example.rule" }]);
  const original = normalizeSemgrepPlatformFindings(report);
  const other = normalizeSemgrepPlatformFindings({
    ...report,
    project: { ...report.project, id: "88", url: fork },
  });
  const selected = normalizeSemgrepPlatformFindings(select(url, native));
  const prepare = fixture.prepareNormalized;
  const mixed = {
    findings: [...original.findings, ...other.findings],
    read: 2,
    excluded: [],
  };
  expect((await prepare(mixed)).preview.findings).toHaveLength(2);
  await expect(prepare({ ...original, ...mixed })).rejects.toThrow(
    /report repository/i,
  );
  await expect(
    prepare({ ...selected, findings: original.findings }),
  ).rejects.toThrow(/selected project and ref/i);
  for (const changed of [
    { project: { ...report.project, id: "88" } },
    { ref: "refs/heads/other" },
    { deployment: "other" },
    { product: "ai_sast" },
  ]) {
    const foreign = normalizeSemgrepPlatformFindings({ ...report, ...changed });
    await expect(
      prepare({
        ...original,
        read: 2,
        findings: [...original.findings, ...foreign.findings],
      }),
    ).rejects.toThrow(/scope|project|deployment|product|ref/i);
  }
  await expect(
    fixture.prepareNormalized(original, {
      sourceRepositories: [{ url }, { url: fork }],
    }),
  ).rejects.toThrow(/source repository.*selected Semgrep project/i);
});

test("a Platform scope constrains projected rows even when their branch or repository is retained only in SARIF", async () => {
  const fork = url + "-fork";
  await using fixture = await checkout();
  fixture.git("remote", "add", "fork", fork);
  const scoped = normalizeSemgrepPlatformFindings(await collect(url, [native]));
  const prepare = (
    row: (typeof scoped.findings)[number],
    ref = options.ref,
  ) => {
    const input = {
      ...scoped,
      semgrepPlatformScope: { ...scoped.semgrepPlatformScope, ref },
      findings: [row],
    };
    return fixture.prepareNormalized(input);
  };
  const branch = projectedSemgrepSarif(url, url, "topic");
  expect(branch.evidence.branch ?? null).toBeNull();
  expect((await prepare(branch)).preview.findings).toHaveLength(1);
  const tag = "refs/tags/topic";
  const tagged = projectedSemgrepSarif(url, url, tag);
  await expect(prepare(tagged)).rejects.toThrow(/branch.*ref/);
  expect((await prepare(tagged, tag)).preview.findings).toHaveLength(1);
  const other = projectedSemgrepSarif(fork, fork, "topic");
  delete other.evidence.details;
  await expect(prepare(other)).rejects.toThrow(/report repository/i);
  await expect(
    prepare({
      source_finding_id: "blackduck-bom:" + "a".repeat(64),
      evidence: {
        ...other.evidence,
        source_data: { sourceRepositoryUrl: fork },
      },
    }),
  ).rejects.toThrow(/report repository/i);
  const generic = {
    source_finding_id: "ordinary",
    evidence: { title: "Example", severity: "low" as const },
  };
  await expect(
    prepare({ ...generic, evidence: { ...generic.evidence, branch: "other" } }),
  ).rejects.toThrow(/branch.*ref/);
  await expect(
    prepare({
      ...generic,
      evidence: {
        ...generic.evidence,
        details: { kind: "sast", repository: { url: fork } },
      },
    }),
  ).rejects.toThrow(/repository/i);
  const incomplete = {
    ...scoped,
    sourceFormat: undefined,
    findings: [generic],
  };
  await expect(fixture.prepareNormalized(incomplete)).rejects.toThrow(
    /scope.*source format/i,
  );
});

test("Platform product checks protect native evidence and still permit independent generic findings", async () => {
  await using fixture = await checkout();
  const report = await collect(url, [native]);
  const sca = normalizeSemgrepPlatformFindings({ ...report, product: "sca" });
  const row = sca.findings[0]!;
  const sast = projectedSemgrepSarif(url);
  await expect(
    fixture.prepareNormalized({ ...sca, findings: [sast] }),
  ).rejects.toThrow(/product/);
  const unmarked = { read: 1, findings: [row], excluded: [] };
  row.evidence.details = sast.evidence.details;
  await expect(fixture.prepareNormalized(unmarked)).rejects.toThrow(/product/);
  row.evidence.details = { kind: "secret", repository: { url } };
  await expect(fixture.prepareNormalized(unmarked)).rejects.toThrow(/product/);
  const generic = structuredClone(row);
  generic.source_finding_id = "ordinary";
  delete generic.evidence.source_data;
  row.evidence.advisory_ids = ["CVE-2025-0001"];
  row.evidence.details = {
    kind: "advisory",
    repository: { url },
    advisory: { source: "repository" },
  };
  const mixed = { ...sca, read: 2, findings: [row, generic] };
  expect((await fixture.prepareNormalized(mixed)).preview.findings).toEqual([
    row,
    generic,
  ]);
  const branded = normalizeSemgrepPlatformFindings(report);
  branded.findings[0]!.evidence.details = { kind: "iac", repository: { url } };
  await expect(fixture.prepareNormalized(branded)).rejects.toThrow(/product/);
  branded.findings[0]!.evidence.details = row.evidence.details;
  branded.findings[0]!.evidence.advisory_ids = row.evidence.advisory_ids;
  expect((await fixture.prepareNormalized(branded)).preview.findings).toEqual(
    branded.findings,
  );
});

test("a marked Platform report distinguishes partial native findings from unrelated tickets", async () => {
  await using fixture = await checkout();
  const report = normalizeSemgrepPlatformFindings(await collect(url, [native]));
  const ticket = (source_data: Record<string, unknown>) => ({
    source_finding_id: "caller-managed",
    evidence: {
      title: "Ticket",
      severity: "low" as const,
      source_data: { format: "issue-tracker/v1", ...source_data },
    },
  });
  const marked = (row: ReturnType<typeof ticket>) =>
    fixture.prepareNormalized({
      ...report,
      read: 2,
      findings: [...report.findings, row],
    });
  const ref = { id: native.id, ref: native.ref };
  for (const finding of [
    { repository: { id: project.id } },
    { repository: { name: project.name } },
    { repository: { url } },
    ref,
    { ref: null },
    { product: "sast" },
    { product: "sca" },
    { issue_type: "Code" },
    { found_dependency: { package: "example-package" } },
    { vulnerability_identifier: "CVE-2099-0001" },
  ]) {
    await expect(marked(ticket({ finding }))).rejects.toThrow(/scope/i);
  }
  const unmarked = {
    read: 1,
    findings: [ticket({ finding: ref })],
    excluded: [],
  };
  expect((await fixture.prepareNormalized(unmarked)).preview.findings).toEqual(
    unmarked.findings,
  );
  const independent = ticket({
    ticket: ref,
    finding: {
      id: native.id,
      ref: undefined,
      found_dependency: null,
      vulnerability_identifier: null,
      product: "widget",
    },
  });
  expect((await marked(independent)).preview.findings[1]).toEqual(independent);
});

test("empty and fully excluded Platform backlogs still require the selected checkout", async () => {
  const remote = "https://gitlab.com/example/service";
  await using fixture = await checkout(
    "ssh://git@altssh.gitlab.com:443/example/service.git",
  );
  const empty = await collect(remote, []);
  await fixture.writeJson(empty);
  const prepared = await fixture.prepare({
    sourceRepositoryUrl: "https://gitlab.com:443/example/service",
  });
  expect((await prepared.import()).counts.created).toBe(0);
  const excluded = normalizeSemgrepPlatformFindings(
    await collect(remote, [{ id: null }]),
  );
  expect(excluded.excluded).toHaveLength(1);
  fixture.git("remote", "set-url", "origin", url);
  await expect(fixture.prepare()).rejects.toThrow("configured remote");
  await expect(
    fixture.prepareNormalized(JSON.parse(JSON.stringify(excluded))),
  ).rejects.toThrow("configured remote");
});

test("retries the throttled page in scope, then rechecks page zero for offset drift", async () => {
  const pages: string[] = [];
  const name = "display";
  const initial = [{ id: 1, repository: { name } }, ...fullPage.slice(1)];
  const witness = { id: 3001, repository: { name, id: project.id } };
  const report = await collectSemgrepPlatformFindings(options, {
    environment,
    fetch: async (endpoint, init) => {
      expect(endpoint.origin).toBe("https://semgrep.dev");
      expect(init.redirect).toBe("error");
      expect(new Headers(init.headers).get("authorization")).toBe(
        "Bearer synthetic",
      );
      if (
        endpoint.pathname ===
        "/api/v1/deployments/example/projects/example%2Fservice"
      )
        return Response.json({ project });
      expect(endpoint.pathname).toBe("/api/v1/deployments/example/findings");
      const page = endpoint.searchParams.get("page")!;
      expect(Object.fromEntries(endpoint.searchParams)).toEqual({
        page,
        page_size: "3000",
        ref: options.ref,
        issue_type: "sast",
        repository_ids: "77",
        dedup: "false",
      });
      expect(init.method).toBe("GET");
      pages.push(page);
      if (pages.length === 2)
        return new Response("try again", {
          status: 429,
          headers: { "Retry-After": "0" },
        });
      return Response.json({
        findings: page === "1" ? [witness] : initial,
      });
    },
  });
  expect(pages).toEqual(["0", "1", "1", "0"]);
  expect(report.findingCount).toBe(3001);
  expect(JSON.parse(report.findings[3000]!)).toEqual(witness);
  expect(report.repositoryAliases).toEqual([name]);

  await expect(
    collectPages(
      Response.json({ findings: fullPage }),
      Response.json({ findings: [] }),
      Response.json({ findings: [...fullPage.slice(1), { id: 3001 }] }),
    ),
  ).rejects.toThrow(/changed across pages/);
});

test("rejects a substituted project and unreadable API rows before returning an export", async () => {
  await expect(
    collectSemgrepPlatformFindings(options, {
      environment,
      fetch: projectFetch({ ...project, name: "another-project" }, [native]),
    }),
  ).rejects.toThrow("different project");
  await expect(
    collectPages(Response.json({ findings: [{ id: 7 }, 42] })),
  ).rejects.toThrow("Semgrep finding must be an object");
});

test("an explicit SDK token respects the configured Semgrep origin", async () => {
  const fetch = mock(async () => {
    throw new Error("Unexpected HTTP request");
  });
  for (const setting of ["SEMGREP_URL", "SEMGREP_APP_URL"]) {
    await expect(
      collectSemgrepPlatformFindings(
        { ...options, token: "synthetic-explicit" },
        {
          environment: {
            [setting]: "https://private.example.test",
          },
          fetch,
        },
      ),
    ).rejects.toThrow(setting);
  }
  expect(fetch).not.toHaveBeenCalled();
});

test("rejects failed, overlapping or wrong-scope pages without returning a partial report", async () => {
  for (const [second, error] of [
    [new Response("rate limited", { status: 429 }), /HTTP 429/],
    [Response.json({ findings: [{ id: 3000 }] }), /repeated/],
    [
      Response.json({ findings: [{ id: 3001, ref: "refs/heads/main" }] }),
      /ref/,
    ],
    [
      Response.json({
        findings: [
          { id: 3001, repository: { url: "https://github.com/other/service" } },
        ],
      }),
      /repository/i,
    ],
  ] as const) {
    await expect(
      collectPages(Response.json({ findings: fullPage }), second),
    ).rejects.toThrow(error);
  }
  const limited = () =>
    new Response("try later", { status: 429, headers: { "Retry-After": "0" } });
  await expect(
    collectPages(Response.json({ findings: fullPage }), limited(), limited()),
  ).rejects.toThrow("Retry-After: 0: try later");
});

test.each([null, "git@github.com:example/service.git"])(
  "snapshots the requested project mapping and ref for native URL %s",
  checkProjectMapping,
);

async function checkProjectMapping(raw: string | null) {
  const resolved = raw ? url + ".git" : url;
  const row = {
    ...native,
    severity: "informational",
    location: { file_path: "src/app.ts", line: raw ? 3 : "3" },
  };
  const requested = { ...options, sourceRepositoryUrl: url };
  const pending = collectSemgrepPlatformFindings(requested, {
    environment,
    fetch: async (endpoint) => {
      if (endpoint.pathname.endsWith("/findings")) {
        expect(endpoint.searchParams.get("ref")).toBe(options.ref);
        return Response.json({ findings: [row] });
      }
      return Response.json({ project: { ...project, url: raw } });
    },
  });
  requested.project = "other/service";
  requested.sourceRepositoryUrl = "https://github.com/other/service";
  requested.ref = "main";
  const saved = await pending;
  expect(saved.project).toEqual({
    ...project,
    id: String(project.id),
    url: resolved,
  });
  expect(saved.nativeProjectUrl).toBe(raw ?? undefined);
  expect(saved.ref).toBe(options.ref);
  expect(saved).toMatchObject({ sourceRepositoryUrl: url });
  const batch = normalizeSemgrepPlatformFindings(saved);
  expect(batch.findings[0]?.evidence).toMatchObject({
    severity: raw ? "unknown" : "informational",
    locations: [{ path: "src/app.ts", line: 3 }],
    details: { repository: { url: resolved } },
    source_data: { project: { url: raw }, sourceRepositoryUrl: url },
  });
  if (raw)
    expect(() =>
      normalizeSemgrepFindings(
        { ...saved, nativeProjectUrl: "git@github.com:other/project" },
        {},
        "local",
      ),
    ).toThrow(/repository/);
  expect(() =>
    normalizeSemgrepFindings(
      { ...saved, sourceRepositoryUrl: "https://github.com/other/service" },
      {},
      "local",
    ),
  ).toThrow(/repository/);
}

test("SDK replay restores a collected SSH project address and retains caller annotations", async () => {
  const ssh = "git@github.com:example/service.git";
  const report = await collect(ssh, [native], { sourceRepositoryUrl: url });
  const batch = normalizeSemgrepPlatformFindings(report);
  const data = batch.findings[0]!.evidence.source_data!;
  Object.assign(data, {
    project: report.project,
    nativeProjectUrl: ssh,
    annotation: "reviewed",
  });
  await using fixture = await checkout();
  const replay = await fixture.prepareNormalized(batch);
  const retained = replay.preview.findings[0]!.evidence.source_data;
  expect(retained).toMatchObject({
    annotation: "reviewed",
    project: { url: ssh },
  });
  expect(retained).not.toHaveProperty("nativeProjectUrl");
  data["nativeProjectUrl"] = "git@github.com:example/other";
  await expect(fixture.prepareNormalized(batch)).rejects.toThrow(/repository/);
});

test("GitHub path comparisons ignore casing while independent project and display labels retain it", async () => {
  const project = {
    name: "logical/Prod",
    url: "https://github.com/Example/Service",
  };
  const named = (name: string) => ({ ...native, repository: { name } });
  const capture = (rows: unknown[]) =>
    collect(project.url, rows, { project: project.name });
  const saved = await capture([
    named("example/service"),
    { ...named("Prod"), id: 2 },
  ]);
  const [row] = normalizeSemgrepPlatformFindings(saved).findings;
  expect(semgrepPlatformFindingRepository(row!, "semgrep")).toBe(project.url);
  expect(row!.evidence.source_data).not.toHaveProperty("repositoryWitnessJson");
  const proof = { id: 2, repository: { name: "Prod", url: project.url } };
  await expect(capture([proof, named("prod")])).rejects.toThrow(/repository/);
  expect(() =>
    normalizeSemgrepPlatformFindings({
      ...saved,
      repositoryAliases: ["Prod", "LOGICAL/PROD"],
      findings: [proof, named("LOGICAL/PROD")].map((r) => JSON.stringify(r)),
    }),
  ).toThrow(/repository/);
});

test("archived selections accept encoded repository names while new captures require the decoded Git path", () => {
  const repo = "https://github.com/team/service%2Bapi";
  for (const [name, expectedFormat, captureAllowed] of [
    ["team/service+api", selectionFormat, true],
    ["team/service%2Bapi", selectionFormat, false],
    [project.name, fullFormat, false],
  ] as const) {
    const row = { ...native, repository: { id: project.id, name } };
    const saved = backlog(
      { ...project, id: "77", url: repo },
      [JSON.stringify(row)],
      [name],
    );
    const read = (report: unknown) =>
      normalizeSemgrepFindings(report, {}, "local");
    const finding = read(saved).findings[0]!;
    expect(finding.evidence.source_data?.["format"]).toBe(expectedFormat);
    const archive = () => read({ ...saved, format: selectionFormat });
    if (expectedFormat === selectionFormat)
      expect(archive().findings).toEqual([finding]);
    else expect(archive).toThrow("project and ref");
    if (captureAllowed)
      expect(read(select(repo, row)).findings).toEqual([finding]);
    else expect(() => select(repo, row)).toThrow("project and ref");
  }
});

test("private repository paths require an independent GitHub reference to also match the case-folded clone alias", () => {
  const url = "https://git.example.test/team/Service.git";
  const labels = ["team/Service.git", "Service.git", "team/service", "service"];
  const rows = labels.map((name, id) =>
    JSON.stringify({ ...native, id: id + 1, repository: { name } }),
  );
  const report = backlog({ name: "logical", id: "77", url }, rows, labels);
  expect(
    normalizeSemgrepPlatformFindings(report, {
      sourceRepositories: [{ url, platform: "github" }],
    }).findings,
  ).toHaveLength(4);
  expect(() => normalizeSemgrepPlatformFindings(report)).toThrow(/repository/);
});
test("blank display names accept a repository URL for selection and a native ID for backlog", async () => {
  const byUrl = { ...native, repository: { url, name: "" } };
  const byId = {
    ...native,
    id: 2,
    repository: { id: project.id, name: "   " },
  };
  const saved = await collect(url, [byUrl, byId]);
  expect(saved.repositoryAliases).toEqual([]);
  expect(
    normalizeSemgrepPlatformFindings(saved).findings.map(
      (row) => row.evidence.source_data?.["format"],
    ),
  ).toEqual([selectionFormat, fullFormat]);
  expect(select(url, byUrl).findings).toHaveLength(1);
  expect(() => select(url, byId)).toThrow("project and ref");
  for (const repository of [
    2,
    { name: "display" },
    { name: "" },
    { id: 999, url, name: "" },
    { id: project.id, url: "https://github.com/other/service", name: "" },
  ]) {
    await expect(collect(url, [{ ...native, repository }])).rejects.toThrow(
      /repository/i,
    );
  }
});

test("cross-page ID-less findings compare original numeric values and member order", async () => {
  const first = [
    ...fullPage.slice(1),
    { vendor: { score: 1 }, rule_name: "example.rule" },
  ];
  const collect = (score: string) =>
    collectPages(
      Response.json({ findings: first }),
      new Response(
        `{"findings":[{"rule_name":"example.rule","vendor":{"score":${score}}},{"id":3001}]}`,
      ),
      Response.json({ findings: first }),
    );
  await expect(collect("1.0")).rejects.toThrow(
    /repeated findings across pages/,
  );
  expect((await collect("1.00000000000000001")).findingCount).toBe(3002);
});

test("keeps unrelated valid findings on a page with missing or duplicate source IDs", async () => {
  const findings = [null, 2, 2, 3].map((id) => ({
    id,
    rule_name: "example.rule",
  }));
  const saved = await collectPages(Response.json({ findings }));
  expect(saved.findingCount).toBe(4);
  const result = normalizeSemgrepFindings(saved, {}, "local");
  expect(result.findings).toHaveLength(1);
  expect(result.excluded.map((row) => row.position).sort()).toEqual([1, 2, 3]);
});

test("selected pages, direct SDK rows and a complete collection replay exact native numbers in SQLite", async () => {
  const ids = ["1000000000000000000001", "1000000000000000000002"];
  const projectId = "1000000000000000000003";
  const projectResponse = `{"project":{"id":${projectId},"name":"${project.name}","url":"${url}"}}`;
  const repositories = [
    JSON.stringify({ url }),
    `{"id":${projectId},"name":"${project.name}"}`,
  ];
  const metadata =
    '"score":1.00000000000000001,"units":9007199254740993,"size":1e100000';
  const equivalent =
    '"size":10e99999,"units":90071992547409930e-1,"score":1.000000000000000010';
  const rows = ids.map(
    (id, index) => `{
    "id":${id}, "repository":${repositories[index]}, "ref":"${options.ref}",
    "rule":{"name":"example.rule","cwe_names":["CWE-79: example"]},
    "location":{"file_path":"src/app.ts","line":2.0,"end_line":4},
    "status":"reviewing","severity":"low",${metadata}
  }`,
  );
  const input = {
    ...options,
    projectResponse,
    findingIds: ids,
    findingsResponses: [
      '{"findings":[{"id":4}]}',
      ...rows.map((row) => `\uFEFF{"findings":[${row}]}`),
    ],
  };
  await using fixture = await checkout();
  fixture.git("switch", "--quiet", "--orphan", "topic");
  await fixture.writeJson(selectSemgrepPlatformFindings(input));
  const file = await fixture.prepare();
  expect(file.preview.findings[0]!.evidence).toMatchObject({
    branch: options.ref,
    severity: "low",
    locations: [{ path: "src/app.ts", line: 2 }],
    details: {
      code: { end_line: 4 },
      rule: { id: "example.rule" },
      source_status: "reviewing",
      weakness_ids: ["CWE-79"],
    },
  });
  // Captured from the Platform reader in #2167.
  expect(file.preview.findings[0]!.source_finding_id).toBe(
    "semgrep-platform:b61e56be8849b6b1ba3bb8d097bae7b5594cd149c9bef1f76fae47239bc2ef6a",
  );
  expect((await file.import()).counts.created).toBe(2);
  const original = await fixture.read();
  const direct = normalizeSelectedSemgrepPlatformFindings({
    ...input,
    sourceRepositoryUrl: url,
    findingsResponses: [...input.findingsResponses].reverse(),
  });
  expect(direct.findings[0]!.evidence.source_data!["project"]).not.toBe(
    direct.findings[1]!.evidence.source_data!["project"],
  );
  expect(
    (await (await fixture.prepareNormalized(direct)).import()).counts.unchanged,
  ).toBe(2);
  const bulk = await collectSemgrepPlatformFindings(
    {
      ...options,
      sourceRepositoryUrl: "https://github.com/Example/Service.git",
    },
    {
      environment,
      fetch: async (endpoint) =>
        new Response(
          endpoint.pathname.endsWith("/findings")
            ? `{"findings":[${rows.join(",").replaceAll(metadata, equivalent)}]}`
            : projectResponse,
        ),
    },
  );
  await fixture.writeJson(bulk);
  expect((await (await fixture.prepare()).import()).counts.unchanged).toBe(2);
  const raws = original.map((row) =>
    String(row.evidence.source_data?.["semgrepPlatformFindingJson"]),
  );
  for (const raw of raws) {
    expect(raw).toContain('"score":1.00000000000000001');
    expect(raw).toContain('"units":9007199254740993');
    expect(raw).toMatch(/"size":1e\+?100000/);
  }
  expect(raws.join(" ")).toContain('"id":1.000000000000000000001e+21');
  expect(raws.join(" ")).toContain('"id":1.000000000000000000002e+21');
  expect(await fixture.read()).toEqual(original);
  bulk.findings[0] = bulk.findings[0]!.replace(
    '"severity":"low"',
    '"severity":"high"',
  );
  await fixture.writeJson(bulk);
  expect((await (await fixture.prepare()).import()).counts).toEqual({
    created: 0,
    updated: 1,
    unchanged: 1,
  });
  const revised = (await fixture.read()).find((row) => row.version === 2);
  expect(revised?.sourceFindingId).toBe(
    file.preview.findings[0]!.source_finding_id,
  );
  expect(revised?.evidence.severity).toBe("high");
});

test("incomplete native rows cannot replace stored selected findings", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(select(url, native));
  expect((await (await fixture.prepare()).import()).counts.created).toBe(1);
  const saved = await fixture.read();
  const incomplete = { ...native, rule_name: "" };
  await fixture.writeJson(select(url, incomplete));
  const file = await fixture.prepare();
  expect(file.preview.excluded[0]?.reason).toContain("title");
  expect((await file.import()).counts.updated).toBe(0);
  expect(await fixture.read()).toEqual(saved);
});

test("projects only the affected package and excludes malformed Supply Chain claims", async () => {
  const dependency = {
    package: "example-package",
    ecosystem: "npm",
    version: "1.0.0",
  };
  const rows = [
    ...[42, { package: 42 }, { package: " " }, { package: null }].map(
      (found_dependency, i) => ({ ...native, id: i + 1, found_dependency }),
    ),
    {
      ...native,
      found_dependency: dependency,
      fix_recommendations: [
        { package: "example-package", version: "1.1.0" },
        { package: "other", version: "2.0.0" },
      ],
      vulnerability_identifier: "CVE-2025-0001",
    },
    { ...native, id: 10, found_dependency: {}, fix_recommendations: 42 },
  ];
  const result = normalizeSemgrepFindings(
    await collect(url, rows, { product: "sca" }),
    {},
    "local",
  );
  expect(result.excluded).toMatchObject([
    { position: 1, reason: "Semgrep found dependency must be an object." },
    ...[2, 3, 4].map((position) => ({
      position,
      reason: "Semgrep package name must be nonempty text.",
    })),
  ]);
  expect(result.findings[0]?.evidence).toMatchObject({
    advisory_ids: ["CVE-2025-0001"],
    packages: [
      {
        name: "example-package",
        ecosystem: "npm",
        installed_version: "1.0.0",
        manifest_path: null,
        fixed_versions: ["1.1.0"],
      },
    ],
  });
  expect(result.findings[1]?.evidence.packages).toEqual([]);
});

test("the same occurrence number stays distinct across Platform products", async () => {
  const ids = [];
  for (const product of ["sast", "ai_sast", "sca"] as const) {
    const report = await collect(url, [native], { product });
    const row = normalizeSemgrepPlatformFindings(report).findings[0]!;
    if (product === "ai_sast") expect(row.evidence.details?.kind).toBe("sast");
    ids.push(row.source_finding_id);
  }
  expect(new Set(ids).size).toBe(3);
});

test("a collected alternate SSH endpoint binds the escaped checkout path", async () => {
  const remote = "ssh://git@altssh.bitbucket.org:443/example/service.git";
  const report = await collect(remote, [
    { id: 9, rule_name: "example.rule", severity: "informational" },
  ]);
  expect(report.project.url).toBe("https://bitbucket.org/example/service.git");
  await using fixture = await checkout(
    remote.replace("/service.git", "/%73ervice.git"),
  );
  await fixture.writeJson(report);
  expect((await fixture.prepare()).preview.findings[0]?.evidence.severity).toBe(
    "informational",
  );
  fixture.git("remote", "set-url", "origin", remote.replace(":443/", ":22/"));
  await expect(fixture.prepare()).rejects.toThrow(/does not match/);
});

const cliArgs = [
  "import",
  "semgrep",
  options.project,
  "--semgrep-deployment",
  options.deployment,
  "--semgrep-ref",
  options.ref,
  "--semgrep-product",
  "ai_sast",
  "--format",
  "json",
];

test("CLI emits a replayable report for the requested product", async () => {
  const fetch = mock(projectFetch({ ...project, url: null }, [native]));
  const cli = createCliTest(main);
  const flags = cliArgs.map((flag) =>
    flag
      .replace("--semgrep-deployment", "--deployment")
      .replace("--semgrep-ref", "--ref"),
  );
  const code = await cli.runCli([...flags, "--source-repository-url", url], {
    ...dependencies({ environment }),
    hostedScannerFetch: fetch,
  });
  expect(code).toBe(0);
  expect(cli.stderr.text()).toBe("");
  const report = JSON.parse(cli.stdout.text());
  expect(report).toMatchObject({
    project: { id: "77", name: project.name, url },
    ref: options.ref,
    product: "ai_sast",
    sourceRepositoryUrl: url,
    findingCount: 1,
  });
  expect(fetch.mock.calls[1]![0].searchParams.get("issue_type")).toBe(
    "ai_sast",
  );
  expect(report.findings.map((raw: string) => JSON.parse(raw))).toEqual([
    native,
  ]);
});

test("CLI escapes human-readable output while retaining native JSON and YAML", async () => {
  const alias = "display\u001b[2Jname\u009b2J\u202e";
  const row = { id: 42, repository: { id: project.id, name: alias } };
  for (const [format, tty] of [
    [undefined, true],
    ["toon", true],
    ["toon", false],
    ["md", true],
    ["md", false],
    ["json", true],
    ["yaml", false],
  ] as const) {
    const cli = createCliTest(main, { stdout: tty });
    const args =
      format === undefined ? cliArgs.slice(0, -2) : cliArgs.with(-1, format);
    const code = await cli.runCli(args, {
      ...dependencies({ environment }),
      hostedScannerFetch: responses(Response.json({ findings: [row] })).fetch,
    });
    expect(code).toBe(0);
    const output = cli.stdout.text();
    if (format === undefined || format === "md" || (format === "toon" && tty)) {
      expect(output).not.toContain("\u001b");
      expect(output).not.toContain("\u009b");
      expect(output).not.toContain("\u202e");
      expect(output).toContain("\\u009b2J\\u202e");
    } else if (format === "toon") {
      expect(output).toContain("name\u009b2J\u202e");
    } else {
      const report = format === "json" ? JSON.parse(output) : parseYaml(output);
      expect(report.repositoryAliases).toEqual([alias]);
      expect(JSON.parse(report.findings[0]).repository.name).toBe(alias);
    }
  }
});

test("CLI preserves native Semgrep error details in structured output and escapes the terminal diagnostic", async () => {
  const cli = createCliTest(main);
  const detail = "scope \u202edenied\npermissions:\tread";
  const code = await cli.runCli([...cliArgs, "--full-output"], {
    ...dependencies({ environment }),
    hostedScannerFetch: responses(new Response(detail, { status: 403 })).fetch,
  });
  expect(code).toBe(2);
  expect(cli.stderr.text()).toContain("scope \\u202edenied permissions: read");
  expect(JSON.parse(cli.stdout.text()).error.message).toContain(detail);
});

test("CLI checks the token and its origin before fetching", async () => {
  const fetch = mock(() => {
    throw new Error("Unexpected HTTP call");
  });
  for (const [env, diagnostic] of [
    [{}, "SEMGREP_APP_TOKEN"],
    [
      { ...environment, SEMGREP_URL: "https://other.example.test" },
      "SEMGREP_URL",
    ],
  ] as const) {
    const cli = createCliTest(main);
    const code = await cli.runCli(cliArgs, {
      ...dependencies({ environment: env }),
      hostedScannerFetch: fetch,
    });
    expect(code).toBe(2);
    expect(cli.stdout.text() + cli.stderr.text()).toContain(diagnostic);
  }
  expect(fetch).not.toHaveBeenCalled();
});

test("changes to an alias proof preserve the dependent occurrence and its SQLite version", async () => {
  const remote = "https://git.example.test/Team/Repo";
  const label = "repo";
  const id = "9007199254740993";
  const byUrl = JSON.stringify({
    id: 1,
    rule_name: "URL",
    repository: { name: label, url: remote },
  });
  const byId = `{"id":2,"rule_name":"ID","repository":{"name":"${label}","id":${id}}}`;
  const both = `{"id":3,"rule_name":"Both","repository":{"metadata":"vendor-only","id":${id},"name":"${label}","url":"${remote}"}}`;
  const dependent = JSON.stringify({
    id: 4,
    rule_name: "Dependent",
    repository: { name: label },
  });
  const report = (...rows: string[]) =>
    backlog({ id, name: "logical", url: remote }, rows, [label]);
  const refs = {
    sourceRepositories: [{ url: remote, platform: "github" as const }],
  };
  await using fixture = await checkout(remote);
  const save = async (...rows: string[]) => {
    await fixture.writeJson(report(...rows));
    return (await (await fixture.prepare()).import()).counts;
  };
  expect((await save(byUrl, dependent)).created).toBe(2);
  expect(await save(dependent, byId, both)).toEqual({
    created: 2,
    updated: 0,
    unchanged: 1,
  });
  const hinted = normalizeSemgrepFindings(
    report(both, byId, dependent),
    refs,
    "local",
  );
  hinted.findings[2]!.evidence.source_data!["semgrepPlatformFindingJson"] =
    dependent.replace('"id":4', '"id":4e0');
  expect(
    (await (await fixture.prepareNormalized(hinted, refs)).import()).counts
      .unchanged,
  ).toBe(3);
  const stored = await fixture.read();
  const get = (title: string) =>
    stored.find((row) => row.evidence.title === title)!;
  const proof = get("Both").evidence.source_data!["semgrepPlatformFindingJson"];
  expect(proof).toContain('"metadata":"vendor-only"');
  expect(proof).toContain(`"id":${id}`);
  const record = get("Dependent");
  expect(record.version).toBe(1);
  expect(record.evidence.source_data?.["repositoryWitnessJson"]).toBe(
    JSON.stringify({ id, name: label }),
  );
  expect(
    JSON.parse(
      String(record.evidence.source_data?.["semgrepPlatformFindingJson"]),
    ),
  ).toEqual(JSON.parse(dependent));
  const input = { read: 1, findings: [hinted.findings[2]!], excluded: [] };
  const changedSpelling = await fixture.prepareNormalized(input, {
    sourceRepositories: [{ url: remote.toLowerCase(), platform: "github" }],
  });
  expect((await changedSpelling.import()).counts.updated).toBe(1);
  const row = normalizeSemgrepFindings(report(dependent), refs, "local")
    .findings[0]!;
  expect(row.evidence.source_data).not.toHaveProperty("repositoryWitnessJson");
  const alone = { ...input, findings: [row] };
  await expect(fixture.prepareNormalized(alone)).rejects.toThrow(/witness/);
  const saved = await (await fixture.prepareNormalized(alone, refs)).import();
  expect(saved.counts.updated).toBe(1);
  const { findings } = await selectLocalExternalFindings(
    { repository: fixture.repository, importId: saved.importId! },
    { environment: fixture.environment },
  );
  expect(findings[0]?.provenance?.sourceRepositories).toEqual(
    refs.sourceRepositories,
  );
});

test("a supplied alias proof must bind the same name and project even when the project label already matches", async () => {
  const report = await collect(url, [
    { ...native, repository: { name: project.name } },
  ]);
  const batch = normalizeSemgrepPlatformFindings(report);
  const row = batch.findings[0]!;
  row.source_finding_id = "caller-managed";
  const data = row.evidence.source_data!;
  await using fixture = await checkout();
  const prepare = () => fixture.prepareNormalized(batch);
  expect((await (await prepare()).import()).counts.created).toBe(1);
  const valid = { name: project.name, id: "77" };
  data["repositoryWitnessJson"] = JSON.stringify(valid);
  expect((await (await prepare()).import()).counts.unchanged).toBe(1);
  for (const witness of [
    { name: project.name },
    { ...valid, name: "another" },
    { ...valid, id: "99" },
    { ...valid, url: url + "-fork" },
  ]) {
    data["repositoryWitnessJson"] = JSON.stringify(witness);
    await expect(prepare()).rejects.toThrow(/alias|repository/);
  }
});

test("collects private GitHub and GitLab rows with an independently supplied repository", async () => {
  const native = "https://git.example.test/Org/Repo";
  const rowUrl = "https://git.example.test/org/repo.git";
  const findings = [
    { id: 1, rule_name: "example.rule", repository: { url: rowUrl } },
    { id: 2, rule_name: "example.rule", repository: { name: "repo" } },
  ];
  const scp = "git@git.example.test:Org/Repo";
  const capture = (
    sourceRepositories: SemgrepPlatformOptions["sourceRepositories"],
    rows = findings,
  ) => collect(scp, rows, { sourceRepositories });
  const ssh = "ssh://git@git.example.test/org/repo.git";
  const reference = { url: ssh, platform: "github" as const };
  const pending = capture([reference]);
  reference.url = "https://git.example.test/Org/Other";
  const report = await pending;
  expect(report.project.url).toBe(native);
  expect(JSON.parse(report.findings[0]!)).toEqual(findings[0]);
  expect(
    normalizeSemgrepFindings(
      report,
      { sourceRepositories: [{ url: rowUrl, platform: "github" }] },
      "local",
    ).findings,
  ).toHaveLength(2);
  await expect(capture([])).rejects.toThrow(/repository/);
  await expect(capture([reference])).rejects.toThrow(/repository/);
  const gitlabRows = [{ ...findings[0]!, repository: { url: scp } }];
  const url = "https::" + native;
  const gitlab = { url, platform: "gitlab" as const };
  const gitlabReport = await capture([gitlab], gitlabRows);
  expect(
    normalizeSemgrepFindings(
      gitlabReport,
      { sourceRepositories: [gitlab] },
      "local",
    ).findings,
  ).toHaveLength(1);
  for (const other of [
    url.toLowerCase(),
    url.replace("/Repo", "/Other"),
    url.replace("git.example", "other.example"),
  ]) {
    await expect(
      capture([{ ...gitlab, url: other }], gitlabRows),
    ).rejects.toThrow(/repository/);
  }
  await expect(
    capture([
      { url: ssh.replace("git.example", "other.example"), platform: "github" },
    ]),
  ).rejects.toThrow(/repository/);
});
