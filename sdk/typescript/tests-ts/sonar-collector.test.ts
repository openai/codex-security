import { sonarRepositoryForRemote } from "../src/external-findings-local.js";
import { expect, spyOn, test } from "bun:test";
import {
  appendFile,
  copyFile,
  mkdir,
  symlink,
  stat,
  writeFile,
} from "node:fs/promises";
import { delimiter, join } from "node:path";
import {
  collectSonarIssues,
  type SonarCollectionOptions,
} from "../src/sonar-collector.js";
import {
  normalizeSonarFindings,
  readSonarFindings,
} from "../src/sonar-findings.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";

const server = "https://sonarqube.us";
const organization = "example";
const project = "example:service";
const repositoryUrl = "https://example.invalid/team/service";
const auth = { status: "connected", org: organization, server };
const checkout = () =>
  localFindingsFixture({
    repositoryName: "sonar checkout",
    remote: "https://synthetic-user:example@example.invalid/team/service.git",
  });

const issue = (key: string) => ({
  project,
  key,
  component: project + ":source.ts",
  type: "VULNERABILITY",
  rule: "test:S1",
});
function page(key: string, index = 1, total = 1, pageSize = 1) {
  return {
    issues: [issue(key)],
    components: [{ key: project + ":source.ts", path: "source.ts" }],
    paging: { pageIndex: index, pageSize, total },
  };
}

function sonarSession(
  f: Awaited<ReturnType<typeof checkout>>,
  options: {
    pages?:
      | Record<string, unknown>[]
      | ((query: URLSearchParams) => Record<string, unknown>);
    bindings?: Record<string, unknown>[];
    navigationDenied?: boolean;
    connection?: () => typeof auth;
    navigation?: Record<string, unknown>;
    shownComponent?: Record<string, unknown> | Error;
    components?: Record<string, unknown>[];
    branches?: object[];
    componentsById?: Record<string, Record<string, unknown>[]>;
    analyses?:
      Record<string, unknown>[] | Error | (() => Record<string, unknown>[]);
  } = {},
) {
  const commands: string[][] = [];
  const urls: URL[] = [];
  const params = (pathname: string) =>
    urls
      .filter((url) => url.pathname === pathname)
      .map((url) => url.searchParams);
  const session = {
    commands,
    params,
    get queries() {
      return params("/api/issues/search");
    },
    collect(selection: Partial<SonarCollectionOptions> = {}) {
      return collectSonarIssues(
        { cwd: f.repository, environment: f.environment, ...selection },
        session.run,
      );
    },
    run: async (args: string[]): Promise<Record<string, unknown>> => {
      commands.push(args);
      if (args[0] === "auth") return options.connection?.() ?? auth;
      if (args[0] !== "api" || args[1] !== "get")
        throw new Error("Unexpected Sonar command: " + args);
      const url = new URL(args[2]!, server);
      urls.push(url);
      if (url.pathname === "/api/project_branches/list")
        return {
          branches: options.branches ?? [
            { name: "other", isMain: false },
            { name: "trunk", isMain: true },
          ],
        };
      if (url.pathname === "/api/navigation/component") {
        if (options.navigationDenied)
          throw new Error("Navigation requires a browser session");
        return {
          key: project,
          id: "p-1",
          organization,
          badgeToken: "synthetic badge metadata",
          ...options.navigation,
        };
      }
      if (url.pathname === "/api/components/show") {
        if (options.shownComponent instanceof Error)
          throw options.shownComponent;
        return {
          component: options.shownComponent ?? {
            key: project,
            organization,
            qualifier: "TRK",
          },
        };
      }
      if (url.pathname === "/dop-translation/project-bindings") {
        return { bindings: options.bindings ?? [{ projectId: "p-1" }] };
      }
      if (url.pathname === "/api/components/search_projects") {
        const id = url.searchParams.get("projectIds")!;
        return {
          components: options.componentsById?.[id] ??
            options.components ?? [{ key: project, id: "p-1", organization }],
        };
      }
      if (url.pathname === "/api/project_analyses/search") {
        if (options.analyses instanceof Error) throw options.analyses;
        if (typeof options.analyses === "function")
          return { analyses: options.analyses() };
        return { analyses: options.analyses ?? [] };
      }
      if (url.pathname !== "/api/issues/search")
        throw new Error("Unexpected Sonar endpoint " + url.pathname);
      if (typeof options.pages === "function")
        return options.pages(url.searchParams);
      return (options.pages ?? [page("A")])[
        Number(url.searchParams.get("p")) - 1
      ]!;
    },
  };
  return session;
}

test("uses the signed-in CLI and a verified checkout binding, retaining all security issue pages", async () => {
  const pages = [page("A", 1, 2), page("B", 2, 2)];
  await using f = await checkout();
  const session = sonarSession(f, {
    pages,
    analyses: [{ key: "analysis", relativePathFromScmRoot: "." }],
  });
  const branch = "release/space & plus+";
  const capture = await session.collect({ branch });
  expect(session.commands[0]).toEqual(["auth", "status", "--format", "json"]);
  expect(session.commands.flat().join(" ")).not.toContain("synthetic-user");
  expect(capture).toMatchObject({
    format: "sonar-issues/v1",
    server,
    organization,
    project,
    branch,
    repositoryUrl,
    projectBase: "",
    pages,
  });
  expect(JSON.stringify(capture)).not.toContain("synthetic");
  const params = (path: string) => Object.fromEntries(session.params(path)[0]!);
  expect(params("/dop-translation/project-bindings")).toEqual({
    url: repositoryUrl,
  });
  expect(params("/api/components/search_projects")).toEqual({
    projectIds: "p-1",
    organization,
  });
  expect(params("/api/project_analyses/search")).toEqual({
    project,
    branch,
    ps: "1",
  });
  expect(session.queries.map((q) => q.get("p"))).toEqual(["1", "2"]);
  for (const query of session.queries) {
    expect(Object.fromEntries(query)).toMatchObject({
      organization,
      componentKeys: project,
      branch,
      impactSoftwareQualities: "SECURITY",
      ps: "500",
      additionalFields: "rules",
      issueStatuses: "OPEN,CONFIRMED",
    });
  }
});

test("a PR handoff selects only the requested keys and rejects a mismatched PR", async () => {
  await using f = await checkout();
  const input = page("A", 1, 2);
  const session = sonarSession(f, {
    pages: [input, page("B", 2, 2)],
    analyses: [
      { key: "analysis", relativePathFromScmRoot: "packages/main-branch" },
    ],
  });
  const collect = () =>
    session.collect({ project, pullRequest: "35", issueKeys: ["A", "B"] });
  const capture = await collect();
  expect(capture.pullRequest).toBe("35");
  expect(capture.projectBase).toBeUndefined();
  expect(session.params("/api/project_analyses/search")).toBeEmpty();
  expect(
    Object.fromEntries(session.params("/api/navigation/component")[0]!),
  ).toEqual({ component: project, organization });
  for (const query of session.queries) {
    expect(query.get("issues")).toBe("A,B");
    expect(query.get("pullRequest")).toBe("35");
    expect(query.has("branch")).toBe(false);
    expect(query.has("issueStatuses")).toBe(false);
  }
  Object.assign(input.issues[0]!, { pullRequest: "13" });
  await expect(collect()).rejects.toThrow("pullRequest");
});

// Multibyte keys cross the encoded query limit without needing thousands of issues.
const largeSelection = Array.from(
  { length: 100 },
  (_, i) => "é".repeat(16) + i,
);

function exactIssuePage(
  query: URLSearchParams,
  keys = query.get("issues")!.split(","),
) {
  const index = Number(query.get("p"));
  const size = 50;
  return {
    paging: { pageIndex: index, pageSize: size, total: keys.length },
    issues: keys.slice((index - 1) * size, index * size).map(issue),
  };
}

test("a large exact selection retains each query's native pages for offline replay", async () => {
  await using f = await checkout();
  const session = sonarSession(f, { pages: exactIssuePage });
  const capture = await session.collect({
    project,
    branch: "main",
    issueKeys: largeSelection,
  });
  const firstPages = session.queries.filter((query) => query.get("p") === "1");
  expect(capture.queryPageCounts).toEqual([2, 1]);
  expect(
    firstPages.flatMap((query) => query.get("issues")!.split(",")),
  ).toEqual(largeSelection);
  expect(session.queries).toHaveLength(3);
  for (const query of session.queries)
    expect(`${server}/api/issues/search?${query}`.length).toBeLessThanOrEqual(
      8_000,
    );
  const path = join(f.repository, "selection.json");
  await writeFile(path, JSON.stringify(capture));
  const replay = await readSonarFindings(path, repositoryUrl, "local");
  expect(replay.findings.map((finding) => finding.source_finding_id)).toEqual(
    largeSelection,
  );
});

test("multiple exact-key queries reject missing, foreign, and duplicate keys in later responses", async () => {
  await using f = await checkout();
  for (const [defect, error] of [
    ["missing", /were not returned/],
    ["foreign", /outside the selected/],
    ["duplicate", /overlap/],
  ] as const) {
    const session = sonarSession(f, {
      pages: (query) => {
        const keys = query.get("issues")!.split(",");
        if (keys[0] !== largeSelection[0]) {
          if (defect === "missing") keys.shift();
          if (defect === "foreign") keys[0] = largeSelection[0]!;
          if (defect === "duplicate") keys[0] = keys[1]!;
        }
        return exactIssuePage(query, keys);
      },
    });
    await expect(
      session.collect({ project, branch: "main", issueKeys: largeSelection }),
    ).rejects.toThrow(error);
  }
});

test("SDK collection keeps the checkout and issue selection supplied when the call started", async () => {
  await using f = await checkout();
  const session = sonarSession(f);
  const options = {
    cwd: f.repository,
    project,
    branch: "trunk",
    issueKeys: ["A"],
    sourceRepositoryUrl: repositoryUrl,
    environment: { ...f.environment, PATH: process.env["PATH"] },
  };
  const collection = collectSonarIssues(options, session.run);
  options.cwd = join(f.repository, "absent");
  options.project = "another-project";
  options.branch = "another-branch";
  options.issueKeys[0] = "B";
  options.sourceRepositoryUrl += "-other";
  options.environment.PATH = "";
  const capture = await collection;
  expect(capture).toMatchObject({ project, branch: "trunk", repositoryUrl });
  expect(session.queries.map((query) => query.get("issues"))).toEqual(["A"]);
});

test("a supplied source repository must agree with checkout discovery and selected project metadata before issue search", async () => {
  await using f = await checkout();
  const sourceRepositoryUrl = repositoryUrl + "-other";
  const implicit = sonarSession(f);
  await expect(implicit.collect({ sourceRepositoryUrl })).rejects.toThrow(
    "--source-repository-url",
  );
  expect(implicit.commands).toEqual([]);
  const explicit = sonarSession(f, {
    navigation: { alm: { url: sourceRepositoryUrl } },
  });
  await expect(
    explicit.collect({ project, sourceRepositoryUrl: repositoryUrl }),
  ).rejects.toThrow("--source-repository-url");
  expect(explicit.queries).toEqual([]);
});

test("automatic discovery rejects a forged Git pointer but accepts a registered linked worktree", async () => {
  await using f = await checkout();
  const { root } = f;
  const forged = join(root, "forged");
  await mkdir(forged);
  await writeFile(
    join(forged, ".git"),
    `gitdir: ${join(f.repository, ".git")}\n`,
  );
  const session = sonarSession(f);
  await expect(session.collect({ cwd: forged })).rejects.toThrow(
    "--sonar-project",
  );
  expect(session.commands).toEqual([]);

  f.git(
    "-c",
    "user.name=Fixture",
    "-c",
    "user.email=fixture@example.invalid",
    "commit",
    "--quiet",
    "--allow-empty",
    "-m",
    "fixture",
  );
  const linked = join(root, "linked");
  f.git("worktree", "add", "--quiet", "--detach", linked);
  const capture = await session.collect({ cwd: linked });
  expect(session.params("/api/project_branches/list")[0]?.get("project")).toBe(
    project,
  );
  expect(capture).toMatchObject({ project, repositoryUrl, branch: "trunk" });
  expect(session.queries[0]!.get("branch")).toBe("trunk");
  await expect(
    sonarSession(f, { branches: [{ name: "trunk", isMain: false }] }).collect(),
  ).rejects.toThrow("--sonar-branch");
});

test.skipIf(process.platform === "win32")(
  "Sonar discovery distinguishes a UTF-8 replacement character from invalid Git URL bytes",
  async () => {
    await using f = await checkout();
    f.git("config", "--unset", "remote.origin.url");
    await appendFile(
      join(f.repository, ".git", "config"),
      Buffer.from(
        '\n[remote "origin"]\nurl = ' + repositoryUrl + "\xff\n",
        "latin1",
      ),
    );
    const invalid = sonarSession(f);
    await expect(invalid.collect()).rejects.toThrow("--sonar-project");
    expect(invalid.commands).toEqual([]);
    const valid = repositoryUrl + "\uFFFD";
    f.git("config", "remote.origin.url", valid);
    expect((await sonarSession(f).collect()).repositoryUrl).toBe(valid);
  },
);

test("automatic discovery uses only the rewritten primary fetch URL of origin", async () => {
  await using f = await checkout();
  f.git("config", `url.${repositoryUrl}.insteadOf`, "source:service");
  f.git("remote", "set-url", "origin", "source:service.git");
  f.git("remote", "set-url", "--add", "origin", repositoryUrl + "-mirror");
  const session = sonarSession(f);
  const capture = await session.collect();
  expect(capture).toMatchObject({ project, repositoryUrl });

  f.git(
    "config",
    "--replace-all",
    "remote.origin.url",
    "unsupported::service",
    "^source:",
  );
  await writeFile(
    join(f.repository, "sonar-project.properties"),
    "sonar.projectKey=unselected\n",
  );
  const rejected = sonarSession(f);
  await expect(rejected.collect()).rejects.toThrow("--sonar-project");
  expect(rejected.commands).toEqual([]);
});

test("token-only sessions find the explicit project among monorepo bindings or confirm Browse access", async () => {
  await using f = await checkout();
  const lookup: Record<string, Record<string, unknown>[]> = {
    "p-other": [{ key: "other" }],
    "p-1": [{ key: project }],
  };
  const session = sonarSession(f, {
    navigationDenied: true,
    bindings: [{ projectId: "p-other" }, { projectId: "p-1" }],
    componentsById: lookup,
  });
  expect((await session.collect({ project })).repositoryUrl).toBe(
    repositoryUrl,
  );
  expect(session.params("/api/components/show")).toBeEmpty();
  lookup["p-1"] = [];
  expect((await session.collect({ project })).repositoryUrl).toBeUndefined();
  expect(session.params("/api/components/show")[0]?.get("component")).toBe(
    project,
  );
  expect(session.queries.map((q) => q.get("componentKeys"))).toEqual([
    project,
    project,
  ]);
  const stale = sonarSession(f, { bindings: [{ projectId: "p-other" }] });
  expect((await stale.collect({ project })).repositoryUrl).toBeUndefined();
});

test("an empty search cannot validate an unbound project without Browse access in the active organization", async () => {
  await using f = await checkout();
  for (const shownComponent of [
    { key: "other", organization, qualifier: "TRK" },
    { key: project, organization: "other", qualifier: "TRK" },
    { key: project, organization, qualifier: "FIL" },
    new Error("Browse denied"),
  ]) {
    const session = sonarSession(f, {
      navigationDenied:
        shownComponent instanceof Error || shownComponent.qualifier !== "FIL",
      bindings: [],
      shownComponent,
    });
    await expect(
      session.collect({ project, sourceRepositoryUrl: repositoryUrl }),
    ).rejects.toThrow(/selected project|Browse denied/);
    expect(session.queries).toEqual([]);
  }
});

test("a confirmed project or organization mismatch stops before further lookups", async () => {
  await using f = await checkout();
  for (const navigation of [{ key: "foreign" }, { organization: "foreign" }]) {
    const session = sonarSession(f, { pages: [], navigation });
    await expect(session.collect({ project })).rejects.toThrow(
      "different project or organization",
    );
    expect(session.queries).toBeEmpty();
  }
});

test("rejects ambiguous selection before starting Sonar", async () => {
  await using f = await checkout();
  const session = sonarSession(f);
  for (const [input, reason] of [
    [{ issueKeys: [] }, "selection is empty"],
    [{ issueKeys: ["A,B"] }, "individual"],
    [{ project: "one,two" }, "one Sonar project"],
    [{ branch: "trunk", pullRequest: "14" }, "either a Sonar branch"],
  ] as const)
    await expect(session.collect(input)).rejects.toThrow(reason);
  expect(session.commands).toBeEmpty();
});

test("stops at the first incomplete or out-of-window page", async () => {
  await using f = await checkout();
  for (const [pages, error] of [
    [[page("A", 1, 10_001)], "--sonar-issue"],
    [[page("A", 1, 2), page("B", 2, 1)], "paging"],
    [[page("A", 1, 2), page("B", 2, 3)], "paging"],
    [[page("A", 2, 2)], "Incomplete pagination"],
    [[{ ...page("A"), paging: null }], "Sonar paging must be an object"],
    [[page("A", 1, 2, 0)], "Incomplete pagination"],
    [[page("A", 1, 3, 2)], "Incomplete pagination"],
    [[page("A", 1, 1.5)], "Incomplete pagination"],
    [[{ ...page("A", 1, 2), issues: [] }], "Incomplete pagination"],
  ] as const) {
    const session = sonarSession(f, { pages: [...pages] });
    await expect(session.collect({ project })).rejects.toThrow(error);
    expect(session.queries).toHaveLength(pages.length);
  }
});

test("asks for a project before fetching findings from an ambiguous or unverified checkout", async () => {
  await using f = await checkout();
  for (const options of [
    { bindings: [] },
    { bindings: [{ projectId: "p-1" }, { projectId: "p-2" }] },
    { bindings: [{ projectId: "p-1,p-2" }], components: [{ key: project }] },
    { components: [] },
    { components: [{ key: project }, { key: "unrelated" }] },
    { components: [{ key: project, organization: "unrelated" }] },
    { components: [{ key: project, id: "p-2" }] },
  ]) {
    const session = sonarSession(f, { ...options, pages: [] });
    await expect(session.collect()).rejects.toThrow("--sonar-project");
    expect(session.queries).toHaveLength(0);
    expect(session.params("/api/navigation/component")).toBeEmpty();
  }
});

test("disconnected sessions reject before resolving a Sonar project", async () => {
  await using f = await checkout();
  for (const login of [
    { ...auth, status: "token_missing" },
    { ...auth, org: "" },
    { ...auth, server: server + "/other" },
    { ...auth, server: "https://other.invalid" },
  ]) {
    const session = sonarSession(f, { connection: () => login });
    await expect(session.collect()).rejects.toThrow("sonar auth login");
    expect(session.commands).toHaveLength(1);
  }
  await expect(
    collectSonarIssues({
      cwd: f.repository,
      project,
      environment: { ...f.environment, PATH: "" },
    }),
  ).rejects.toThrow("Install the SonarQube CLI");
  const signal = AbortSignal.abort(new Error("cancel collection"));
  const session = sonarSession(f);
  await expect(session.collect({ signal })).rejects.toBe(signal.reason);
  expect(session.commands).toBeEmpty();
});

test("canonical Cloud endpoints are accepted and connection changes during issue search discard the capture", async () => {
  await using f = await checkout();
  for (const [initialServer, final] of [
    ["https://SONARCLOUD.IO:443", { ...auth, server: "https://sonarcloud.io" }],
    ["https://SONARQUBE.US:443/", auth],
    [server, { ...auth, org: "other" }],
    [server, { ...auth, server: "https://sonarcloud.io" }],
  ] as const) {
    let active: typeof auth = { ...auth, server: initialServer };
    const session = sonarSession(f, {
      connection: () => active,
      pages: () => {
        active = final;
        return page("A");
      },
    });
    const result = session.collect({ branch: "trunk" });
    if (initialServer === server)
      await expect(result).rejects.toThrow("connection changed");
    else expect((await result).server).toBe(final.server);
    expect(session.queries).toHaveLength(1);
  }
});

test("projects paths only from the selected branch's recorded analysis base", async () => {
  await using f = await checkout();
  const branch = "release/service";
  for (const [analyses, expected] of [
    [
      [{ key: "analysis", relativePathFromScmRoot: "packages/service" }],
      "packages/service",
    ],
    [[{ relativePathFromScmRoot: "packages/service" }], undefined],
    [[{ key: "analysis", relativePathFromScmRoot: "../outside" }], undefined],
    [new Error("Analysis metadata unavailable"), undefined],
  ] as Array<[Record<string, unknown>[] | Error, string | undefined]>) {
    const session = sonarSession(f, {
      analyses,
    });
    const capture = await session.collect({ branch });
    expect(capture.projectBase).toBe(expected);
    expect(capture.pages[0]).toEqual(page("A"));
  }
});

test("preserves native paths without projecting a changed analysis or base during pagination", async () => {
  await using f = await checkout();
  const first = { key: "first", relativePathFromScmRoot: "packages/one" };
  for (const next of [
    { ...first, key: "next" },
    { ...first, relativePathFromScmRoot: "packages/two" },
  ]) {
    let active = first;
    const session = sonarSession(f, {
      analyses: () => [active],
      pages: (query) => {
        active = next;
        const index = Number(query.get("p"));
        return page("issue-" + index, index, 2);
      },
    });
    const capture = await session.collect({ branch: "main" });
    expect(capture.projectBase).toBeUndefined();
    const result = normalizeSonarFindings(capture, repositoryUrl, "local");
    expect(result.findings.map((row) => row.evidence.locations)).toEqual([
      [],
      [],
    ]);
    expect(result.findings[1]?.evidence.source_data?.["components"]).toEqual([
      { key: project + ":source.ts", path: "source.ts" },
    ]);
  }
});

test("a fork with a matching upstream projects the selected project's stable analysis paths", async () => {
  await using f = await checkout();
  f.git("remote", "rename", "origin", "upstream");
  f.git("remote", "add", "origin", repositoryUrl + "-fork");
  const session = sonarSession(f, {
    navigation: { alm: { url: repositoryUrl } },
    analyses: [{ key: "stable", relativePathFromScmRoot: "packages/service" }],
  });
  const capture = await session.collect({ project, branch: "main" });
  const { findings } = normalizeSonarFindings(capture, repositoryUrl, "local");
  expect(findings[0]?.evidence.locations).toMatchObject([
    { path: "packages/service/source.ts" },
  ]);
  f.git("remote", "remove", "upstream");
  const unbound = await session.collect({ project, branch: "main" });
  expect(unbound.projectBase).toBeUndefined();
});

test.each([
  [
    "ssh://git@ssh.github.com:443/team/service.git",
    "https://github.com/team/service",
  ],
  ["git@GitHub.com:Team/Service.git", "https://github.com/Team/Service"],
  [
    "git+ssh://git@github.com/team/service.git",
    "https://github.com/team/service",
  ],
  [
    "ssh+git://git@gitlab.com:22/team/service.git",
    "https://gitlab.com/team/service",
  ],
  [
    "git+ssh://git@ssh.dev.azure.com:22/v3/Org/Project/Repo",
    "https://dev.azure.com/Org/Project/_git/Repo",
  ],
  [
    "git@SSH.dev.azure.com:v3/Org/Project/Repo",
    "https://dev.azure.com/Org/Project/_git/Repo",
  ],
  [
    "git@ssh.dev.azure.com:v3/Org/Project%20Name/Repo%20Name",
    "https://dev.azure.com/Org/Project%20Name/_git/Repo%20Name",
  ],
  [
    "ssh://git@ssh.dev.azure.com:22/v3/Org/Project/Repo",
    "https://dev.azure.com/Org/Project/_git/Repo",
  ],
])(
  "verifies the HTTPS repository binding for SSH origin %s",
  (origin, source) => expect(sonarRepositoryForRemote(origin!)).toBe(source!),
);

test("ambiguous Git transports cannot supply an automatic Sonar binding", () => {
  for (const origin of [
    "https://example.invalid/team/service.git?access_token=synthetic",
    "https://example.invalid/team/old/../service.git",
    "ssh://git@github.com/team/old/../service.git",
    "GIT+SSH://git@github.com/team/service.git",
    "HTTPS://github.com/team/service.git",
    "git+ssh://git@github.com:2222/team/service.git",
    "git+ssh://other@github.com/team/service.git",
    "git+ssh://git:synthetic@github.com/team/service.git",
    "git@github-work:team/service.git",
    "ssh://git@github.com/team/old/%2e%2e/service.git",
    "ssh://git@github.com%2f/team/service.git",
    "git@github.com:team/%73ervice.git",
    "ssh://git@ssh.dev.azure.com:2222/v3/Org/Project/Repo",
    "git@ssh.dev.azure.com:v3/Org/../Repo",
  ]) {
    expect(sonarRepositoryForRemote(origin)).toBeUndefined();
  }
});

test.skipIf(process.platform === "win32")(
  "Sonar installed under a non-repository home runs without following a child Git symlink into the checkout",
  async () => {
    await using f = await checkout();
    const { root } = f;
    const bin = join(root, ".local", "share", "sonarqube-cli", "bin");
    const aliases = join(root, "aliases");
    const marker = join(root, "executed");
    await Promise.all([mkdir(bin, { recursive: true }), mkdir(aliases)]);
    await writeFile(
      join(f.repository, "git"),
      '#!/bin/sh\ntouch "$SONAR_CHILD_MARKER"\n',
      { mode: 0o700 },
    );
    await symlink(join(f.repository, "git"), join(aliases, "git"));
    const issues = page("from-cli");
    await writeFile(
      join(bin, "sonar"),
      `#!/bin/sh
test "$PWD" = "$SONAR_BIN" || exit 1
git --version >/dev/null || exit 1
if [ "$SONAR_TOKEN" != "synthetic" ]; then
  printf '{"status":"token_expired"}'
  exit 2
fi
case "$1:$3" in
  auth:*) echo '${JSON.stringify(auth)}' ;;
  api:/dop-translation/project-bindings*) echo '{"bindings":[{"projectId":"p-1"}]}' ;;
  api:/api/components/search_projects*) echo '{"components":[{"id":"p-1","key":"${project}","organization":"${organization}"}]}' ;;
  api:/api/issues/search*) echo '${JSON.stringify(issues)}' ;;
  *) exit 1 ;;
esac
`,
      { mode: 0o700 },
    );
    const collect = (token: string) =>
      collectSonarIssues({
        cwd: f.repository,
        pullRequest: "35",
        environment: {
          ...f.environment,
          HOME: root,
          PATH: [aliases, bin, process.env["PATH"]].join(delimiter),
          SONAR_CHILD_MARKER: marker,
          SONAR_TOKEN: token,
          SONAR_BIN: bin,
        },
      });
    {
      using _current = spyOn(process, "cwd").mockReturnValue(root);
      expect((await collect("synthetic")).pages).toEqual([issues]);
      await expect(collect("expired")).rejects.toThrow(
        /token_expired.*sonar auth login/s,
      );
    }
    await expect(stat(marker)).rejects.toMatchObject({ code: "ENOENT" });
  },
);

test.each(["checkout", "metadata"])(
  "excludes Git in a separate caller %s from the SDK lookup",
  async (kind) => {
    await using f = await checkout();
    const { root } = f;
    const caller = join(root, "caller");
    const metadata = join(root, "caller.git");
    f.git("init", "--quiet", "--separate-git-dir", metadata, caller);
    const bin = join(kind === "checkout" ? caller : metadata, "bin");
    await mkdir(bin);
    if (process.platform === "win32")
      await copyFile(process.execPath, join(bin, "git.exe"));
    else
      await writeFile(join(bin, "git"), "#!/bin/sh\nexit 1\n", { mode: 0o700 });
    using _current = spyOn(process, "cwd").mockReturnValue(caller);
    const session = sonarSession(f);
    const capture = await collectSonarIssues(
      {
        cwd: f.repository,
        environment: {
          ...f.environment,
          PATH: [bin, process.env["PATH"]].join(delimiter),
        },
      },
      session.run,
    );
    expect(capture.repositoryUrl).toBe(repositoryUrl);
  },
);
