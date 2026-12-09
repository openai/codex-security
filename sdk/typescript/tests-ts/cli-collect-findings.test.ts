import { expect, mock, test } from "bun:test";
import {
  lstat,
  mkdir,
  rename,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, join } from "node:path";
import { main } from "../src/cli.js";
import { listLocalExternalImports } from "../src/external-findings-local.js";
import { dependencies } from "./cli-fixtures.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";
import { expectCliExit } from "./support/cli-expect.js";
import { createCliTest } from "./support/cli-run.js";
import {
  importedAdvisory,
  importedAlert,
} from "./support/github-import-fixtures.js";
import {
  continuumDetail,
  continuumIssueExport,
} from "./support/continuum-import-fixtures.js";
import { sonarCapture } from "./support/sonar-import-fixtures.js";
import {
  snykOptions,
  snykRestFixture,
  snykTransport,
} from "./support/snyk-rest-fixtures.js";

const remote = "https://github.com/example/project";
async function setup(url = remote) {
  const local = await localFindingsFixture({ remote: url });
  const cloudFetch = mock(async () => {
    throw new Error("unexpected Cloud request");
  });
  const environment = {
    ...local.environment,
    SNYK_TOKEN: "synthetic",
    SEMGREP_APP_TOKEN: "synthetic",
  };
  const collect = async (
    args: string[],
    overrides: Partial<Parameters<typeof main>[3]> = {},
    expected = 0,
  ) => {
    const cli = createCliTest(main);
    const status = await cli.runCli(
      ["findings", "collect", ...args, "--format", "json"],
      {
        ...dependencies({ currentDirectory: local.repository, environment }),
        cloudFetch,
        ...overrides,
      },
    );
    expect(status, cli.stderr.text() + cli.stdout.text()).toBe(expected);
    expect(cloudFetch).not.toHaveBeenCalled();
    return JSON.parse(cli.stdout.text() || "null");
  };
  const imports = () =>
    listLocalExternalImports({ repository: local.repository }, { environment });
  return { ...local, collect, imports };
}

test.each([
  ["github", "code scanning"],
  ["github-advisories", "security advisories"],
  ["snyk", "SNYK_TOKEN"],
  ["semgrep", "SEMGREP_APP_TOKEN"],
  ["continuum", "AWS CLI"],
  ["sonar", "Sonar CLI login"],
] as const)(
  "%s collection help explains setup and exposes only local destinations",
  async (provider, setupHint) => {
    const { stdout } = await expectCliExit(
      0,
      ["findings", "collect", provider, "--help"],
      dependencies(),
    );
    expect(stdout.replace(/\s+/gu, " ")).toContain(setupHint);
    expect(stdout).toMatch(/^ +--dry-run\b/mu);
    expect(stdout).toMatch(/^ +--yes\b/mu);
    expect(stdout).not.toMatch(/^ +--(?:to|import-id|remember-source)\b/mu);
    if (provider === "continuum")
      expect(stdout).toMatch(
        /--finding-id .*--source-repository-url https:\/\//u,
      );
  },
);

test("live GitHub collection previews, confirms and updates one local source without uploading", async () => {
  await using f = await setup();
  const flags = [
    "github",
    "example/project",
    "--github-alert",
    "12",
    "--source-key",
    "example/code-scanning",
  ];
  const input = { importGitHubAlerts: async () => [importedAlert()] };
  expect(await f.collect([...flags, "--dry-run"], input)).toMatchObject({
    dryRun: true,
    read: 1,
    source: { provider: "github", source_key: "example/code-scanning" },
  });
  expect(await f.collect(flags, input, 2)).toMatchObject({
    error: expect.stringContaining("confirmation"),
  });
  expect(await f.imports()).toHaveLength(0);
  const saved = await f.collect(
    [...flags, "--repository", f.repository, "--yes"],
    input,
  );
  expect(saved.counts.created).toBe(1);
  expect(await f.imports()).toMatchObject([
    { importId: saved.importId, count: 1 },
  ]);
  expect((await f.collect([...flags, "--yes"], input)).counts.unchanged).toBe(
    1,
  );
});

test("GitHub advisory and Continuum live selections use the local file readers", async () => {
  await using f = await setup();
  const flags = ["--dry-run"];
  expect(
    await f.collect(["github-advisories", "example/project", ...flags], {
      importGitHubAdvisories: async () => [importedAdvisory()],
    }),
  ).toMatchObject({ source: { provider: "github" }, read: 1 });
  expect(
    await f.collect(["continuum", "example", ...flags], {
      collectContinuumIssues: async () => {
        const capture = continuumIssueExport();
        return {
          ...capture,
          sourceRepositoryUrl: remote,
          issues: capture.issues.map(({ issue, findings }) => ({
            issue: { ...issue, artifacts: [] },
            findings,
          })),
        };
      },
    }),
  ).toMatchObject({ source: { provider: "continuum" }, read: 1 });
  expect(await f.imports()).toHaveLength(0);
});

test("single Continuum collection requires the repository URL before contacting AWS", async () => {
  await using f = await setup();
  const args = [
    "continuum",
    "example",
    "--finding-id",
    "one",
    "--source-root",
    f.repository,
    "--dry-run",
  ];
  const collectContinuumFinding = mock(async () => continuumDetail());
  const input = { collectContinuumFinding };
  const failure = await f.collect(args, input, 2);
  expect(collectContinuumFinding).not.toHaveBeenCalled();
  expect(failure.message).toContain("--source-repository-url");
  expect(
    await f.collect([...args, "--source-repository-url", remote], input),
  ).toMatchObject({ source: { provider: "continuum" }, read: 1 });
});

test.skipIf(process.platform === "win32")(
  "Continuum preview cannot run Git from a separate source checkout",
  async () => {
    await using f = await setup();
    await using source = await localFindingsFixture();
    const nested = join(source.repository, "src");
    await mkdir(nested, { recursive: true });
    const git = join(source.repository, "git");
    await writeFile(git, '#!/bin/sh\n: > "$0.launched"\nexit 1\n', {
      mode: 0o755,
    });
    const preview = await f.collect(
      [
        "continuum",
        "example",
        "--finding-id",
        "one",
        "--source-root",
        nested,
        "--source-repository-url",
        remote,
        "--dry-run",
      ],
      {
        collectContinuumFinding: async () => continuumDetail(),
        environment: {
          ...f.environment,
          PATH: [source.repository, process.env["PATH"]].join(delimiter),
        },
      },
    );
    expect(preview).toMatchObject({
      source: { provider: "continuum" },
      read: 1,
    });
    expect(await Bun.file(git + ".launched").exists()).toBe(false);
  },
);

test("Snyk and Semgrep fetch their own authenticated reports before local preview", async () => {
  await using f = await setup(snykOptions.sourceRepositoryUrl);
  const { sourceRepositoryUrl, organizationId, projectId } = snykOptions;
  const report = snykRestFixture();
  const api = snykTransport(
    { data: JSON.parse(report.projectJson) },
    new Response(report.pages[0]!.responseJson),
  );
  const flags = ["--dry-run"];
  expect(
    await f.collect(
      [
        "snyk",
        projectId,
        "--snyk-org",
        organizationId,
        "--source-repository-url",
        sourceRepositoryUrl,
        ...flags,
      ],
      {
        hostedScannerFetch: api.fetch,
      },
    ),
  ).toMatchObject({ source: { provider: "snyk" }, read: 1 });
  const ref = "refs/heads/main";
  const project = {
    name: "example/repository",
    id: 77,
    url: sourceRepositoryUrl,
  };
  const findings = [
    { id: 9, ref, rule_name: "example.rule", repository: { url: project.url } },
  ];
  expect(
    await f.collect(
      [
        "semgrep",
        project.name,
        "--deployment",
        "example",
        "--ref",
        ref,
        ...flags,
      ],
      {
        hostedScannerFetch: async (url) =>
          Response.json(
            url.pathname.endsWith("/findings") ? { findings } : { project },
          ),
      },
    ),
  ).toMatchObject({ source: { provider: "semgrep" }, read: 1 });
  expect(await f.imports()).toHaveLength(0);
});

test("Sonar collection preserves capture review and disallows Cloud destinations", async () => {
  await using f = await setup();
  const input = { collectSonarIssues: async () => sonarCapture(remote) };
  const preview = await f.collect(["sonar", "--dry-run"], input);
  expect(preview.local.read).toBe(1);
  const saved = await f.collect(["sonar", preview.capture, "--yes"], input);
  expect(saved.local.counts.created).toBe(1);
  await f.collect(["sonar", "--to", "cloud", "--yes"], input, 2);
  expect(await f.imports()).toHaveLength(1);
});

test("live collection handles an empty response and checks provider selectors before a call", async () => {
  await using f = await setup();
  const preview = await f.collect(["github", "example/project", "--dry-run"], {
    importGitHubAlerts: async () => [importedAlert()],
  });
  expect(preview.source).toMatchObject({
    provider: "github",
    source_key: "github.com/example/project/code-scanning",
  });
  const empty = await f.collect(["github", "example/project", "--yes"], {
    importGitHubAlerts: async () => [],
  });
  expect(empty).toMatchObject({ read: 0, imported: false });
  const fetch = mock(async () => continuumIssueExport());
  await f.collect(
    ["continuum", "example", "--finding-id", "one", "--yes"],
    { collectContinuumFinding: fetch },
    2,
  );
  expect(fetch).not.toHaveBeenCalled();
  expect(await f.imports()).toHaveLength(0);
});

test("a collector error remains the result and never reaches the workbench", async () => {
  await using f = await setup();
  const prepare = mock(async () => {
    throw new Error("Unexpected file import");
  });
  const failure = await f.collect(
    [
      "github",
      "example/project",
      "--full-output",
      "--yes",
      "--source-key",
      "example/source",
    ],
    {
      importGitHubAlerts: async () => {
        throw new Error("Synthetic collection error");
      },
      prepareLocalExternalImport: prepare,
    },
    2,
  );
  expect(failure).toMatchObject({
    ok: false,
    error: {
      code: "GITHUB_IMPORT_FAILED",
      message: "Synthetic collection error",
    },
  });
  expect(prepare).not.toHaveBeenCalled();
  expect(await f.imports()).toHaveLength(0);
});

test.skipIf(process.platform === "win32").each([
  ["github", "example/project", "gh", "portal/selected"],
  ["github-advisories", "example/project", "gh", "portal/../child/selected"],
  ["continuum", "example", "aws", "portal/selected"],
] as const)(
  "%s protects the external checkout and the repository containing its alias",
  async (provider, target, tool, selection) => {
    await using f = await setup();
    await using other = await localFindingsFixture();
    const caller = join(f.root, "caller");
    const tools = join(f.root, "tools");
    await mkdir(caller);
    await mkdir(tools);
    await mkdir(join(other.repository, "child"));
    await symlink(join(other.repository, "child"), join(caller, "portal"));
    await symlink(f.repository, join(other.repository, "child", "selected"));
    const directories = [f.repository, other.repository, tools];
    const script = '#!/bin/sh\n: > "$0.launched"\nexit 1\n';
    for (const directory of directories)
      await writeFile(join(directory, tool), script, { mode: 0o755 });
    await f.collect(
      [provider, target, "--repository", selection, "--dry-run"],
      {
        currentDirectory: () => caller,
        environment: { PATH: directories.join(delimiter) },
      },
      2,
    );
    const marker = tool + ".launched";
    expect(await Bun.file(join(f.repository, marker)).exists()).toBe(false);
    expect(await Bun.file(join(other.repository, marker)).exists()).toBe(false);
    expect(await Bun.file(join(tools, marker)).exists()).toBe(true);
  },
);

test("collection retains the selected checkout and protects the checkout containing its alias", async () => {
  await using f = await setup();
  await using other = await localFindingsFixture();
  const alias = join(other.repository, "selected");
  const state = join(other.repository, "state");
  await symlink(f.repository, alias, "junction");
  const args = ["github", "example/project", "--repository", alias, "--yes"];
  await f.collect(
    args,
    {
      importGitHubAlerts: async () => [importedAlert()],
      environment: { ...f.environment, CODEX_SECURITY_STATE_DIR: state },
    },
    2,
  );
  await expect(lstat(state)).rejects.toMatchObject({ code: "ENOENT" });
  const stored = await f.collect(args, {
    importGitHubAlerts: async () => {
      await unlink(alias);
      await symlink(other.repository, alias, "junction");
      return [importedAlert()];
    },
  });
  expect(stored).toMatchObject({
    repository: f.repository,
    counts: { created: 1 },
  });
});

test("collection refuses to store findings in a replacement checkout", async () => {
  await using f = await setup();
  await using other = await localFindingsFixture();
  const result = await f.collect(
    ["github", "example/project", "--yes"],
    {
      importGitHubAlerts: async () => {
        await rename(f.repository, join(f.root, "old"));
        await rename(other.repository, f.repository);
        return [importedAlert()];
      },
    },
    2,
  );
  expect(result.error).toContain("Repository path changed");
  expect(await f.imports()).toHaveLength(0);
});

test.skipIf(process.platform !== "linux")(
  "collection stops before launch when a directory link contains invalid UTF-8",
  async () => {
    await using f = await setup();
    const raw = Buffer.concat([Buffer.from(f.root + "/"), Buffer.from([0xff])]);
    const alias = join(f.root, "selected");
    await symlink(f.repository, raw);
    await symlink(raw, alias);
    const args = ["github", "example/project", "--repository", alias];
    const importGitHubAlerts = mock(async () => []);
    await f.collect(args, { importGitHubAlerts }, 2);
    expect(importGitHubAlerts).not.toHaveBeenCalled();
  },
);
