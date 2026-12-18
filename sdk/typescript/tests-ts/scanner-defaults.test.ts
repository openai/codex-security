import { expect, test } from "bun:test";
import { chmod, lstat, readdir, symlink, writeFile } from "node:fs/promises";
import { delimiter, join } from "node:path";
import { gzipSync } from "node:zlib";
import {
  resolveScannerDefaults,
  resolveScannerRepository,
} from "../src/scanner-defaults.js";
import { stableId } from "../src/scanner-import.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";
import { githubDependabotAlert } from "./support/github-dependabot-fixtures.js";
import { importedAlert } from "./support/github-import-fixtures.js";
import { semgrepSarif } from "./support/semgrep-import-fixtures.js";
import { sonarCapture } from "./support/sonar-import-fixtures.js";
import { snykRestFixture } from "./support/snyk-rest-fixtures.js";
import { trivyReport } from "./support/trivy-import-fixtures.js";
import { continuumIssueExport } from "./support/continuum-import-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const remote = "https://github.com/example/project";
type Input = Parameters<typeof resolveScannerDefaults>[0];
async function fixture(environment?: NodeJS.ProcessEnv) {
  const local = await localFindingsFixture({ remote, environment });
  const file = join(local.root, "findings.json");
  return {
    ...local,
    file,
    write: (report: unknown) => writeFile(file, JSON.stringify(report)),
    resolve: (provider: Input["provider"], options: Partial<Input> = {}) =>
      resolveScannerDefaults(
        {
          target: "local",
          file,
          checkout: local.repository,
          provider,
          ...options,
        },
        { environment: local.environment },
      ),
  };
}

test("an implicit Cloud destination requires one unambiguous checkout binding", async () => {
  await using f = await fixture();
  const select = () =>
    resolveScannerRepository(f.repository, undefined, f.environment);
  expect(await select()).toBe(remote);
  f.git("remote", "set-url", "origin", "git@github.com:example/project.git");
  expect(await select()).toBe(remote);
  f.git("remote", "add", "upstream", "https://github.com/example/other");
  await expect(select()).rejects.toThrow("--repository");
  f.git("remote", "remove", "upstream");
  f.git(
    "remote",
    "set-url",
    "--add",
    "origin",
    "https://github.com/example/other",
  );
  await expect(select()).rejects.toThrow("--repository");
  f.git("remote", "remove", "origin");
  await expect(select()).rejects.toThrow("--repository");
});

test.skipIf(process.platform === "win32")(
  "remembered sources use trusted Git through nested checkout aliases",
  async () => {
    await using owner = await localFindingsFixture();
    await using f = await fixture({
      ...process.env,
      PATH: [owner.repository, process.env["PATH"]].join(delimiter),
    });
    await f.write({});
    const options = { sourceKey: "approved", rememberSource: true };
    const saved = await f.resolve("wiz", options);
    await saved.remember!();
    const link = join(owner.repository, "selected");
    const checkout = join(f.root, "alias");
    await symlink(f.repository, link);
    await symlink(link, checkout);
    const launcher = join(owner.repository, "git");
    const script = '#!/bin/sh\n: > "$0.launched"\ncommand -p git "$@"\n';
    await writeFile(launcher, script, { mode: 0o755 });
    expect((await f.resolve("wiz", { checkout })).sourceKey).toBe(
      options.sourceKey,
    );
    expect(await Bun.file(launcher + ".launched").exists()).toBe(false);
  },
);

test("GitHub keys are stable across new exports and distinguish host, repository and family", async () => {
  await using f = await fixture();
  await writeFile(f.file, gzipSync(JSON.stringify([githubDependabotAlert(1)])));
  expect((await f.resolve("github")).sourceKey).toBe(
    "github.com/example/project/dependabot",
  );
  await f.write([githubDependabotAlert(4), githubDependabotAlert(23)]);
  expect((await f.resolve("github")).sourceKey).toBe(
    "github.com/example/project/dependabot",
  );
  await f.write([importedAlert()]);
  expect((await f.resolve("github")).sourceKey).toBe(
    "github.com/example/project/code-scanning",
  );
  await f.write([
    githubDependabotAlert(1),
    githubDependabotAlert(2, "example/other"),
  ]);
  await expect(f.resolve("github")).rejects.toThrow("only one GitHub host");
});

test("saved collector scopes use the same source on replay and change across project, product and ref", async () => {
  await using f = await fixture();
  const capture = sonarCapture(remote);
  await f.write(capture);
  expect((await f.resolve("sonar")).sourceKey).toBe(
    stableId("sonar", [
      capture.server,
      capture.organization,
      capture.project,
      capture.branch,
      null,
    ]),
  );
  // Native scope is available before the destination supplies its SCM references.
  const url = "https://git.example.test/Example/Project";
  const rest = snykRestFixture("open-source", { sourceRepositoryUrl: url });
  const project = JSON.parse(rest.projectJson);
  project.attributes.origin = "cli";
  project.relationships.target.data.attributes.url =
    "git@git.example.test:example/project.git";
  await f.write({ ...rest, projectJson: JSON.stringify(project) });
  const snyk = await f.resolve("snyk");
  await f.write(snykRestFixture("code"));
  expect((await f.resolve("snyk")).sourceKey).not.toBe(snyk.sourceKey);
  const semgrep = (ref: string) => ({
    format: "semgrep-platform-selection/v1",
    deployment: "demo",
    project: { id: "10", name: "Example/Project", url },
    ref,
    product: "sast",
    findings: [
      JSON.stringify({
        ref,
        repository: { url: url.toLowerCase() },
        rule: { name: "demo.rule" },
        id: 123,
      }),
    ],
  });
  await f.write(semgrep("refs/heads/main"));
  const key = (await f.resolve("semgrep")).sourceKey;
  expect(key).toBe(
    stableId("semgrep-platform", ["demo", "10", "refs/heads/main", "sast"]),
  );
  expect(
    (await f.resolve("semgrep", { sourceKey: "override" })).sourceKey,
  ).toBe("override");
  await f.write(semgrep("refs/heads/topic"));
  expect((await f.resolve("semgrep")).sourceKey).not.toBe(key);
  await f.write({ ...continuumIssueExport(), sourceRepositoryUrl: remote });
  expect((await f.resolve("continuum")).sourceKey).toStartWith("continuum:");
});

test("Trivy requires a corroborated repository scan or an explicit scan root", async () => {
  await using f = await fixture();
  const report = { ...trivyReport(), ArtifactName: remote };
  await f.write({ ...report, Results: [] });
  const key = (await f.resolve("trivy")).sourceKey;
  await f.write(report);
  expect((await f.resolve("trivy")).sourceKey).toBe(key);
  await f.write({ ...report, ArtifactType: "filesystem" });
  await expect(f.resolve("trivy")).rejects.toThrow("--trivy-scan-root");
  expect((await f.resolve("trivy", { trivyScanRoot: "." })).sourceKey).toBe(
    key,
  );
  expect(
    (await f.resolve("trivy", { trivyScanRoot: "api" })).sourceKey,
  ).not.toBe(key);
});

test("remembering is deferred, checkout and file scoped, and explicit flags always win", async () => {
  await using f = await fixture();
  await f.write({});
  const options = { sourceKey: "project/main", rememberSource: true };
  const prepared = await f.resolve("wiz", options);
  await expect(lstat(f.stateDirectory)).rejects.toMatchObject({
    code: "ENOENT",
  });
  await expect(f.resolve("wiz")).rejects.toThrow("--source-key");
  await prepared.remember!();
  expect((await f.resolve("wiz")).sourceKey).toBe(options.sourceKey);
  expect((await f.resolve("wiz", { sourceKey: "override" })).sourceKey).toBe(
    "override",
  );
  await expect(f.resolve("endor")).rejects.toThrow("--source-key");
  const other = join(f.root, "other.json");
  await writeFile(other, "{}");
  await expect(f.resolve("wiz", { file: other })).rejects.toThrow(
    "--source-key",
  );
  const branch = f.git("branch", "--show-current").trim();
  f.git("symbolic-ref", "HEAD", "refs/heads/other-branch");
  await expect(f.resolve("wiz")).rejects.toThrow("--source-key");
  f.git("symbolic-ref", "HEAD", "refs/heads/" + branch);
  expect((await f.resolve("wiz")).sourceKey).toBe(options.sourceKey);
  f.git("remote", "set-url", "origin", "https://github.com/example/other");
  await expect(f.resolve("wiz")).rejects.toThrow("--source-key");
});

test("a remembered choice cannot cross native account or project scopes at the same path", async () => {
  await using f = await fixture();
  await f.write([githubDependabotAlert(1)]);
  await (
    await f.resolve("github", { sourceKey: "chosen", rememberSource: true })
  ).remember!();
  await f.write([githubDependabotAlert(2)]);
  expect((await f.resolve("github")).sourceKey).toBe("chosen");
  await f.write([githubDependabotAlert(1, "example/other")]);
  expect((await f.resolve("github")).sourceKey).toBe(
    "github.com/example/other/dependabot",
  );
});

test("a Semgrep SARIF source URL requires matching provenance on every run and a verified checkout", async () => {
  await using f = await fixture();
  const input = semgrepSarif();
  const provenance = { repositoryUri: remote, branch: "refs/heads/main" };
  Object.assign(input.runs[0]!, { versionControlProvenance: [provenance] });
  await f.write(input);
  expect(await f.resolve("semgrep")).toMatchObject({
    sourceRepositoryUrl: remote,
    sourceKey: stableId("semgrep-sarif", [remote, provenance.branch]),
  });
  provenance.repositoryUri = "https://github.com/example/other";
  await f.write(input);
  await expect(f.resolve("semgrep")).rejects.toThrow("--source-repository-url");
  input.runs.push(semgrepSarif().runs[0]!);
  await f.write(input);
  await expect(f.resolve("semgrep")).rejects.toThrow("--source-key");
});

test("source mappings require explicit consent and protected user state", async () => {
  await using f = await fixture();
  await f.write({});
  await expect(f.resolve("wiz", { rememberSource: true })).rejects.toThrow(
    "--source-key",
  );
  const select = {
    target: "local" as const,
    file: f.file,
    checkout: f.repository,
    provider: "wiz" as const,
    sourceKey: "project",
    rememberSource: true,
  };
  await expect(
    resolveScannerDefaults(select, {
      environment: {
        ...f.environment,
        CODEX_SECURITY_STATE_DIR: join(f.repository, "state"),
      },
    }),
  ).rejects.toThrow(/protected scan root/);
  const cancelled = new AbortController();
  const prepared = await resolveScannerDefaults(select, {
    environment: f.environment,
    signal: cancelled.signal,
  });
  cancelled.abort();
  await expect(prepared.remember!()).rejects.toThrow();
  await expect(lstat(f.stateDirectory)).rejects.toMatchObject({
    code: "ENOENT",
  });

  if (process.platform === "win32") return;
  await using store = await scopedTemporaryDirectory("scanner-sources-");
  await symlink(store.path, f.stateDirectory);
  const { remember } = await f.resolve("wiz", select);
  await remember!();
  const state = join(f.stateDirectory, "scanner-sources");
  const [name] = await readdir(state);
  const file = join(state, name!);
  await chmod(file, 0o666);
  await expect(f.resolve("wiz")).rejects.toThrow(/untrusted/i);
  await chmod(file, 0o600);
  expect((await f.resolve("wiz")).sourceKey).toBe(select.sourceKey);
  for (const directory of [state, f.root]) {
    await chmod(directory, 0o777);
    await expect(f.resolve("wiz")).rejects.toThrow(/writable/i);
    await expect(remember!()).rejects.toThrow(/writable/i);
    await chmod(directory, 0o700);
  }
});
