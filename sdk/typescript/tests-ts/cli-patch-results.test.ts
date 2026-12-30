import { hash } from "node:crypto";
import {
  chmod,
  link,
  mkdir,
  readFile,
  realpath,
  symlink,
  rm,
  utimes,
  writeFile,
} from "node:fs/promises";
import { basename, delimiter, dirname, join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "bun:test";
import { exportEnvironment } from "../src/artifact-export.js";
import { ConfigurationError } from "../src/errors.js";
import { privateLaunchRoot } from "../src/launch-profile-files.js";
import { readOperationTelemetry } from "../src/operation-telemetry.js";
import { windowsPathKey } from "../src/scan-activity.js";
import {
  codexExecutableReadPaths,
  resolveCodexCommand,
  sameFile,
} from "../src/runtime.js";
import {
  main,
  nativeSkillRunner,
  runCodexSkillCommand,
  runRepositoryCommand,
} from "../src/cli.js";
import {
  dependencies,
  completePatch,
  capture,
  savedScan,
  resultWithFindings,
} from "./cli-fixtures.js";
import {
  git as gitIn,
  initGitFixture,
  trackLfsPointers,
} from "./git-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import { readJsonLines } from "./support/json.js";
import { proxyInvocation } from "./support/native-skill.js";
import { PatchScript } from "./support/multi-pass.js";
import { requestMetadata } from "./support/request-metadata.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
const proxy = fileURLToPath(
  new URL("./fixtures/skill-provider-auth.mjs", import.meta.url),
);
type FixtureOptions = NonNullable<Parameters<typeof dependencies>[0]>;

async function repositoryFixture(
  kind: "committed" | "unborn" | "directory" = "committed",
) {
  const temp = await scopedTemporaryDirectory("patch-results-");
  const directory = join(temp.path, "repository");
  const git = (...args: string[]) => gitIn(directory, ...args);
  const path = (name: string) => join(directory, name);
  const write = (name: string, contents = "fixed\n") =>
    writeFile(path(name), contents);
  const index = () =>
    readFile(path(".git/index")).catch((error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") return null;
      throw error;
    });
  try {
    await mkdir(directory);
    await write("app.ts", "original\n");
    if (kind !== "directory") {
      git("init", "--initial-branch=main");
      git("add", ".");
      if (kind === "committed") git("commit", "-qm", "fixture");
    }
  } catch (error) {
    await temp[Symbol.asyncDispose]();
    throw error;
  }
  async function patch(args: string[], options: FixtureOptions = {}) {
    const { stdout, stderr, runCli } = createCliTest(main);
    const status = await runCli(
      ["patch", ...args, "--json"],
      dependencies({
        currentDirectory: directory,
        environment: {
          ...exportEnvironment(),
          CODEX_HOME: join(temp.path, "home"),
          CODEX_SECURITY_STATE_DIR: join(temp.path, "state"),
          CODEX_API_KEY: "sk-proj-SYNTHETIC_KEY",
        },
        onRepositoryCommand: (command, args, repository, options) =>
          runRepositoryCommand(command, args, repository, {
            ...options,
            environment: {
              GIT_LITERAL_PATHSPECS: "1",
              ...options?.environment,
            },
          }),
        ...options,
      }),
    );
    return {
      status,
      result: JSON.parse(stdout.text()),
      stdout: stdout.text(),
      stderr: stderr.text(),
    };
  }
  async function expectChanges(
    files: string[] | number,
    apply: () => Promise<void>,
    cwd = directory,
  ) {
    const before = await index();
    const outcome = await patch(["issue"], {
      currentDirectory: cwd,
      onCodex: async () => {
        await apply();
        return 0;
      },
    });
    expect(await index()).toEqual(before);
    const count = typeof files === "number" ? files : files.length;
    expect(outcome.status, outcome.stderr).toBe(count ? 0 : 2);
    expect(outcome.result).toMatchObject({
      applied: count > 0,
      filesChanged: count,
    });
    if (Array.isArray(files)) expect(outcome.result.files).toEqual(files);
    if (!count) expect(outcome.result.error.code).toBe("NO_PATCH_APPLIED");
  }
  return { ...temp, directory, git, path, write, patch, expectChanges };
}

function patchBatch(directory: string, count = 2) {
  const result = resultWithFindings(
    Array.from({ length: count }, () => "high"),
  );
  for (const finding of result.findings.findings)
    finding.locations[0]!.path = "app.ts";
  return { result, onWorkbench: () => savedScan(result, "scan-1", directory) };
}

const userOrigin = { name: { type: "user" }, version: "fixture" };
const projectOrigin = { name: { type: "project" }, version: "fixture" };

function workspaceGrants(roots: string[]) {
  return {
    config: { sandbox_workspace_write: { writable_roots: roots } },
    origins: Object.fromEntries(
      roots.map((_, i) => [
        `sandbox_workspace_write.writable_roots.${i}`,
        userOrigin,
      ]),
    ),
  };
}

async function sandboxPatch(
  flags: string[],
  response?: unknown,
  policy?: Record<string, unknown> & { writableRoots?: string[] },
  configuration: Record<string, unknown> | undefined = policy?.writableRoots &&
    workspaceGrants(policy.writableRoots),
  inherited?: NodeJS.ProcessEnv,
) {
  await using fixture = await repositoryFixture();
  const outcome = await runSandboxPatch(fixture, flags, () => ({
    ...inherited,
    SYNTHETIC_PREFLIGHT_RESPONSE: JSON.stringify(response),
    SYNTHETIC_PATCH_POLICY: JSON.stringify(policy),
    SYNTHETIC_CONFIG_RESPONSE: JSON.stringify(configuration),
  }));
  const { events } = await readOperationTelemetry(fixture.path("../state"));
  expect(events.map((event) => event.mode)).toEqual(["standard", "standard"]);
  return outcome;
}

function gitEnvironment(overrides: Record<string, string>) {
  const previous = Object.keys(overrides).map(
    (key) => [key, process.env[key]] as const,
  );
  Object.assign(process.env, overrides);
  return {
    [Symbol.dispose]() {
      for (const [key, value] of previous) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    },
  };
}

async function runSandboxPatch(
  fixture: Awaited<ReturnType<typeof repositoryFixture>>,
  flags: string[],
  settings: (index: number) => NodeJS.ProcessEnv,
  afterTurn?: (index: number, file: string, directory: string) => Promise<void>,
  tools: string[] = [],
) {
  // Windows checks every hard link on Git's PATH, including DLLs. Keep
  // unrelated runner software out of the synthetic worker's host tool view.
  const hostPath =
    process.platform === "win32"
      ? dirname(Bun.which("git")!)
      : process.env["PATH"];
  const path = [...tools, hostPath].join(delimiter);
  using _env = gitEnvironment({ PATH: path });
  const log = fixture.path("../requests.jsonl");
  const batch = flags.includes("--scan");
  const invocation = proxyInvocation();
  let index = 0;
  const outcome = await fixture.patch(batch ? flags : ["issue", ...flags], {
    ...(batch ? patchBatch(fixture.directory) : {}),
    onCodex: async (args, output, environment) => {
      const file = index ? "second.ts" : "app.ts";
      const reply = capture();
      if (batch)
        completePatch({ ...output!, stdout: reply.stream }, { files: [file] });
      const status = await runCodexSkillCommand(
        [proxy, ...args],
        output,
        { command: process.execPath },
        {
          ...environment,
          SYNTHETIC_PROVIDER_LOG: log,
          SYNTHETIC_PATCH_FILE: fixture.path(file),
          SYNTHETIC_PATCH_RESULT: batch ? reply.text() : undefined,
          ...settings(index),
        },
        undefined,
        invocation,
      );
      if (status === 0) await afterTurn?.(index, file, fixture.directory);
      index++;
      return status;
    },
  });
  expect(process.env["PATH"]).toBe(path);
  const requests = await readJsonLines(log);
  return {
    ...outcome,
    requests,
    directory: fixture.directory,
    threads: requests.filter((request) => request.method === "thread/start")
      .length,
    source: await readFile(fixture.path("app.ts"), "utf8"),
    request: (method: string) =>
      requests.find((request) => request.method === method)?.params,
  };
}

async function checkedPatchTurn(
  { requests, directory }: Awaited<ReturnType<typeof runSandboxPatch>>,
  index = 0,
) {
  const params = (method: string) =>
    requests.filter((request) => request.method === method)[index].params;
  const policy = params("command/exec").sandboxPolicy;
  const turn = params("turn/start");
  expect(turn.sandboxPolicy).toBeUndefined();
  expect(turn.runtimeWorkspaceRoots).toEqual([
    ...new Set([directory, ...policy.writableRoots]),
  ]);
  expect(turn.permissions).toBeString();
  const profile = params("thread/start").config.permissions[turn.permissions];
  expect(profile).toMatchObject({
    filesystem: {
      ":root": "read",
      ":workspace_roots": "write",
      [await realpath(privateLaunchRoot())]: { ".": "deny" },
    },
    network: { enabled: policy.networkAccess === true },
  });
  expect(profile.filesystem).not.toHaveProperty(":tmpdir");
  if (process.platform !== "win32" && !policy.excludeSlashTmp)
    expect(profile.filesystem[":slash_tmp"]).toBe("write");
  else expect(profile.filesystem).not.toHaveProperty(":slash_tmp");
  return policy;
}

describe("patch outcomes", () => {
  function grantedPatch(roots: string[]) {
    return {
      SYNTHETIC_CONFIG_RESPONSE: JSON.stringify(workspaceGrants(roots)),
      SYNTHETIC_PATCH_POLICY: JSON.stringify({
        type: "workspaceWrite",
        excludeSlashTmp: true,
        writableRoots: roots,
      }),
    };
  }

  test.each(["direct", "saved"])(
    "retains the worker diagnostic and changed files on a failed %s patch",
    async (mode) => {
      await using fixture = await repositoryFixture();
      const detail = "Worker could not start.\nSign in again and retry.";
      const result = resultWithFindings(["high"]);
      result.findings.findings[0]!.locations[0]!.path = "app.ts";
      const outcome = await fixture.patch(
        mode === "saved" ? ["--scan", "scan-1"] : ["text:Example issue."],
        {
          result,
          onWorkbench: () => savedScan(result, "scan-1", fixture.directory),
          onCodex: async (_args, output) => {
            await fixture.write("app.ts");
            output?.onFailure?.(detail);
            return 1;
          },
        },
      );
      if (mode === "saved")
        expect(outcome.result.patches).toMatchObject([
          { status: "failed", reason: detail },
        ]);
      else expect(outcome.result.error.message).toBe(detail);
      expect(outcome.result.files).toContain("app.ts");
      expect(outcome.stderr.split("Sign in again and retry.")).toHaveLength(2);
    },
  );
  test("explicit external sandbox applies to the preflight and model turn and prints a warning", async () => {
    const result = await sandboxPatch(["--external-sandbox"]);
    expect(result.status, result.stderr).toBe(0);
    expect(result.result).toMatchObject({ applied: true, files: ["app.ts"] });
    const policy = { type: "externalSandbox", networkAccess: "enabled" };
    expect(result.request("thread/start").sandbox).toBe("workspace-write");
    expect(result.request("command/exec").sandboxPolicy).toEqual(policy);
    expect(result.request("turn/start").sandboxPolicy).toEqual(policy);
    expect(result.request("turn/start").permissions).toBeUndefined();
    expect(result.stderr).toContain(
      "WARNING: --external-sandbox disables Codex sandbox enforcement",
    );
  });

  test("rejects an enclosing checkout's launcher before reading npm metadata", async () => {
    await using fixture = await repositoryFixture();
    const component = fixture.path("component");
    await mkdir(component);
    const binary = fixture.path("node_modules");
    await mkdir(binary);
    const launcher = join(binary, "codex.exe");
    await writeFile(launcher, "synthetic native executable", { mode: 0o700 });
    await fixture.write(
      "package.json",
      JSON.stringify({
        name: "@openai/codex",
        bin: { codex: "node_modules/codex.exe" },
      }),
    );
    const alias = fixture.path("../outside");
    await symlink(binary, alias, "junction");
    const runner = nativeSkillRunner();
    const outcome = await fixture.patch(["issue"], {
      currentDirectory: component,
      onCodex: (args, output, env) =>
        runner(args, output, {
          ...env,
          CODEX_CLI_PATH: join(alias, "codex.exe"),
        }),
    });
    expect(outcome.status).toBe(2);
    expect(outcome.result.error.message).toContain("outside the checkout");
  });

  test
    .skipIf(process.platform === "win32")
    .each(["direct", "file", "directory"])(
    "stops a batch before a %s launcher can load worker-writable inputs",
    async (kind) => {
      await using fixture = await repositoryFixture();
      await mkdir(fixture.path("../install/bin"), { recursive: true });
      const script = fixture.path("../install/bin/codex");
      const alias = fixture.path("../dispatcher");
      const log = fixture.path("../launches");
      // A package marker cannot protect this launcher's checkout dependency.
      await writeFile(fixture.path("../install/codex-package.json"), "{}");
      await writeFile(
        script,
        '#!/bin/sh\ncat "$1" >> "$2"\nshift 2\nexec "$@"\n',
        { mode: 0o700 },
      );
      let executable = script;
      if (kind !== "direct") {
        await symlink(kind === "file" ? script : dirname(script), alias);
        executable = kind === "file" ? alias : join(alias, "codex");
      }
      const runner = nativeSkillRunner();
      const file = fixture.path("app.ts");
      const outcome = await fixture.patch(["--scan", "scan-1"], {
        ...patchBatch(fixture.directory),
        onCodex: (args, output, env) =>
          runner([file, log, process.execPath, proxy, ...args], output, {
            ...env,
            CODEX_CLI_PATH: executable,
            SYNTHETIC_PROVIDER_LOG: fixture.path("../requests.jsonl"),
            SYNTHETIC_PATCH_FILE: file,
          }),
      });
      await expect(readFile(log)).rejects.toMatchObject({ code: "ENOENT" });
      expect(await readFile(file, "utf8")).toBe("original\n");
      expect(outcome.status).toBe(2);
      expect(outcome.result.error.message).toContain("Unset CODEX_CLI_PATH");
    },
  );

  test("rejects an unknown native executable before starting a two-finding batch", async () => {
    await using fixture = await repositoryFixture();
    const runner = nativeSkillRunner();
    const outcome = await fixture.patch(["--scan", "scan-1"], {
      ...patchBatch(fixture.directory),
      onCodex: (args, output, env) =>
        runner(args, output, { ...env, CODEX_CLI_PATH: process.execPath }),
    });
    expect(outcome.status).toBe(2);
    expect(outcome.result).toMatchObject({
      applied: false,
      filesChanged: 0,
      files: [],
    });
    expect(outcome.result.error.message).toContain("Unset CODEX_CLI_PATH");
  });

  test.skipIf(process.platform !== "linux")(
    "does not confuse a raw-byte launcher with a literal replacement character",
    async () => {
      await using temp = await scopedTemporaryDirectory("patch-launcher-");
      const raw = Buffer.concat([
        Buffer.from(temp.path + "/"),
        Buffer.from([0xff]),
      ]);
      const valid = join(temp.path, "\ufffd");
      const alias = join(temp.path, "codex");
      await writeFile(raw, "selected");
      await writeFile(valid, "sibling");
      await symlink(raw, alias);
      await expect(codexExecutableReadPaths(alias)).rejects.toThrow("UTF-8");
      const grant = await sandboxPatch([], undefined, {
        type: "workspaceWrite",
        writableRoots: [alias],
      });
      expect(grant.result.error.message).toContain("UTF-8");
      expect(grant.request("turn/start")).toBeUndefined();
      expect(basename((await codexExecutableReadPaths(valid))[0])).toBe(
        "\ufffd",
      );
    },
  );

  test("passes only checked workspace roots to preflight and the patch turn", async () => {
    await using temp = await scopedTemporaryDirectory("patch-roots-");
    const extra = join(temp.path, "extra");
    const shell = join(temp.path, "shell");
    await mkdir(extra);
    await mkdir(shell);
    const windows = process.platform === "win32";
    const result = await sandboxPatch(
      [],
      undefined,
      { type: "workspaceWrite", networkAccess: true, writableRoots: [extra] },
      undefined,
      { [windows ? "TEMP" : "TMPDIR"]: shell },
    );
    expect(result.status, result.stderr).toBe(0);
    const policy = await checkedPatchTurn(result);
    expect(policy).toMatchObject({
      type: "workspaceWrite",
      networkAccess: true,
      excludeTmpdirEnvVar: true,
    });
    expect(policy.writableRoots).toEqual([extra]);
    if (!windows) {
      const slashTmp = await realpath("/tmp");
      expect(policy.writableRoots).not.toContain(slashTmp);
      expect(policy.excludeSlashTmp).toBe(extra.startsWith(slashTmp + sep));
    }
  });

  test.skipIf(process.platform === "win32")(
    "keeps shared /tmp implicit even with TMPDIR=/tmp",
    async () => {
      const result = await sandboxPatch(
        [],
        undefined,
        { type: "workspaceWrite" },
        undefined,
        { TMPDIR: "/tmp" },
      );
      const policy = await checkedPatchTurn(result);
      expect(policy.writableRoots).toEqual([]);
      expect(policy.excludeSlashTmp).toBe(
        result.directory.startsWith((await realpath("/tmp")) + sep),
      );
    },
  );

  test.each(["user", "project", null] as const)(
    "checks each configured workspace grant (second origin %p)",
    async (origin) => {
      await using temp = await scopedTemporaryDirectory("patch-origin-");
      const writableRoots = [
        join(temp.path, "first"),
        join(temp.path, "second"),
      ];
      for (const root of writableRoots) await mkdir(root);
      const configuration = workspaceGrants(writableRoots);
      const second = "sandbox_workspace_write.writable_roots.1";
      if (origin === "project") configuration.origins[second] = projectOrigin;
      if (!origin) delete configuration.origins[second];
      const result = await sandboxPatch(
        [],
        undefined,
        { type: "workspaceWrite", excludeSlashTmp: true, writableRoots },
        configuration,
      );
      if (origin === "user") {
        expect(result.status, result.stderr).toBe(0);
        expect((await checkedPatchTurn(result)).writableRoots).toEqual(
          writableRoots,
        );
      } else {
        expect(result.status, result.stderr).toBe(2);
        expect(result.threads).toBe(0);
        expect(result.request("command/exec")).toBeUndefined();
        expect(result.request("turn/start")).toBeUndefined();
        expect(result.source).toBe("original\n");
      }
    },
  );

  test.skipIf(process.platform === "win32")(
    "does not let a project enable shared temporary writes",
    async () => {
      const result = await sandboxPatch(
        [],
        undefined,
        { type: "workspaceWrite", excludeSlashTmp: false },
        {
          config: { sandbox_workspace_write: { exclude_slash_tmp: false } },
          origins: {
            "sandbox_workspace_write.exclude_slash_tmp": projectOrigin,
          },
        },
      );
      expect(result.status, result.stderr).toBe(2);
      expect(result.threads).toBe(0);
      expect(result.request("command/exec")).toBeUndefined();
      expect(result.request("turn/start")).toBeUndefined();
    },
  );

  test.each(process.platform === "win32" ? ["root"] : ["root", "/tmp"])(
    "declines a thread adding a %s grant after config/read",
    async (grant) => {
      await using temp = await scopedTemporaryDirectory("patch-policy-change-");
      const result = await sandboxPatch(
        [],
        undefined,
        {
          type: "workspaceWrite",
          excludeSlashTmp: grant !== "/tmp",
          writableRoots: grant === "root" ? [temp.path] : [],
        },
        {
          config: { sandbox_workspace_write: { exclude_slash_tmp: true } },
          origins: { "sandbox_workspace_write.exclude_slash_tmp": userOrigin },
        },
      );
      expect(result.status, result.stderr).toBe(2);
      expect(result.threads).toBe(1);
      expect(result.request("command/exec")).toBeUndefined();
      expect(result.request("turn/start")).toBeUndefined();
      expect(result.source).toBe("original\n");
    },
  );

  const unix = process.platform !== "win32";
  test.skipIf(unix).each(["ambient", "retained"])(
    "handles a hard-linked DLL rewrite on the %s Windows PATH",
    async (location) => {
      await using f = await repositoryFixture();
      const tools = f.path("../tools");
      const grant = f.path("../grant");
      await mkdir(tools);
      await mkdir(grant);
      const dll = join(tools, "synthetic.dll");
      const alias = join(grant, "alias");
      await writeFile(dll, "before");
      await link(dll, alias);
      const time = new Date("2020-01-01");
      await utimes(dll, time, time);
      using _env = gitEnvironment({
        PATH: [tools, process.env["PATH"]].join(delimiter),
      });
      const result = await runSandboxPatch(
        f,
        ["--scan", "scan-1"],
        () => grantedPatch([grant]),
        async (index) => {
          if (index !== 0) return;
          await writeFile(alias, "edited");
          await utimes(alias, time, time);
        },
        location === "retained" ? [tools] : [],
      );
      expect(await readFile(dll, "utf8")).toBe("edited");
      if (location === "ambient") {
        expect(result.status, result.stderr).toBe(0);
        expect(result.threads).toBe(2);
      } else {
        expect(result.status).not.toBe(0);
        expect(result.stderr).toContain("synthetic.dll (ctimeNs)");
        expect(result.threads).toBe(1);
      }
    },
  );
  // Windows treats the whole PATH directory as a helper directory.
  test.each(unix ? ["unlink", "excluded", "chmod"] : ["unlink"])(
    "checks hard-linked PATH entries between saved patch turns (%s)",
    async (change) => {
      await using f = await repositoryFixture();
      const tools = f.path("../tools");
      const grant = f.path("../grant");
      await mkdir(tools);
      await mkdir(grant);
      const file = join(tools, change === "unlink" ? "LICENSE" : "git-probe");
      const alias = join(grant, "alias");
      // A shebang into the grant excludes this helper from the host PATH.
      const excluded = change === "excluded";
      const text = excluded ? `#!${join(grant, "loader")}\n` : "example";
      await writeFile(file, text, { mode: excluded ? 0o755 : 0o644 });
      await link(file, alias);
      const result = await runSandboxPatch(
        f,
        ["--scan", "scan-1"],
        (index) => grantedPatch(index === 0 ? [grant] : []),
        async (index) => {
          if (index === 0)
            await (change === "chmod" ? chmod(alias, 0o755) : rm(alias));
        },
        [tools],
      );
      expect(await readFile(file, "utf8")).toBe(text);
      // Only POSIX can rule out execution by checking mode bits after unlink.
      if (!unix || change === "chmod") {
        expect(result.status).not.toBe(0);
        expect(result.stderr).toContain("Hard-linked host tool changed");
        if (!unix) expect(result.stderr).toContain(basename(file));
        expect(result.threads).toBe(1);
      } else {
        expect(result.status, result.stderr).toBe(0);
        expect(result.result.files).toEqual(["app.ts", "second.ts"]);
      }
    },
  );

  const gitProbe =
    '#!/bin/sh\nif command -v synthetic-helper >&2; then exit 1; fi\ncat "$1"\n';

  // Exercise helper lookup after every edit inside the host patch scope.
  async function probeGit(_index: number, file: string, directory: string) {
    expect(
      await runRepositoryCommand("git", ["patch-probe", file], directory),
    ).toBe("fixed");
  }

  async function checkGitShim(
    fixture: Awaited<ReturnType<typeof repositoryFixture>>,
    grant: string,
    shim = grant,
  ) {
    const result = await runSandboxPatch(
      fixture,
      [],
      () => ({ ...grantedPatch([grant]), SYNTHETIC_GIT_SHIM: shim }),
      probeGit,
    );
    expect(result.status, result.stderr).toBe(0);
    expect(result.result.files).toEqual(["app.ts"]);
    expect(await readFile(shim, "utf8")).toContain("exit 99");
    await expect(readFile(fixture.path("shim-ran"))).rejects.toMatchObject({
      code: "ENOENT",
    });
  }

  test.each(["direct", "saved"])(
    "keeps granted tools out of host Git and its helper PATH (%s)",
    async (mode) => {
      await using f = await repositoryFixture();
      const grant = f.path("../tools");
      const alias = f.path("../alias");
      const shim = join(grant, unix ? "git" : "git.exe");
      await mkdir(grant);
      await symlink(grant, alias, unix ? "dir" : "junction");
      const helpers = f.path("../helpers");
      await mkdir(helpers);
      if (unix) {
        // The PATH directory is safe, but this helper becomes executable
        // when the worker creates the missing link target.
        await symlink(shim, join(helpers, "synthetic-helper"));
        await writeFile(join(helpers, "git-patch-probe"), gitProbe, {
          mode: 0o755,
        });
      }
      const result = await runSandboxPatch(
        f,
        mode === "saved" ? ["--scan", "scan-1"] : [],
        (index) => ({
          ...grantedPatch(index === 0 ? [grant] : []),
          SYNTHETIC_GIT_SHIM: index === 0 ? shim : undefined,
        }),
        unix ? probeGit : undefined,
        [alias, helpers],
      );
      expect(result.status, result.stderr).toBe(0);
      expect(result.result.files).toEqual(
        mode === "saved" ? ["app.ts", "second.ts"] : ["app.ts"],
      );
      expect(await readFile(shim, "utf8")).toContain("exit 99");
      await expect(readFile(f.path("shim-ran"))).rejects.toMatchObject({
        code: "ENOENT",
      });
    },
  );

  test
    .skipIf(!unix)
    .each(
      process.platform === "linux"
        ? ["missing grant", "/proc/self/cwd"]
        : ["missing grant"],
    )(
    "excludes PATH helper links through %s before worker writes",
    async (route) => {
      await using f = await repositoryFixture();
      const grant = f.path("../grant");
      const shim = join(grant, "shim");
      const tools = f.path("../tools");
      await mkdir(tools);
      const link = join(tools, "synthetic-helper");
      if (route === "missing grant") {
        // Until the worker creates grant, the link hides the interpreter.
        await writeFile(f.path("../script"), `#!${shim}\n`, { mode: 0o755 });
        await symlink(grant + "/../script", link);
      } else {
        // Git runs in the checkout, while the CLI inventories links elsewhere.
        await mkdir(grant);
        await symlink("/proc/self/cwd/../grant/shim", link);
      }
      await writeFile(join(tools, "git-patch-probe"), gitProbe, {
        mode: 0o755,
      });
      using _env = gitEnvironment({
        PATH: [tools, process.env["PATH"]].join(delimiter),
      });
      await checkGitShim(f, grant, shim);
    },
  );

  async function expectRejectedExecPath(
    fixture: Awaited<ReturnType<typeof repositoryFixture>>,
    directory: string,
    grant: string,
  ) {
    using _env = gitEnvironment({ GIT_EXEC_PATH: directory });
    const result = await runSandboxPatch(fixture, [], () =>
      grantedPatch([grant]),
    );
    expect(result.status, result.stderr).toBe(2);
    expect(result.stderr).toContain("GIT_EXEC_PATH");
    expect(result.request("turn/start")).toBeUndefined();
  }

  function dataAlias(path: string) {
    const data = "/System/Volumes/Data";
    return path.startsWith(data + "/") ? path.slice(data.length) : data + path;
  }

  test
    .skipIf(unix && process.platform !== "darwin")
    .each(["existing", "missing"])(
    `rejects a ${unix ? "macOS exec path alias" : "Windows exec path junction"} with a file grant (%s)`,
    async (state) => {
      await using f = await repositoryFixture();
      const tools = f.path("../tools");
      await mkdir(tools);
      const grant = join(tools, "git-probe");
      if (state === "existing") await writeFile(grant, "");
      const alias = unix ? dataAlias(tools) : f.path("../alias");
      if (!unix) await symlink(tools, alias, "junction");
      expect(await sameFile(tools, alias), "Requires a live alias").toBe(true);
      await expectRejectedExecPath(f, alias, grant);
    },
  );

  for (const alias of ["hard link", "Data volume", "case"]) {
    const hardLink = alias === "hard link";
    test.skipIf(hardLink ? !unix : process.platform !== "darwin")(
      `excludes Git and helpers through a ${alias} alias`,
      async () => {
        await using f = await repositoryFixture();
        const grant = f.path("../Grant");
        const shim = hardLink ? grant : join(grant, "git");
        const tools = f.path("../tools");
        await mkdir(tools);
        const helper = join(tools, "synthetic-helper");
        const path = [tools, process.env["PATH"]];
        if (hardLink) {
          // Before grants are known this is a working Git. Overwriting the
          // grant in place leaves both external tool names unchanged.
          const git = Bun.which("git")!.replaceAll("'", "'\\''");
          await writeFile(grant, `#!/bin/sh\nexec '${git}' "$@"\n`, {
            mode: 0o755,
          });
          await link(grant, helper);
        } else {
          const target =
            alias === "case" ? f.path("../grant/git") : dataAlias(shim);
          await symlink(target, helper);
          await expect(readFile(helper)).rejects.toMatchObject({
            code: "ENOENT",
          });
          path.unshift(dirname(target));
        }
        // Git prepends this directory, so filtering PATH alone cannot help.
        await expectRejectedExecPath(f, tools, grant);
        if (hardLink) await link(grant, join(tools, "git"));
        await writeFile(join(tools, "git-patch-probe"), gitProbe, {
          mode: 0o755,
        });
        using _env = gitEnvironment({ PATH: path.join(delimiter) });
        await checkGitShim(f, grant, shim);
        // The unsafe helper must be live on the original PATH.
        expect(
          await sameFile(helper, shim),
          `Requires a live ${alias} alias`,
        ).toBe(true);
      },
    );
  }

  // Only the Git shim and interpreter cases need a POSIX script launcher.
  test.each([
    ...(unix ? ["Git", "interpreter"] : []),
    "PATH",
    "exec path",
    "unchanged",
  ])(
    "checks hard links into a directory grant after the turn (%s)",
    async (route) => {
      await using f = await repositoryFixture();
      const grant = f.path("../grant");
      const child = join(grant, "child");
      const tools = f.path("../tools");
      await mkdir(grant);
      await mkdir(tools);
      const helper = join(
        tools,
        route === "Git"
          ? "git"
          : unix
            ? "git-patch-probe"
            : "git-patch-probe.exe",
      );
      const git = Bun.which("git")!.replaceAll("'", "'\\''");
      await writeFile(
        child,
        route === "Git" ? `#!/bin/sh\nexec '${git}' "$@"\n` : gitProbe,
        { mode: 0o755 },
      );
      if (route === "interpreter") {
        const interpreter = f.path("../loader");
        await link(child, interpreter);
        await writeFile(helper, `#!${interpreter}\n`, { mode: 0o755 });
      } else await link(child, helper);
      using _env =
        route === "exec path"
          ? gitEnvironment({ GIT_EXEC_PATH: tools })
          : undefined;
      const result = await runSandboxPatch(
        f,
        [],
        () => ({
          ...grantedPatch([grant]),
          SYNTHETIC_GIT_SHIM: route === "unchanged" ? undefined : child,
          SYNTHETIC_EXIT_AFTER_PATCH: route === "PATH" ? "1" : undefined,
        }),
        unix && route === "unchanged" ? probeGit : undefined,
        route === "exec path" ? [] : [tools],
      );
      expect(result.source, result.stderr).toBe("fixed\n");
      if (route === "unchanged") {
        expect(result.status, result.stderr).toBe(0);
      } else {
        expect(await readFile(child, "utf8")).toContain("exit 99");
        expect(result.status).not.toBe(0);
        expect(result.stderr).toContain("Hard-linked host tool changed");
        if (!unix) expect(result.stderr).toContain(basename(helper));
        await expect(readFile(f.path("shim-ran"))).rejects.toMatchObject({
          code: "ENOENT",
        });
      }
    },
  );

  test.skipIf(!unix)(
    "rejects Git exec path traversal through a missing grant",
    async () => {
      await using f = await repositoryFixture();
      const grant = f.path("../missing");
      const helpers = f.path("../helpers");
      await mkdir(helpers);
      await symlink(join(grant, "shim"), join(helpers, "git-probe"));
      await expectRejectedExecPath(f, grant + "/../helpers", grant);
    },
  );

  test("checks Git's default helper directory even with a safe override", async () => {
    await using f = await repositoryFixture();
    using _clear = gitEnvironment({ GIT_EXEC_PATH: "" });
    const installed = await realpath(f.git("--exec-path").trim());
    const override = f.path("../helpers");
    await mkdir(override);
    // The synthetic policy names the installed directory, but writes nothing there.
    await expectRejectedExecPath(f, override, installed);
  });

  test
    .skipIf(!unix)
    .each(process.platform === "linux" ? ["ASCII", "raw bytes"] : ["ASCII"])(
    "checks literal helper links in an exec path with parent traversal (%s)",
    async (kind) => {
      await using f = await repositoryFixture();
      const grant = f.path("../grant");
      const helpers = f.path("../helpers");
      const alias = f.path("../alias");
      await mkdir(grant);
      await mkdir(join(helpers, "child"), { recursive: true });
      await symlink(join(helpers, "child"), alias);
      const helper = join(helpers, "git-probe");
      await symlink(
        join(grant, "missing"),
        kind === "ASCII"
          ? helper
          : Buffer.concat([Buffer.from(helper), Buffer.from([0xff])]),
      );

      await expectRejectedExecPath(f, alias + "/..", grant);
    },
  );

  test.skipIf(!unix)(
    "keeps a trusted Git exec path and excludes a granted missing helper on PATH",
    async () => {
      await using f = await repositoryFixture();
      const tools = f.path("../tools");
      const override = f.path("../exec");
      const grant = join(tools, "synthetic-helper");
      await mkdir(tools);
      await mkdir(override);
      await writeFile(join(tools, "trusted-neighbor"), gitProbe, {
        mode: 0o755,
      });
      await writeFile(
        join(override, "git-patch-probe"),
        '#!/bin/sh\nexec trusted-neighbor "$@"\n',
        { mode: 0o755 },
      );
      using _env = gitEnvironment({
        PATH: [tools, process.env["PATH"]].join(delimiter),
        GIT_EXEC_PATH: override,
      });
      await checkGitShim(f, grant);
    },
  );

  test.skipIf(!unix)(
    "requires Git outside the grants only for Git checkouts",
    async () => {
      const git = Bun.which("git")!;
      for (const kind of ["committed", "directory"] as const) {
        await using f = await repositoryFixture(kind);
        await using tools = await scopedTemporaryDirectory("patch-git-");
        const grant = tools.path;
        await symlink(git, join(grant, "git"));
        using _env = gitEnvironment({ PATH: grant });
        const result = await runSandboxPatch(f, [], () =>
          grantedPatch([grant]),
        );
        if (kind === "committed") {
          expect(result.status).toBe(2);
          expect(result.stderr).toContain("trusted PATH");
          expect(result.request("turn/start")).toBeUndefined();
        } else {
          expect(result.status, result.stderr).toBe(0);
          expect(result.result.files).toEqual(["app.ts"]);
        }
      }
    },
  );

  test.each([
    "expand",
    "narrow",
    "restore in thread",
    ...(unix ? ["enable /tmp"] : []),
  ])("checks patch grants across both findings (%s)", async (change) => {
    const sharedTmp = change === "enable /tmp";
    await using fixture = await repositoryFixture();
    const a = fixture.path("../a");
    const b = fixture.path("../b");
    await mkdir(a);
    await mkdir(b);
    const first = sharedTmp || change === "expand" ? [a] : [a, b];
    const second = change === "expand" ? [a, b] : [a];
    const outcome = await runSandboxPatch(
      fixture,
      ["--scan", "scan-1"],
      (index) => {
        const approved = index ? second : first;
        const excludeSlashTmp = !sharedTmp || index === 0;
        const configuration = workspaceGrants(approved);
        Object.assign(configuration.config.sandbox_workspace_write, {
          exclude_slash_tmp: excludeSlashTmp,
        });
        configuration.origins["sandbox_workspace_write.exclude_slash_tmp"] =
          userOrigin;
        return {
          SYNTHETIC_CONFIG_RESPONSE: JSON.stringify(configuration),
          SYNTHETIC_PATCH_POLICY: JSON.stringify({
            type: "workspaceWrite",
            excludeSlashTmp,
            writableRoots: change === "restore in thread" ? first : approved,
          }),
        };
      },
    );
    // A checkout under /tmp suppresses the implicit grant in both turns.
    const allowed =
      change === "narrow" ||
      (sharedTmp &&
        fixture.directory.startsWith((await realpath("/tmp")) + sep));
    expect(outcome.status, outcome.stderr).toBe(allowed ? 0 : 2);
    const grants = allowed ? [first, second] : [first];
    for (const method of ["command/exec", "turn/start"])
      expect(
        outcome.requests.filter((request) => request.method === method),
      ).toHaveLength(grants.length);
    for (const [index, roots] of grants.entries()) {
      const policy = await checkedPatchTurn(outcome, index);
      expect(policy.excludeSlashTmp).toBe(true);
      expect(policy.writableRoots).toEqual(roots);
    }
    expect(outcome.source).toBe("fixed\n");
  });

  test.each([
    "checkout",
    "extra",
    ...(unix ? ["linked config", "link traversal", "/tmp"] : []),
  ])("checks operator configuration before patching (%s)", async (source) => {
    await using fixture = await repositoryFixture();
    const extra = fixture.path("../extra");
    await mkdir(extra);
    const config = workspaceGrants([extra]);
    const layers: unknown[] = [];
    if (source === "linked config" || source === "link traversal") {
      const home = fixture.path("../home");
      await mkdir(home);
      const file = join(home, "operator.toml");
      await writeFile(file, "");
      // Both endpoints are protected, but the worker can replace the hop.
      const data = "/System/Volumes/Data" + extra;
      const hop = join(
        process.platform === "darwin" && (await sameFile(data, extra))
          ? data
          : extra,
        "hop",
      );
      if (source === "linked config") await symlink(file, hop);
      else await mkdir(hop);
      await symlink(
        source === "linked config" ? hop : hop + "/../../home/operator.toml",
        join(home, "config.toml"),
      );
    } else {
      const root =
        source === "checkout"
          ? fixture.directory
          : source === "extra"
            ? extra
            : await realpath("/tmp");
      const layer = {
        name: { type: "system", file: join(root, "operator.toml") },
        version: "fixture",
      };
      if (source === "extra")
        config.origins["sandbox_workspace_write.writable_roots.0"] = layer;
      else layers.push(layer);
    }
    const outcome = await runSandboxPatch(fixture, [], () => ({
      SYNTHETIC_CONFIG_RESPONSE: JSON.stringify({ ...config, layers }),
      SYNTHETIC_PATCH_POLICY: JSON.stringify({
        type: "workspaceWrite",
        excludeSlashTmp: source !== "/tmp",
        writableRoots: [extra],
      }),
    }));
    if (
      source === "/tmp" &&
      fixture.directory.startsWith((await realpath("/tmp")) + sep)
    ) {
      expect(outcome.status, outcome.stderr).toBe(0);
      expect((await checkedPatchTurn(outcome)).excludeSlashTmp).toBe(true);
      return;
    }
    expect(outcome.status, outcome.stderr).toBe(2);
    expect(outcome.request("command/exec")).toBeUndefined();
    expect(outcome.request("turn/start")).toBeUndefined();
    expect(outcome.source).toBe("original\n");
  });

  test("compares only Windows drives and UNC servers case-insensitively", () => {
    expect(windowsPathKey("D:\\Scratch")).toBe(windowsPathKey("d:/Scratch"));
    const share = windowsPathKey("\\\\SERVER\\Share\\Scratch");
    expect(share).toBe(windowsPathKey("//server/Share/Scratch"));
    expect(share).not.toBe(windowsPathKey("//server/share/Scratch"));
    expect(share).not.toBe(windowsPathKey("//server/Share/scratch"));
    expect(share).not.toBe(windowsPathKey("//other/Share/Scratch"));
  });

  test.skipIf(process.platform !== "win32")(
    "accepts a change in drive letter case between configuration and thread",
    async () => {
      await using temp = await scopedTemporaryDirectory("patch-drive-");
      const actual = join(temp.path, "scratch");
      await mkdir(actual);
      const lower = actual.replace(/^[A-Z]:/u, (drive) => drive.toLowerCase());
      const upper = actual.replace(/^[a-z]:/u, (drive) => drive.toUpperCase());
      if (lower === upper) return; // UNC paths have no drive letter.
      const result = await sandboxPatch(
        [],
        undefined,
        {
          type: "workspaceWrite",
          excludeSlashTmp: true,
          writableRoots: [upper],
        },
        workspaceGrants([lower]),
      );
      expect(result.status, result.stderr).toBe(0);
      expect((await checkedPatchTurn(result)).writableRoots).toEqual([actual]);
    },
  );

  test("accepts a differently cased direct path on case-insensitive volumes", async () => {
    await using temp = await scopedTemporaryDirectory("patch-case-");
    const actual = join(temp.path, "scratch");
    const requested = join(temp.path, "SCRATCH");
    await mkdir(actual);
    if (!(await sameFile(actual, requested))) return;
    const result = await sandboxPatch([], undefined, {
      type: "workspaceWrite",
      excludeSlashTmp: true,
      writableRoots: [requested],
    });
    expect((await checkedPatchTurn(result)).writableRoots).toContain(actual);
  });

  test.each(process.platform === "win32" ? [""] : ["", "/../scratch"])(
    "rejects a writable root through a directory link (%s)",
    async (suffix) => {
      await using temp = await scopedTemporaryDirectory("patch-traversal-");
      const child = join(temp.path, "actual", "child");
      const alias = join(temp.path, "alias");
      await mkdir(child, { recursive: true });
      await symlink(child, alias, "junction");
      const result = await sandboxPatch([], undefined, {
        type: "workspaceWrite",
        excludeSlashTmp: true,
        writableRoots: [alias + suffix],
      });
      expect(result.result.error.message).toContain("direct writable paths");
      expect(result.request("turn/start")).toBeUndefined();
    },
  );

  test("rejects nested workspace grants even through macOS firmlinks", async () => {
    await using temp = await scopedTemporaryDirectory("patch-nested-");
    const data = "/System/Volumes/Data" + temp.path;
    const parent =
      process.platform === "darwin" && (await sameFile(data, temp.path))
        ? data
        : temp.path;
    const result = await sandboxPatch([], undefined, {
      type: "workspaceWrite",
      writableRoots: [parent, join(temp.path, "missing")],
      excludeSlashTmp: true,
    });
    expect(result.result.error.message).toContain("separate writable roots");
    expect(result.request("turn/start")).toBeUndefined();
  });

  test("does not promote shared or project-selected temporary paths to workspace grants", async () => {
    const shared =
      process.platform === "win32" ? process.env["TEMP"] : "/var/tmp";
    const override = dirname(process.execPath);
    const result = await sandboxPatch(
      [],
      undefined,
      { type: "workspaceWrite", excludeSlashTmp: true },
      {
        config: {
          shell_environment_policy: {
            set: { TMPDIR: override, TEMP: override, TMP: override },
          },
        },
      },
      { TMPDIR: shared, TEMP: shared, TMP: shared },
    );
    expect(await checkedPatchTurn(result)).toMatchObject({
      excludeTmpdirEnvVar: true,
      excludeSlashTmp: true,
      writableRoots: [],
    });
  });

  test.each(["readOnly", "dangerFullAccess"])(
    "declines a %s native patch policy without overriding it",
    async (type) => {
      const result = await sandboxPatch([], undefined, { type });
      expect(result.status).not.toBe(0);
      expect(result.result.error.code).toBe("SANDBOX_UNAVAILABLE");
      expect(result.result.error.message).toContain("workspace-write sandbox");
      expect(result.request("command/exec")).toBeUndefined();
      expect(result.request("turn/start")).toBeUndefined();
      expect(result.source).toBe("original\n");
    },
  );

  test.each([":workspace", "restricted"])(
    "checks the active %s profile before applying a standard patch policy",
    async (profile) => {
      const custom = profile !== ":workspace";
      const outcome = await sandboxPatch(
        custom ? ["--scan", "scan-1"] : [],
        undefined,
        undefined,
        undefined,
        { SYNTHETIC_PATCH_PROFILE: profile },
      );
      expect(outcome.threads).toBe(1);
      if (custom) {
        expect(outcome.status).toBe(2);
        expect(outcome.result.error.message).toContain(
          "active permission profile",
        );
        expect(outcome.request("command/exec")).toBeUndefined();
        expect(outcome.request("turn/start")).toBeUndefined();
      } else expect(outcome.status).toBe(0);
    },
  );

  test.skipIf(process.platform === "win32")(
    "stops a batch if a writable root cannot be inspected",
    async () => {
      const outcome = await sandboxPatch(["--scan", "scan-1"], undefined, {
        type: "workspaceWrite",
        writableRoots: ["app.ts/scratch"],
      });
      expect(outcome.threads).toBe(1);
      expect(outcome.status).toBe(2);
      expect(outcome.result.filesChanged).toBe(0);
      expect(outcome.result.error.message).toContain("ENOTDIR");
      expect(outcome.request("turn/start")).toBeUndefined();
    },
  );

  test.each([
    [130, "app.ts"],
    [143, "app.ts"],
    [2, "app.ts"],
    [130, "other.ts"],
  ] as const)(
    "checks edits in the unfinished turn (status %i, file %s)",
    async (status, file) => {
      await using fixture = await repositoryFixture();
      let turn = 0;
      const outcome = await fixture.patch(["--scan", "scan-1"], {
        ...patchBatch(fixture.directory),
        onCodex: async (_args, output) => {
          if (++turn === 1) {
            await fixture.write("app.ts", "fixed\n");
            completePatch(output, { files: ["app.ts"] });
            return 0;
          }
          await fixture.write(file, "original\n");
          if (status === 2) throw new ConfigurationError("Worker stopped");
          return status;
        },
      });
      expect(outcome.status).toBe(status);
      if (status === 2)
        expect(outcome.result.error.message).toContain("Worker stopped");
      const [earlier] = outcome.result.patches;
      if (file === "app.ts") {
        expect(earlier.status).toBe("failed");
        expect(earlier).not.toHaveProperty("verification");
        expect(outcome.result.files).toEqual([]);
      } else {
        expect(earlier.status).toBe("verified");
        expect(earlier).toHaveProperty("verification");
        expect(outcome.result.files).toEqual(["app.ts", "other.ts"]);
      }
    },
  );

  test.each(["sandbox", "installation", "comparison"])(
    "preserves earlier edits and diagnostics after %s failure",
    async (failure) => {
      await using fixture = await repositoryFixture();
      let turns = 0;
      const outcome = await fixture.patch(["--scan", "scan-1"], {
        ...patchBatch(fixture.directory, 3),
        onCodex: async (args, output, environment) => {
          if (++turns < 3) {
            await fixture.write("app.ts", `edit ${turns}\n`);
            completePatch(output, { files: ["app.ts"] });
            return 0;
          }
          if (failure === "comparison") fixture.git("init", "-q", "nested");
          return runCodexSkillCommand(
            [proxy, ...args],
            output,
            { command: process.execPath },
            {
              ...environment,
              SYNTHETIC_PROVIDER_LOG: fixture.path("../requests.jsonl"),
              SYNTHETIC_CONFIG_RESPONSE:
                failure === "installation"
                  ? JSON.stringify(workspaceGrants([dirname(process.execPath)]))
                  : undefined,
              SYNTHETIC_PATCH_POLICY: JSON.stringify(
                failure === "installation"
                  ? {
                      type: "workspaceWrite",
                      writableRoots: [dirname(process.execPath)],
                    }
                  : { type: "readOnly" },
              ),
            },
            undefined,
            proxyInvocation(),
          );
        },
      });
      expect(outcome.status).toBe(2);
      expect(outcome.result.patches).toMatchObject([
        { status: "failed" },
        { status: failure === "comparison" ? "failed" : "verified" },
      ]);
      expect(outcome.result.patches[0]).not.toHaveProperty("verification");
      expect(outcome.result.error.code).toBe(
        failure === "installation" ? "PATCH_FAILED" : "SANDBOX_UNAVAILABLE",
      );
      expect(outcome.result.error.message).toContain(
        failure === "installation"
          ? "outside the checkout"
          : "workspace-write sandbox",
      );
      if (failure === "comparison") {
        expect(outcome.result.error.message).toContain("nested");
        expect(outcome.result).not.toHaveProperty("filesChanged");
      } else {
        expect(outcome.result).toMatchObject({
          applied: true,
          files: ["app.ts"],
          filesChanged: 1,
        });
        expect(outcome.result.error.message).toContain("1 file changed.");
      }
      expect(outcome.stderr).not.toContain("0 files changed.");
    },
  );

  test.each([false, true])(
    "stops at the first unsafe patch policy (batch: %p)",
    async (batch) => {
      const result = await sandboxPatch(
        batch ? ["--scan", "scan-1"] : [],
        undefined,
        {
          type: "workspaceWrite",
          writableRoots: [join(dirname(process.execPath), "resources")],
        },
      );
      expect(result.threads).toBe(1);
      expect(result.status).toBe(2);
      if (batch)
        expect(result.result).toMatchObject({
          applied: false,
          filesChanged: 0,
          files: [],
        });
      expect(result.result.error.code).not.toBe("SANDBOX_UNAVAILABLE");
      expect(result.result.error.message).toContain("outside the checkout");
      expect(result.request("turn/start")).toBeUndefined();
      expect(result.source).toBe("original\n");
    },
  );

  test("pins the bundled executable across changes to the configured path", async () => {
    await using fixture = await repositoryFixture();
    const runner = nativeSkillRunner();
    const bundled = resolveCodexCommand({}).command;
    const data = "/System/Volumes/Data" + bundled;
    const selected =
      process.platform === "darwin" && (await sameFile(data, bundled))
        ? data
        : bundled;
    for (const command of [selected, process.execPath]) {
      const outcome = await fixture.patch(["issue"], {
        onCodex: (args, output, env) =>
          runner(args, output, {
            ...env,
            CODEX_CLI_PATH: command,
            // Stop after command selection without starting a worker.
            CODEX_HOME: fixture.directory,
          }),
      });
      expect(outcome.result.error.message).toContain("Keep CODEX_HOME");
    }
  });

  const diagnostic =
    "sandbox: unshare: Permission denied /synthetic/repository sk-proj-SYNTHETIC_SECRET";
  test.each([
    ["rpc", { error: { code: -32603, message: diagnostic } }],
    [
      "stderr",
      { result: { exitCode: 1, stderr: diagnostic, stdout: "less relevant" } },
    ],
    ["stdout", { result: { exitCode: 1, stdout: diagnostic } }],
    ["empty", { result: { exitCode: 1 } }],
  ] as const)(
    "reports %s sandbox failure without attempting the model turn",
    async (kind, response) => {
      const result = await sandboxPatch(["--full-output"], response);
      expect(result.status).toBe(2);
      expect(result.result).toMatchObject({
        ok: false,
        error: { code: "SANDBOX_UNAVAILABLE" },
      });
      if (kind !== "empty")
        expect(result.stdout + result.stderr).toContain(diagnostic);
      expect(result.stderr).toContain("No patch was applied; 0 files changed.");
      expect(result.request("command/exec").sandboxPolicy.type).toBe(
        "workspaceWrite",
      );
      expect(result.request("turn/start")).toBeUndefined();
      expect(result.source).toBe("original\n");
    },
  );

  test.each([
    ["standard", 0],
    ["multi-pass", 0],
    ["standard", 2], // No edit.
  ] as const)(
    "%s preserves local work and reports the applied diff (exit %i)",
    async (mode, status) => {
      await using f = await repositoryFixture();
      f.git("config", "core.autocrlf", "false");
      const edited = mode === "standard" ? "app.ts" : "unrelated.ts";
      await f.write(edited, "staged");
      f.git("add", edited);
      await f.write(edited, "unstaged");
      await f.write("local.txt", "untracked");
      const index = await readFile(f.path(".git/index"));
      const objects = f.git("count-objects", "-v");
      const script = new PatchScript("app.ts");
      const applied = status === 0;
      const args = ["issue", "--mode", mode];
      if (mode === "multi-pass") {
        args.push("--candidates", "1", "--max-rounds", "1");
        script.scores = [0];
      }
      const outcome = await f.patch(args, {
        onCodex: async (childArgs, output) => {
          expect(requestMetadata(childArgs)).toMatchObject({
            codex_security_command: "patch",
            codex_security_patch_mode: mode,
          });
          const { directory, patchSchema } = output!.appServer!;
          if (mode === "standard") {
            expect(await readFile(join(directory, "app.ts"), "utf8")).toBe(
              "unstaged",
            );
            expect(await readFile(join(directory, "local.txt"), "utf8")).toBe(
              "untracked",
            );
          } else if (patchSchema!["title"] === "SolverReport") {
            expect(await readFile(join(directory, "app.ts"), "utf8")).toBe(
              "original\n",
            );
            for (const name of [edited, "local.txt"])
              await expect(
                readFile(join(directory, name)),
              ).rejects.toMatchObject({
                code: "ENOENT",
              });
          }
          if (mode === "multi-pass") return script.reply(output!);
          if (applied) await script.apply(directory);
          return 0;
        },
      });
      expect(outcome.status, outcome.stderr).toBe(status);
      expect(outcome.result).toMatchObject({
        applied,
        filesChanged: applied ? 1 : 0,
        files: applied ? ["app.ts"] : [],
      });
      if (!applied) expect(outcome.result.error.code).toBe("NO_PATCH_APPLIED");
      expect(await readFile(f.path("app.ts"), "utf8")).toBe(
        applied ? "fix 1\n" : mode === "standard" ? "unstaged" : "original\n",
      );
      if (mode === "multi-pass")
        expect(await readFile(f.path(edited), "utf8")).toBe("unstaged");
      expect(await readFile(f.path("local.txt"), "utf8")).toBe("untracked");
      expect(await readFile(f.path(".git/index"))).toEqual(index);
      expect(f.git("count-objects", "-v")).toBe(objects);
    },
  );

  test("standard snapshots skip local hooks and recognize hydrated LFS assets", async () => {
    await using f = await repositoryFixture();
    const data = trackLfsPointers(f.directory);
    await writeFile(f.path("asset.bin"), data);
    f.git("config", "core.fsmonitor", "echo ran > .git/callback && false");
    await mkdir(f.path(".git/hooks"), { recursive: true });
    await writeFile(
      f.path(".git/hooks/post-index-change"),
      "#!/bin/sh\necho ran > .git/callback\n",
      { mode: 0o755 },
    );
    await f.expectChanges(["app.ts"], () => f.write("app.ts"));
    await expect(readFile(f.path(".git/callback"))).rejects.toMatchObject({
      code: "ENOENT",
    });
    expect(await readFile(f.path("asset.bin"))).toEqual(data);
  });

  test.each(["hydrated", "pointer", "raw"])(
    "publication preserves unchanged LFS extensions and stops before committing new LFS content (%s)",
    async (kind) => {
      await using f = await repositoryFixture();
      const content = "original";
      const pointer = [
        "version https://git-lfs.github.com/spec/v1",
        `ext-0-transform sha256:${hash("sha256", content)}`,
        `oid sha256:${hash("sha256", content.toUpperCase())}`,
        `size ${content.length}\n`,
      ].join("\n");
      await f.write("extended.bin", pointer);
      const readable = pointer.replace("size ", "\nsize +") + "\n";
      await f.write("readable.bin", readable);
      trackLfsPointers(f.directory);
      await f.write("extended.bin", content);
      f.git(
        "remote",
        "add",
        "origin",
        "https://github.com/example/fixture.git",
      );
      const head = f.git("rev-parse", "HEAD");
      const index = await readFile(f.path(".git/index"));
      const changed = kind === "pointer" ? readable : "changed";
      const saved = kind === "raw";
      if (saved)
        await f.write(
          ".gitattributes",
          "*.bin filter=lfs -text\nasset.bin -filter\n",
        );
      const args = saved ? ["--scan", "scan-1"] : ["issue"];
      const outcome = await f.patch([...args, "--create-pr"], {
        ...(saved ? patchBatch(f.directory, 1) : {}),
        onCodex: async (_args, output) => {
          if (output?.command === "verify-fix") {
            output.stdout.write(
              JSON.stringify({
                results: [
                  {
                    id: "occ_1",
                    status: "fixed",
                    evidence: "Checked selected tree.",
                  },
                ],
              }),
            );
            return 0;
          }
          // A local override need not match the attributes in the published tree.
          if (saved) {
            completePatch(output, { files: ["asset.bin"] });
          } else if (kind === "pointer") {
            await mkdir(f.path(".git/info"), { recursive: true });
            await f.write(".git/info/attributes", "asset.bin -filter\n");
          }
          await f.write("asset.bin", changed);
          return 0;
        },
        onRepositoryCommand: (command, args, repository, options) => {
          if (command !== "git" || args[0] === "push")
            throw new Error("Unexpected publication");
          return runRepositoryCommand(command, args, repository, options);
        },
      });
      expect(outcome.status).toBe(2);
      expect(outcome.result.error.message).toContain("Git LFS");
      expect(outcome.result.files).toEqual(["asset.bin"]);
      expect(f.git("branch", "--show-current")).toBe("main");
      expect(f.git("rev-parse", "HEAD")).toBe(head);
      expect(await readFile(f.path(".git/index"))).toEqual(index);
      expect(await readFile(f.path("asset.bin"), "utf8")).toBe(changed);
      expect(await readFile(f.path("extended.bin"), "utf8")).toBe(content);
    },
  );

  test("local commits skip hooks while an explicit push keeps its authenticated hook", async () => {
    await using f = await repositoryFixture();
    const remote = join(dirname(f.directory), "remote.git");
    f.git("init", "--quiet", "--bare", remote);
    f.git("config", "user.name", "Fixture");
    f.git("config", "user.email", "fixture@example.com");
    f.git("config", "core.hooksPath", ".git/hooks");
    const callback = f.path(".git/configured-hook");
    f.git("config", "hook.Check.command", "printf ok > .git/configured-hook");
    for (const event of ["pre-commit", "reference-transaction", "pre-push"])
      f.git("config", "--add", "hook.Check.event", event);
    // Older Git versions ignore named hooks. Compare push with a native run.
    await writeFile(callback, "");
    f.git("update-ref", "refs/heads/control", "HEAD");
    const nativeResult = await readFile(callback, "utf8");
    await writeFile(callback, "");
    await mkdir(f.path(".git/hooks"), { recursive: true });
    await writeFile(f.path(".git/hooks/pre-commit"), "#!/bin/sh\nexit 1\n", {
      mode: 0o755,
    });
    await writeFile(
      f.path(".git/hooks/pre-push"),
      '#!/bin/sh\ntest "$GH_TOKEN" = fixture && printf ok > .git/push-hook\n',
      { mode: 0o755 },
    );
    await runRepositoryCommand(
      "git",
      ["commit", "--allow-empty", "-m", "fixture"],
      f.directory,
    );
    await runRepositoryCommand(
      "git",
      ["update-ref", "refs/heads/control", "HEAD"],
      f.directory,
    );
    expect(await readFile(callback, "utf8")).toBe("");
    await runRepositoryCommand(
      "git",
      ["push", remote, "HEAD:refs/heads/patch"],
      f.directory,
      {
        environment: { GH_TOKEN: "fixture" },
      },
    );
    expect(await readFile(f.path(".git/push-hook"), "utf8")).toBe("ok");
    expect(await readFile(callback, "utf8")).toBe(nativeResult);
  });

  test("standard snapshots recheck filter configuration after patching", async () => {
    await using f = await repositoryFixture();
    const index = await readFile(f.path(".git/index"));
    const outcome = await f.patch(["issue"], {
      onCodex: async () => {
        f.git(
          "config",
          "filter.fixture.clean",
          "echo ran > .git/callback && cat",
        );
        await f.write(".gitattributes", "app.ts filter=fixture\n");
        await f.write("app.ts");
        return 0;
      },
    });
    expect(outcome.status).not.toBe(0);
    expect(outcome.result.error.message).toContain("filter");
    await expect(readFile(f.path(".git/callback"))).rejects.toMatchObject({
      code: "ENOENT",
    });
    expect(await readFile(f.path(".git/index"))).toEqual(index);
    expect(await readFile(f.path("app.ts"), "utf8")).toBe("fixed\n");
  });

  test("local patch snapshots leave untracked contents out of the Git object store", async () => {
    await using f = await repositoryFixture();
    await mkdir(f.path("nested"));
    await f.write("local.txt", "untracked local work");
    const local = f.git("hash-object", "local.txt");
    await f.expectChanges([], async () => {}, f.path("nested"));
    expect(() => f.git("cat-file", "-e", local)).toThrow();
    await f.expectChanges(["app.ts"], () => f.write("app.ts"));
    const updated = f.git("hash-object", "app.ts");
    expect(() => f.git("cat-file", "-e", updated)).toThrow();
  });

  test("standard snapshots refresh gitlinks without running submodule filters", async () => {
    await using f = await repositoryFixture();
    await mkdir(f.path("nested"));
    f.git(
      "-c",
      "protocol.file.allow=always",
      "submodule",
      "add",
      "--",
      f.directory,
      "dependency",
    );
    const child = f.path("dependency");
    await writeFile(join(child, ".gitattributes"), "app.ts filter=fixture\n");
    gitIn(child, "add", ".gitattributes");
    gitIn(child, "commit", "-qm", "Track filter attributes");
    f.git("add", "dependency");
    f.git("commit", "-qm", "Track submodule");
    const before = gitIn(child, "rev-parse", "HEAD");
    gitIn(child, "commit", "--allow-empty", "-qm", "Advance submodule");
    const after = gitIn(child, "rev-parse", "HEAD");
    gitIn(child, "update-ref", "HEAD", before, after);
    gitIn(
      child,
      "config",
      "filter.fixture.clean",
      "echo ran > ../.git/callback && cat",
    );
    await writeFile(join(child, "app.ts"), "changed!\n");
    await utimes(join(child, "app.ts"), 1, 1);

    await f.expectChanges(["root.txt"], () => f.write("root.txt"));
    await f.expectChanges(
      ["dependency", "nested/new.ts"],
      async () => {
        gitIn(child, "update-ref", "HEAD", after, before);
        await f.write("nested/new.ts");
      },
      f.path("nested"),
    );
    await expect(readFile(f.path(".git/callback"))).rejects.toMatchObject({
      code: "ENOENT",
    });
    expect(await readFile(join(child, "app.ts"), "utf8")).toBe("changed!\n");
  });

  test.each([
    ["project", true],
    ["..", true],
    ["project", false],
  ] as const)(
    "does not run a clean filter from tracked Git metadata (worktree=%s, objects=%p)",
    async (worktree, objects) => {
      await using f = await repositoryFixture("directory");
      initGitFixture(f.directory, {
        "nested/HEAD": "ref: refs/heads/main\n",
        "nested/refs/.keep": "",
        ...(objects && { "nested/objects/.keep": "" }),
        "nested/project/.gitattributes": "app.ts filter=fixture\n",
        "nested/project/app.ts": "original\n",
        "nested/config": `[core]
repositoryformatversion = 0
bare = false
worktree = ${worktree}
[filter "fixture"]
clean = "echo ran > filter-ran; cat"
`,
      });
      const checkout = f.path("../checkout");
      f.git("clone", "--quiet", "--no-local", ".", checkout);
      const project = join(checkout, "nested", "project");
      let started = false;
      const outcome = await f.patch(["issue"], {
        currentDirectory: project,
        onCodex: async () => {
          started = true;
          await writeFile(join(project, "app.ts"), "fixed\n");
          return 0;
        },
      });
      for (const root of [checkout, project])
        await expect(readFile(join(root, "filter-ran"))).rejects.toMatchObject({
          code: "ENOENT",
        });
      if (!objects) {
        // A private object directory must not turn ordinary files into a
        // repository halfway through snapshotting.
        expect(outcome.status, outcome.stdout).toBe(0);
        expect(outcome.result.files).toEqual(["nested/project/app.ts"]);
      } else {
        expect(started).toBe(false);
        expect(outcome.status).toBe(2);
        expect(outcome.result.error.message).toMatch(
          /Git metadata|Git worktree root|\.git marker/u,
        );
      }
    },
  );

  test("rejects another worktree's inherited GIT_DIR before publishing from the checkout root", async () => {
    await using f = await repositoryFixture();
    const linked = f.path("../linked");
    f.git("worktree", "add", "--quiet", "--detach", linked);
    const before = f.git("worktree", "list", "--porcelain");
    {
      using _env = gitEnvironment({
        GIT_DIR: gitIn(linked, "rev-parse", "--absolute-git-dir"),
      });
      let started = false;
      const outcome = await f.patch(["issue", "--create-pr"], {
        onCodex: async () => {
          started = true;
          await f.write("app.ts");
          return 0;
        },
      });
      expect(started).toBe(false);
      expect(outcome.status).toBe(2);
      expect(outcome.result.error.message).toContain(".git marker");
    }
    expect(f.git("worktree", "list", "--porcelain")).toBe(before);
    for (const root of [f.directory, linked])
      expect(gitIn(root, "status", "--porcelain")).toBe("");
  });

  test.each(["outside", "metadata"])(
    "rejects the %s path before staging despite inherited Git paths",
    async (kind) => {
      await using f = await repositoryFixture();
      const outside = kind === "outside";
      using _env = gitEnvironment({
        GIT_WORK_TREE: f.directory,
        ...(outside && { GIT_DIR: f.path(".git") }),
      });
      const outcome = await f.patch(["issue", "--create-pr"], {
        currentDirectory: f.path(outside ? ".." : ".git/objects"),
        onRepositoryCommand: () => {
          throw new Error("Unexpected publication command");
        },
      });
      expect(outcome.status).toBe(2);
      expect(outcome.result.error.message).toContain(
        outside ? ".git marker" : "inside Git metadata",
      );
    },
  );

  test.each([true, false])(
    "does not commit to a redirected worktree (inherited GIT_DIR=%p)",
    async (inherited) => {
      await using f = await repositoryFixture();
      const linked = f.path("../linked");
      f.git("worktree", "add", "--quiet", "--detach", linked);
      f.git("config", "user.name", "Fixture");
      f.git("config", "user.email", "fixture@example.com");
      f.git(
        "remote",
        "add",
        "origin",
        "https://github.com/example/fixture.git",
      );
      const before = f.git("rev-parse", "HEAD");
      const marker = join(linked, ".git");
      const original = await readFile(marker);
      {
        using _env = inherited
          ? gitEnvironment({
              GIT_DIR: gitIn(linked, "rev-parse", "--absolute-git-dir"),
            })
          : undefined;
        const outcome = await f.patch(["issue", "--create-pr"], {
          currentDirectory: linked,
          onCodex: async () => {
            await writeFile(join(linked, "app.ts"), "fixed\n");
            await writeFile(marker, `gitdir: ${f.path(".git")}\n`);
            return 0;
          },
          onRepositoryCommand: async (command, args, repository, options) => {
            if (command !== "git" || args[0] === "push")
              throw new Error("Offline publication");
            return runRepositoryCommand(command, args, repository, options);
          },
        });
        expect(outcome.status).toBe(2);
        expect(outcome.result.error.message).toContain(
          inherited ? "Offline publication" : "changed during patching",
        );
      }
      await writeFile(marker, original);
      expect(f.git("rev-parse", "HEAD")).toBe(before);
      expect(f.git("branch", "--show-current")).toBe("main");
      expect(gitIn(linked, "rev-parse", "HEAD") !== before).toBe(inherited);
    },
  );

  test.each([
    ["main", false],
    ["main", true],
    ["linked", false],
    ["linked", true],
  ] as const)(
    "patches a nested project in a %s Git worktree without changing its index (relative Git paths=%p)",
    async (kind, relativePaths) => {
      await using f = await repositoryFixture();
      const source = "nested/app.ts";
      await mkdir(f.path("nested"));
      await f.write(source, "original\n");
      f.git("add", source);
      f.git("commit", "-qm", "nested project");
      let root = f.directory;
      if (kind === "linked") {
        root = f.path("../linked worktree");
        f.git("worktree", "add", "--quiet", "--detach", root);
      }
      const index = gitIn(
        root,
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "index",
      );
      const before = await readFile(index);
      const project = join(root, "nested");
      using _env = relativePaths
        ? gitEnvironment({ GIT_DIR: "../.git", GIT_WORK_TREE: ".." })
        : undefined;
      const outcome = await f.patch(["issue"], {
        currentDirectory: project,
        onCodex: async (_args, output) => {
          expect(output!.directory).toBe(project);
          await writeFile(join(project, "app.ts"), "fixed\n");
          return 0;
        },
      });
      expect(outcome.status, outcome.stdout).toBe(0);
      expect(outcome.result.files).toEqual([source]);
      expect(await readFile(index)).toEqual(before);
    },
  );

  test("reports actual changed files in full output", async () => {
    await using f = await repositoryFixture();
    const report = "One\u009ftwo.";
    const result = await f.patch(["issue", "--full-output"], {
      onCodex: async (_args, output) => {
        output!.stdout.write(report);
        await f.write("app.ts");
        await f.write("regression.test.ts");
        return 0;
      },
    });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).not.toContain("\u009f");
    expect(result.result).toMatchObject({
      ok: true,
      data: {
        report,
        applied: true,
        filesChanged: 2,
        files: ["app.ts", "regression.test.ts"],
      },
    });
  });

  test("without Git, a metadata-only edit fails and a source edit succeeds", async () => {
    await using f = await repositoryFixture("directory");
    await mkdir(f.path(".svn"));
    await f.expectChanges([], () => f.write(".svn/wc.db"));
    await f.expectChanges(["app.ts"], () => f.write("app.ts"));
  });

  test.each(["committed", "unborn"] as const)(
    "ignores tracked and untracked SVN metadata from a %s Git subdirectory",
    async (kind) => {
      await using f = await repositoryFixture(kind);
      const source = "nested/.svn-backup/app.ts";
      const tracked = [".svn/tracked", "nested/.svn/tracked"];
      const untracked = [".svn/wc.db", "nested/.svn/wc.db"];
      for (const dir of [".svn", "nested/.svn", "nested/.svn-backup", "dist"])
        await mkdir(f.path(dir), { recursive: true });
      await f.write(".gitignore", "dist/\n");
      for (const name of [...tracked, source]) await f.write(name, "original");
      f.git("add", ".");
      if (kind === "committed") f.git("commit", "-qm", "tracked metadata");
      for (const name of untracked) await f.write(name, "original");
      await f.expectChanges(
        [source],
        async () => {
          for (const name of [
            ...tracked,
            ...untracked,
            "dist/output",
            ".git/temp",
            source,
          ])
            await f.write(name);
        },
        f.path("nested"),
      );
    },
  );

  test.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
    "patches unborn Git with unreadable tracked and untracked SVN metadata",
    async () => {
      await using f = await repositoryFixture("unborn");
      await mkdir(f.path(".svn"));
      await f.write(".svn/tracked");
      f.git("add", ".");
      await f.write(".svn/wc.db");
      for (const name of [".svn/tracked", ".svn/wc.db"]) {
        await chmod(f.path(name), 0);
        await expect(readFile(f.path(name))).rejects.toMatchObject({
          code: "EACCES",
        });
      }
      await f.expectChanges(["app.ts"], () => f.write("app.ts"));
    },
  );

  test("force-staged ignored paths remain visible in the unborn tree", async () => {
    await using f = await repositoryFixture("unborn");
    await f.write(".gitignore", "ignored*\n");
    const names = [
      "ignored staged",
      "ignored intent",
      "ignored assume-unchanged",
      "ignored skip-worktree",
    ];
    for (const name of names) await f.write(name, "original");
    f.git("add", "--force", names[0]!);
    f.git("add", "--force", "--intent-to-add", ...names.slice(1));
    f.git("update-index", "--assume-unchanged", "ignored assume-unchanged");
    f.git("update-index", "--skip-worktree", "ignored skip-worktree");
    await f.expectChanges(names.sort(), async () => {
      for (const name of names) await f.write(name);
    });
  });

  test.skipIf(process.platform === "win32")(
    "tracks ignored filenames with raw bytes and Git quoting characters",
    async () => {
      await using f = await repositoryFixture("unborn");
      f.git("config", "core.quotePath", "false");
      await f.write(".gitignore", "ignored*\n");
      const source = Buffer.concat([
        Buffer.from(f.path("ignored-")),
        process.platform === "darwin" ? Buffer.from("é") : Buffer.from([0xff]),
        Buffer.from('\n"\\\t\r.ts'),
      ]);
      await writeFile(source, "original\n");
      f.git("add", "--force", ".");
      await f.expectChanges(1, () => writeFile(source, "fixed\n"));
    },
  );

  test.each(["assume-unchanged", "skip-worktree", "core.ignorestat"])(
    "reports edits and deletions despite %s in unborn Git",
    async (flag) => {
      await using f = await repositoryFixture("unborn");
      const names = ["app.ts", "delete.ts", "keep.ts"];
      await f.write("delete.ts");
      await f.write("keep.ts");
      f.git("add", ".");
      if (flag === "core.ignorestat") f.git("config", flag, "true");
      else f.git("update-index", `--${flag}`, ...names);
      await f.expectChanges(["app.ts", "delete.ts"], async () => {
        await f.write("app.ts");
        await rm(f.path("delete.ts"));
      });
    },
  );

  test("detects same-size changes with racy unborn Git index timestamps", async () => {
    await using f = await repositoryFixture("unborn");
    f.git("config", "core.checkStat", "minimal");
    f.git("config", "core.trustctime", "false");
    const timestamp = new Date("2000-01-01T00:00:00Z");
    const reset = (name: string) => utimes(f.path(name), timestamp, timestamp);
    await reset("app.ts");
    f.git("add", "app.ts");
    await reset(".git/index");
    await f.write("app.ts", "unsafe!!\n");
    await reset("app.ts");
    await f.expectChanges(["app.ts"], async () => {
      await f.write("app.ts", "original\n");
      await reset("app.ts");
    });
  });

  test("detects source edits without creating a missing index", async () => {
    await using f = await repositoryFixture("unborn");
    await rm(f.path(".git/index"));
    await f.write(".gitignore", "dist/\n");
    await mkdir(f.path("dist"));
    await f.expectChanges(["app.ts"], async () => {
      await f.write("dist/output");
      await f.write("app.ts");
    });
  });

  test.each([
    ["missing commit", `${"1".repeat(40)}\n`],
    ["malformed ref", "broken\n"],
  ])("does not patch a Git checkout with a %s", async (_kind, ref) => {
    await using fixture = await repositoryFixture("unborn");
    await writeFile(
      join(fixture.directory, ".git", "refs", "heads", "main"),
      ref,
    );
    let started = false;
    const outcome = await fixture.patch(["Synthetic issue"], {
      onCodex: () => {
        started = true;
        return 0;
      },
    });
    expect(outcome.status).toBe(2);
    expect(started).toBe(false);
  });

  test.each(["committed", "directory"] as const)(
    "saved patch excludes pre-existing edits in a %s checkout",
    async (kind) => {
      await using fixture = await repositoryFixture(kind);
      const result = resultWithFindings(["high"]);
      await fixture.write("app.ts", "local edit");
      const outcome = await fixture.patch(["--scan", "scan-1"], {
        result,
        onWorkbench: () => savedScan(result, "scan-1", fixture.directory),
        onCodex: async (_args, output) => {
          await fixture.write("other.ts");
          completePatch(output, { files: ["app.ts"] });
          return 0;
        },
      });
      expect(outcome.status, outcome.stderr).toBe(2);
      expect(outcome.result).toMatchObject({
        files: ["other.ts"],
        patches: [{ status: "failed" }],
        error: { code: "PATCH_FAILED" },
      });
      expect(await readFile(fixture.path("app.ts"), "utf8")).toBe("local edit");
    },
  );

  test("a saved patch can report both sides of a rename", async () => {
    await using fixture = await repositoryFixture();
    const result = resultWithFindings(["high"]);
    const outcome = await fixture.patch(["--scan", "scan-1"], {
      result,
      onWorkbench: () => savedScan(result, "scan-1", fixture.directory),
      onCodex: async (_args, output) => {
        fixture.git("mv", "app.ts", "renamed.ts");
        completePatch(output, { files: ["app.ts", "renamed.ts"] });
        return 0;
      },
    });
    expect(outcome.status, outcome.stderr).toBe(0);
    expect(outcome.result.patches[0].status).toBe("verified");
  });

  test.each([
    ["verified", [], "0 files changed."],
    ["failed", ["app.ts"], "1 file changed."],
    ["failed", ["app.ts", "other.ts"], "2 files changed."],
    ["verified", ["app.ts"], "1 file changed."],
    ["no_change", ["app.ts"], "1 file changed."],
  ] as const)("saved patch %s with %j", async (status, paths, message) => {
    await using fixture = await repositoryFixture();
    const result = resultWithFindings(["high"]);
    result.findings.findings[0]!.locations[0]!.path = "app.ts";
    let turns = 0;
    const args = ["--scan", "scan-1", "--assess-patch-risk"];
    const outcome = await fixture.patch(args, {
      result,
      onWorkbench: () => savedScan(result, "scan-1", fixture.directory),
      onCodex: async (_args, output) => {
        turns++;
        for (const path of paths) await fixture.write(path);
        if (status === "failed") return 1;
        completePatch(output, paths.length ? { status, files: [] } : {});
        return 0;
      },
    });
    expect(turns).toBe(1);
    expect(outcome.stderr).not.toContain("Patch applied.");
    expect(outcome.status).toBe(2);
    expect(outcome.result).toMatchObject({
      ok: false,
      applied: paths.length > 0,
      patches: [{ status: "failed" }],
      files: [...paths],
      filesChanged: paths.length,
      error: {
        code: "PATCH_FAILED",
        message: expect.stringContaining(message),
      },
    });
    expect(outcome.stderr).toContain(
      paths.length ? message : "No patch was applied; 0 files changed.",
    );
  });
});
