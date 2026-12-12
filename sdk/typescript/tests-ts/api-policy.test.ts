import { requestMetadata } from "./support/request-metadata.js";
import { execFileSync } from "node:child_process";
import { once } from "node:events";
import * as filesystem from "node:fs/promises";
import {
  chmod,
  cp,
  link,
  mkdir,
  readFile,
  readdir,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join, relative, resolve } from "node:path";
import Ajv, { type AnySchema } from "ajv";
import { afterEach, describe, expect, spyOn, test, mock } from "bun:test";
import { parse as parseToml } from "smol-toml";
import { scanRuntimeCodexConfig } from "../src/api.js";
import {
  CodexSecurityError,
  InvalidTargetError,
  OutputDirectoryNotEmptyError,
  securityPolicyDiff,
  writeCodexConfig,
  type SecurityPolicyStage,
} from "../src/index.js";
import {
  readOperationTelemetry,
  type OperationTelemetryEvent,
} from "../src/operation-telemetry.js";
import { completedTurn } from "./support/api-events.js";
import { InternalSecurity } from "./support/internal-security.js";
import { createPolicyClient, policyEvents } from "./support/policy-client.js";
import * as runtime from "../src/runtime.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import {
  POLICY,
  PYTHON,
  addPolicySubmodule,
  createPolicyTestFixtures,
  createPolicyWorktree,
  policyCheckpoint,
  policyGit,
  policyGitDirectory,
  policyPlugin,
  stageResult,
} from "./support/security-policy.js";
import { throwing } from "./support/errors.js";
import {
  basicUsage,
  completedMessage,
  writeSession,
} from "./support/usage-rollout.js";

const { fixture, cleanup } = createPolicyTestFixtures();
afterEach(cleanup);

async function setup(options?: Parameters<typeof createPolicyClient>[1]) {
  return createPolicyClient(await fixture(), options);
}

type PolicyFixture = Awaited<ReturnType<typeof setup>>;

async function rejectsBeforeRuntime(
  f: PolicyFixture,
  message: string,
  path?: string,
) {
  await expect(f.generate({ path })).rejects.toThrow(message);
  expect(f.prepare).not.toHaveBeenCalled();
  expect(await readdir(f.outputDir)).toEqual([]);
}

function policyFilesystem(f: PolicyFixture) {
  const { permissions } = parseToml(
    f.configuration().configOverrides!.join("\n"),
  ) as {
    permissions: {
      codex_security_policy: { filesystem: Record<string, unknown> };
    };
  };
  return permissions.codex_security_policy.filesystem;
}

describe("CodexSecurity policy API", () => {
  test("an unreadable or malformed adjacent package cannot expand executable permissions", async () => {
    const { root } = await fixture();
    const selected = join(root, "bin", "codex");
    await mkdir(dirname(selected));
    await writeFile(selected, "native");
    const metadata = join(root, "package.json");
    const path = await realpath(selected);
    for (const content of ["{", "null", '{"name":"@openai/codex"}']) {
      await writeFile(metadata, content);
      expect(await runtime.codexExecutableReadPaths(selected)).toEqual([path]);
    }
    await rm(metadata);
    await mkdir(metadata);
    expect(await runtime.codexExecutableReadPaths(selected)).toEqual([path]);
  });

  test.skipIf(process.platform === "win32").each([
    ["package", false, "bin"],
    ["package", true, "codex"],
    ["vendor", true, "bin"],
    ["vendor", false, "codex"],
  ] as const)(
    "finds the npm launcher's native executable in %s (linked %s, binary directory %s)",
    async (layout, linked, binary) => {
      const { root } = await fixture();
      const modules = join(root, "node_modules", "@openai");
      const launcher = linked
        ? join(root, "linked-codex")
        : join(modules, "codex");
      const selected = join(launcher, "bin", "codex.js");
      await mkdir(dirname(selected), { recursive: true });
      await writeFile(selected, "#!/usr/bin/env node\n");
      await writeFile(
        join(launcher, "package.json"),
        '{"name":"@openai/codex","bin":{"codex":"bin/codex.js"}}',
      );
      const platformPackage = `codex-${process.platform}-${process.arch}`;
      const dependency = linked
        ? join(launcher, "node_modules", "@openai")
        : modules;
      const nativeRoot =
        layout === "vendor" ? launcher : join(dependency, platformPackage);
      const architecture = process.arch === "arm64" ? "aarch64" : "x86_64";
      const target = `${architecture}-${process.platform === "darwin" ? "apple-darwin" : "unknown-linux-musl"}`;
      const native = join(nativeRoot, "vendor", target, binary, "codex");
      await mkdir(dirname(native), { recursive: true });
      await writeFile(native, "native");
      if (layout === "vendor")
        await mkdir(join(nativeRoot, "vendor", "a-different-platform"));
      else
        await writeFile(
          join(nativeRoot, "package.json"),
          JSON.stringify({ name: `@openai/${platformPackage}` }),
        );
      const expected = [await realpath(selected), await realpath(native)];
      expect(await runtime.codexExecutableReadPaths(selected)).toEqual(
        expected,
      );
      if (layout === "package" && !linked) {
        await using f = await setup({
          environment: { CODEX_CLI_PATH: selected },
        });
        await f.generate();
        const roots = policyFilesystem(f);
        for (const path of expected) {
          expect(roots[path]).toEqual({ ".": "read" });
          expect(roots[dirname(path)]).toBeUndefined();
          expect(f.threads[0]!.additionalDirectories).not.toContain(
            dirname(path),
          );
        }
      }
    },
  );

  test("limits policy turns to the selected runtime files and denies credentials", async () => {
    const executable = await realpath(runtime.resolveCodexCommand({}).command);
    const { root } = await fixture();
    const selected = join(
      root,
      process.platform === "win32" ? "codex.exe" : "codex",
    );
    await symlink(executable, selected, "file");
    await using f = await setup({ environment: { CODEX_CLI_PATH: selected } });
    const sharedConfigPath = join(f.runtime.codexHome, "config.toml");
    await writeCodexConfig(sharedConfigPath, scanRuntimeCodexConfig({}));
    const sharedConfig = await readFile(sharedConfigPath, "utf8");

    await f.generate();

    const overrides = f.configuration().configOverrides!;
    expect(f.configuration().config!["default_permissions"]).toBe(
      "codex_security_policy",
    );
    expect(parseToml(overrides.join("\n"))["permissions"]).toEqual({
      codex_security_scan: {
        filesystem: {
          ":root": "read",
          ":workspace_roots": "write",
          [await realpath(f.runtime.codexHome)]: { ".": "deny" },
          [f.runtime.deepScanConfigPath!]: { ".": "deny" },
        },
      },
      codex_security_policy: {
        filesystem: {
          [process.platform === "win32" ? ":root" : ":minimal"]: "read",
          ":workspace_roots": "read",
          ...(process.platform === "win32"
            ? Object.fromEntries(
                [f.repository, PLUGIN_ROOT].map((path) => [
                  path,
                  { ".": "read" },
                ]),
              )
            : {}),
          [executable]: { ".": "read" },
          [await realpath(f.runtime.codexHome)]: { ".": "deny" },
          ...(process.platform === "win32"
            ? { [f.ambientCredentialsGlob]: "deny" }
            : {}),
          [f.runtime.deepScanConfigPath!]: { ".": "deny" },
        },
      },
    });
    expect(f.configuration().codexPathOverride).toBe(
      runtime.executablePathForSpawn(selected),
    );
    expect(await readFile(sharedConfigPath, "utf8")).toBe(sharedConfig);
  });

  test("isolates credential denials and explicit Windows settings between concurrent policy sessions", async () => {
    const sessions = await Promise.all(
      ["elevated", "unelevated"].map(async (sandbox) => {
        const f = await setup({
          config: { codexOverrides: { windows: { sandbox } } },
        });
        policyGit(f.repository, "init", "--quiet");
        await mkdir(f.ambientHome);
        if (sandbox === "unelevated") f.runtime.codexHome = f.ambientHome;
        await writeFile(
          join(f.ambientHome, "auth.json"),
          JSON.stringify({ OPENAI_API_KEY: "synthetic-policy-key" }),
        );
        await writeFile(
          join(f.ambientHome, "config.toml"),
          "# Synthetic private provider configuration\n",
        );
        // Older runtimes can keep the worker snapshot outside the credential home.
        f.runtime.deepScanConfigPath = join(f.root, "private-worker.toml");
        await writeFile(f.runtime.deepScanConfigPath, "synthetic = true\n");
        f.runtime.configPath = join(f.root, "config-preflight.toml");
        return { f, sandbox };
      }),
    );
    try {
      await Promise.all(sessions.map(({ f }) => f.generate()));
      for (const { f, sandbox } of sessions) {
        expect((await stat(f.runtime.configPath!)).isFile()).toBe(true);
        const configuration = f.configuration();
        expect(configuration.config?.["windows"]).toEqual({ sandbox });
        const filesystem = policyFilesystem(f);
        for (const path of [
          await realpath(f.runtime.codexHome),
          f.runtime.deepScanConfigPath!,
          f.runtime.configPath!,
          join(f.repository, ".git"),
        ]) {
          expect(filesystem[path]).toEqual({ ".": "deny" });
        }
        for (const name of ["auth.json", "config.toml"]) {
          expect(filesystem[join(f.ambientHome, name)]).toEqual(
            process.platform === "win32" ? { ".": "deny" } : undefined,
          );
        }
        expect(filesystem[f.ambientCredentialsGlob]).toBe(
          process.platform === "win32" ? "deny" : undefined,
        );
        for (const { f: other } of sessions) {
          if (other !== f) {
            expect(filesystem).not.toHaveProperty(other.runtime.codexHome);
            expect(filesystem).not.toHaveProperty(
              other.runtime.deepScanConfigPath!,
            );
          }
        }
      }
    } finally {
      await Promise.all(sessions.map(({ f }) => f.security.close()));
    }
  });

  test.skipIf(process.platform === "win32" || process.geteuid?.() === 0)(
    "uses an API key and separate runtime when the unused ambient home is inaccessible",
    async () => {
      await using f = await setup({
        environment: { OPENAI_API_KEY: "synthetic-policy-key" },
      });
      await mkdir(f.ambientHome);
      const ambientAuth = join(f.ambientHome, "auth.json");
      await writeFile(ambientAuth, "{}");
      await chmod(f.ambientHome, 0);
      try {
        await expect(realpath(ambientAuth)).rejects.toMatchObject({
          code: "EACCES",
        });
        const result = await f.generate();
        expect(result.content).toBe(POLICY);
        expect(f.threads).toHaveLength(3);
      } finally {
        await chmod(f.ambientHome, 0o700);
      }
    },
  );

  test("prepares output permissions before starting a policy turn", async () => {
    const onOutputDirReady = mock();
    const secured = mock(async (_path: string) => {
      throw new Error("Policy output permissions could not be prepared");
    });
    await using f = await setup({
      secureOutput: secured,
    });
    await expect(f.generate({ onOutputDirReady })).rejects.toThrow(
      "Policy output permissions could not be prepared",
    );
    expect(secured.mock.calls.map(([value]) => value)).toEqual([f.outputDir]);
    expect(onOutputDirReady).not.toHaveBeenCalled();
    expect(f.threads).toHaveLength(0);
    expect(await readdir(f.outputDir)).toEqual([]);
  });

  test("keeps prompt data on one encoded line", async () => {
    const marker = "source\u0085line\u2028separator\u2029end";
    const scope = `component-${marker}`;
    await using f = await setup({
      stream: async function* (stage) {
        yield* policyEvents(stage, {
          ...stageResult(stage),
          questions: [marker],
          reviewNotes: [marker],
        });
      },
    });
    await mkdir(join(f.repository, scope));
    await writeFile(join(f.repository, "SECURITY.md"), `# Policy\n${marker}\n`);
    const draft = await f.security.generatePolicy(f.repository, {
      path: scope,
      outputDir: f.outputDir,
      answerQuestions: async () => marker,
    });
    for (const prompt of f.prompts) {
      expect(prompt).not.toMatch(/[\u0085\u2028\u2029]/u);
      expect(prompt).toContain("source\\u0085line\\u2028separator\\u2029end");
    }
    expect(draft.reviewNotes).toContain(marker);
  });

  test("renders preview controls without resolving the client's Python", async () => {
    const content = `${POLICY}\n\u001b]52;c;c3ludGhldGlj\u0007\u202eOwner note\n`;
    await using f = await setup({
      config: { pythonPath: "configured-policy-python" },
      stream: async function* (stage) {
        yield* policyEvents(stage, stageResult(stage, content));
      },
    });
    const python = spyOn(runtime, "resolvePluginPython");
    let draft;
    try {
      draft = await f.generate();
      expect(python).toHaveBeenCalled();
      for (const [selection] of python.mock.calls)
        expect(selection).toMatchObject({
          configuredPath: PYTHON,
          protectedRoot: f.repository,
        });
    } finally {
      python.mockRestore();
    }
    const preview = await f.security.previewPolicy(draft);
    expect(f.pythonSelections).toHaveLength(1);
    for (const selection of f.pythonSelections)
      expect(selection).toMatchObject({
        configuredPath: "configured-policy-python",
        protectedRoot: f.repository,
      });
    expect(preview).not.toMatch(/[\u001b\u0007\p{Bidi_Control}]/u);
    expect(preview).toContain("\\u001b]52;c;c3ludGhldGlj\\u0007\\u202e");
    expect(await securityPolicyDiff(draft, PYTHON)).toContain(
      "\u001b]52;c;c3ludGhldGlj\u0007\u202eOwner note",
    );
    expect(await readFile(draft.draftPath, "utf8")).toBe(content);
    expect(draft).not.toHaveProperty("pythonPath");
  });

  test("gives a usable remedy for a nonempty policy output directory", async () => {
    await using f = await setup();
    const previous = join(f.outputDir, "previous.md");
    await writeFile(previous, "Keep this draft.\n");
    for (const operation of [() => f.preflight(), () => f.generate()]) {
      const error = await operation().catch((value: unknown) => value);
      expect(error).toBeInstanceOf(OutputDirectoryNotEmptyError);
      expect(String(error)).toContain("Choose a new or empty directory");
      expect(String(error)).not.toContain("--archive-existing");
    }
    expect(f.prepare).not.toHaveBeenCalled();
    expect(await readFile(previous, "utf8")).toBe("Keep this draft.\n");
  });

  async function rejectBorrowedGitfile(f: PolicyFixture, owner: string) {
    const borrowed = join(f.root, "borrowed");
    await mkdir(borrowed);
    await writeFile(
      join(borrowed, ".git"),
      "gitdir: " + policyGitDirectory(owner) + "\n",
    );
    await expect(
      f.security.generatePolicy(borrowed, { outputDir: f.outputDir }),
    ).rejects.toThrow(InvalidTargetError);
    expect(f.prepare).not.toHaveBeenCalled();
  }

  test("a policy target requires a registered worktree even when a copied backlink names the checkout", async () => {
    await using f = await setup();
    const linked = createPolicyWorktree(f.repository, f.root);
    await rejectBorrowedGitfile(f, f.repository);
    const registered = policyGitDirectory(linked);
    await writeFile(
      join(registered, "gitdir"),
      relative(registered, join(linked, ".git")) + "\n",
    );
    const component = join(linked, "component");
    await mkdir(component);
    expect(
      await f.security.preflightPolicy(component, { outputDir: f.outputDir }),
    ).toMatchObject({
      repository: linked,
      scope: "component",
      targetPath: join(component, "SECURITY.md"),
    });

    const common = join(f.repository, ".git");
    for (const name of [".git", "metadata"]) {
      const copy = join(f.root, "unregistered-" + name);
      const marker = join(copy, ".git");
      const directory = join(copy, name);
      await cp(registered, directory, { recursive: true });
      await writeFile(join(directory, "commondir"), common + "\n");
      await writeFile(join(directory, "gitdir"), marker + "\n");
      if (marker !== directory)
        await writeFile(marker, "gitdir: " + directory + "\n");
      await expect(
        f.security.generatePolicy(copy, { outputDir: f.outputDir }),
      ).rejects.toThrow("Git metadata is not bound");
    }
    expect(f.prepare).not.toHaveBeenCalled();
    expect(await readdir(f.outputDir)).toEqual([]);
  });

  test("rejects Git metadata added after policy validation", async () => {
    await using f = await setup({
      secureOutput: async () => {
        const metadata = join(f.root, "late-git-data");
        policyGit(
          f.repository,
          "init",
          "--quiet",
          "--separate-git-dir",
          metadata,
        );
        policyGit(f.repository, "config", "core.worktree", f.repository);
      },
    });

    await expect(f.generate()).rejects.toThrow(InvalidTargetError);
    expect(f.threads).toHaveLength(0);
  });

  test("keeps submodule artifacts outside every enclosing checkout", async () => {
    await using f = await setup();
    policyGit(f.repository, "init", "--quiet");
    policyGit(f.repository, "config", "--local", "core.autocrlf", "false");
    const nested = await addPolicySubmodule(
      f.repository,
      join(f.root, "submodule-source"),
    );
    await rejectBorrowedGitfile(f, nested);
    const inside = join(f.repository, "policy-artifacts");
    const path = "services/api";
    await expect(
      f.security.preflightPolicy(nested, { outputDir: inside }),
    ).rejects.toThrow("outside the protected scan root");
    await expect(f.generate({ path, outputDir: inside })).rejects.toThrow(
      "outside the protected scan root",
    );
    await using stateInside = new InternalSecurity(
      {},
      {
        environment: { CODEX_SECURITY_STATE_DIR: join(f.repository, "state") },
      },
    );
    await expect(stateInside.preflightPolicy(nested)).rejects.toThrow(
      "outside the protected scan root",
    );
    expect(f.prepare).not.toHaveBeenCalled();
    expect(f.threads).toHaveLength(0);
    expect(await readdir(f.outputDir)).toEqual([]);
    await expect(readdir(inside)).rejects.toMatchObject({ code: "ENOENT" });
    await mkdir(join(nested, "component"));
    await writeFile(join(f.repository, "SECURITY.md"), "# Parent policy");
    await writeFile(join(nested, "SECURITY.md"), "# Submodule policy");
    const rootTarget = {
      repository: nested,
      scope: ".",
      targetPath: join(nested, "SECURITY.md"),
    };
    expect(
      await f.security.preflightPolicy(nested, { outputDir: f.outputDir }),
    ).toMatchObject(rootTarget);
    expect(await f.preflight({ path: path + "/component" })).toMatchObject({
      repository: nested,
      scope: "component",
      targetPath: join(nested, "component", "SECURITY.md"),
    });
    const draft = await f.generate({ path });
    expect(draft).toMatchObject(rootTarget);
    expect(f.prompts[0]).toContain("# Submodule policy");
    expect(f.prompts.join("\n")).not.toContain("# Parent policy");
    expect(draft.outputDir).toBe(f.outputDir);
    expect(f.threads[0]?.workingDirectory).toBe(f.outputDir);
    expect(f.configuration().env?.["CODEX_SECURITY_REPOSITORY"]).toBe(nested);
  });

  test("keeps policy output, state and model reads out of external Git metadata", async () => {
    for (const kind of ["separate", "linked"]) {
      await using f = await setup();
      let repository = f.repository;
      let common: string;
      if (kind === "separate") {
        common = join(f.root, "git-data");
        policyGit(repository, "init", "--quiet", "--separate-git-dir", common);
        policyGit(repository, "config", "core.worktree", repository);
      } else {
        common = join(repository, ".git");
        repository = createPolicyWorktree(f.repository, f.root);
      }
      await rejectBorrowedGitfile(f, repository);
      const gitDirectory = policyGitDirectory(repository);
      for (const metadata of new Set([common, gitDirectory])) {
        const outputDir = join(metadata, "policy-artifacts");
        await expect(
          f.security.preflightPolicy(repository, { outputDir }),
        ).rejects.toThrow("outside the protected scan root");
        // Generation uses the same checks as preflight; exercise each destination type once.
        if (kind === "separate") {
          await expect(
            f.security.generatePolicy(repository, { outputDir }),
          ).rejects.toThrow("outside the protected scan root");
        }
        await using state = new InternalSecurity(
          {},
          { environment: { CODEX_SECURITY_STATE_DIR: outputDir } },
        );
        await expect(state.preflightPolicy(repository)).rejects.toMatchObject({
          pathKind: "state",
        });
        if (kind === "linked" && metadata === gitDirectory) {
          await expect(state.generatePolicy(repository)).rejects.toThrow(
            "outside the protected scan root",
          );
        }
        await expect(readdir(outputDir)).rejects.toMatchObject({
          code: "ENOENT",
        });
      }
      expect(f.prepare).not.toHaveBeenCalled();
      expect(f.threads).toHaveLength(0);
      await f.security.generatePolicy(repository, { outputDir: f.outputDir });
      for (const thread of f.threads) {
        expect(thread.additionalDirectories).toContain(repository);
        expect(thread.additionalDirectories).not.toContain(common);
        expect(thread.additionalDirectories).not.toContain(gitDirectory);
      }
    }
  });

  test.each([
    [".", "child", "../outside.md", "outside the repository"],
    ["component", ".", "../outside.md", "outside the repository"],
    [
      "component",
      "component/child",
      "notes.md",
      "outside the selected component",
    ],
    ["component", ".", "notes.md", "outside the selected component"],
    ["component", ".github", "notes.md", "outside the selected component"],
    ["component", "docs", "notes.md", "outside the selected component"],
    [".", "child", ".git/config", "Git metadata"],
    ["component", ".", ".git/config", "Git metadata"],
  ] as const)(
    "rejects guidance for %s through %s/SECURITY.md linked to %s before starting Codex",
    async (scope, directory, destination, message) => {
      await using f = await setup();
      policyGit(f.repository, "init", "--quiet");
      await mkdir(join(f.repository, scope), { recursive: true });
      await mkdir(join(f.repository, directory), { recursive: true });
      const file = join(f.repository, destination);
      if (destination !== ".git/config")
        await writeFile(file, "Unrelated notes");
      await symlink(file, join(f.repository, directory, "SECURITY.md"), "file");
      await rejectsBeforeRuntime(f, message, scope);
    },
  );

  test("rejects a reporting directory linked outside the repository", async () => {
    await using f = await setup();
    const outside = join(f.root, "reporting");
    await mkdir(outside);
    await writeFile(join(outside, "SECURITY.md"), "External guidance");
    await symlink(
      outside,
      join(f.repository, ".github"),
      process.platform === "win32" ? "junction" : "dir",
    );
    await rejectsBeforeRuntime(f, "outside the repository");
  });

  test.each([".git", "git-data/config"])(
    "preflight rejects inherited guidance linked to separate metadata at %s",
    async (destination) => {
      await using f = await setup();
      await mkdir(join(f.repository, "component"));
      policyGit(
        f.repository,
        "init",
        "--quiet",
        "--separate-git-dir",
        join(f.repository, "git-data"),
      );
      await symlink(
        join(f.repository, destination),
        join(f.repository, "SECURITY.md"),
        "file",
      );
      await expect(f.preflight({ path: "component" })).rejects.toThrow(
        "Git metadata",
      );
    },
  );

  test.each([
    ["component", "SECURITY.md", false],
    [".", "child/SECURITY.md", false],
    [".", ".github/SECURITY.md", false],
    [".", "SECURITY.md", true],
    ["component", "component/SECURITY.md", true],
  ] as const)(
    "rejects hard-linked policy evidence before starting Codex (%s, %s, ignored: %j)",
    async (scope, policyPath, ignored) => {
      await using f = await setup();
      policyGit(f.repository, "init", "--quiet");
      const target = join(f.repository, policyPath);
      await mkdir(join(f.repository, scope), { recursive: true });
      await mkdir(dirname(target), { recursive: true });
      await link(join(f.repository, ".git", "config"), target);
      if (ignored)
        await writeFile(join(f.repository, ".gitignore"), `${policyPath}\n`);

      await rejectsBeforeRuntime(f, "hard-linked", scope);
    },
  );

  test.each(["SECURITY.md", "component/child/SECURITY.md"])(
    "rejects invalid UTF-8 in %s before starting Codex",
    async (name) => {
      await using f = await setup();
      await mkdir(join(f.repository, "component", "child"), {
        recursive: true,
      });
      await writeFile(join(f.repository, name), Buffer.from([0xff]));
      await rejectsBeforeRuntime(f, "UTF-8", "component");
    },
  );

  test("supplies complete inherited and descendant guidance once per policy path", async () => {
    await using f = await setup();
    const policies = [
      [".", "ROOT_GUIDANCE"],
      ["component", "COMPONENT_GUIDANCE"],
      ["component/child", "CHILD_GUIDANCE"],
      ["component/child/nested", "NESTED_GUIDANCE"],
      ["component/sibling", "SIBLING_GUIDANCE"],
      [".github", "REPORTING_GUIDANCE"],
    ] as const;
    const large = "é".repeat(600_000);
    for (const [scope, marker] of policies) {
      const directory = join(f.repository, scope);
      await mkdir(directory, { recursive: true });
      await writeFile(
        join(directory, "SECURITY.md"),
        (scope === "component/child" ? large : "") + marker,
      );
    }
    const component = join(f.repository, "component");
    expect(await f.preflight({ path: "component" })).toMatchObject({
      scope: "component",
      targetPath: join(component, "SECURITY.md"),
      model: "gpt-5.6-sol",
    });
    expect(f.prepare).not.toHaveBeenCalled();
    expect(await readdir(f.outputDir)).toEqual([]);
    await f.generate({ path: "component" });
    expect(f.prompts).toHaveLength(3);
    for (const prompt of f.prompts) {
      for (const [, marker] of policies)
        expect(prompt.split(marker).length, marker).toBe(2);
    }
  });

  test.each(["path", "directory"])(
    "limits model reads to the %s-selected component while resolving allowed policy links",
    async (selection) => {
      await using f = await setup();
      policyGit(f.repository, "init", "--quiet");
      const component = join(f.repository, "component");
      const child = join(component, "child");
      await mkdir(child, { recursive: true });
      policyGit(child, "init", "--quiet");
      const ownerPolicy = join(component, "owner-policy.md");
      await writeFile(ownerPolicy, "# Child guidance");
      await symlink(ownerPolicy, join(child, "SECURITY.md"), "file");

      await mkdir(join(f.repository, ".github"));
      await mkdir(join(f.repository, "docs"));
      const reporting = join(f.repository, ".github", "SECURITY.md");
      await writeFile(reporting, "# Shared reporting policy");
      await symlink(reporting, join(f.repository, "SECURITY.md"), "file");
      await symlink(
        reporting,
        join(f.repository, "docs", "SECURITY.md"),
        "file",
      );

      const outside = join(f.root, "outside");
      await mkdir(outside);
      await writeFile(join(outside, "SECURITY.md"), "# External guidance");
      await symlink(
        outside,
        join(component, "linked-directory"),
        process.platform === "win32" ? "junction" : "dir",
      );

      if (selection === "path") await f.generate({ path: "component" });
      else
        await f.security.generatePolicy(component, { outputDir: f.outputDir });
      expect(f.threads).toHaveLength(3);
      for (const thread of f.threads) {
        expect(thread.additionalDirectories).toContain(component);
        expect(thread.additionalDirectories).not.toContain(f.repository);
      }
      for (const prompt of f.prompts) {
        expect(prompt).toContain(
          '[".github/SECURITY.md","component/child/SECURITY.md","docs/SECURITY.md"]',
        );
        expect(prompt).toContain("# Child guidance");
        expect(prompt).toContain("# Shared reporting policy");
        expect(prompt).not.toContain("# External guidance");
      }
    },
  );

  test.each([".", "component"])(
    "denies Git metadata in the policy permission profile for %s",
    async (scope) => {
      await using f = await setup();
      policyGit(f.repository, "init", "--quiet");
      const component = join(f.repository, "component");
      const metadata = join(f.repository, "git-data[1]");
      const bare = join(component, "cache[1].git");
      const common = join(component, "shared-data");
      const alternate = join(component, "object-cache[1]");
      const bareAlternate = join(component, "bare-object-cache");
      const commonAlternate = join(component, "common-object-cache");
      await mkdir(component);
      policyGit(component, "init", "--quiet", "--separate-git-dir", metadata);
      policyGit(component, "config", "core.worktree", component);
      await mkdir(join(alternate, "info"), { recursive: true });
      await mkdir(join(alternate, "pack"));
      await writeFile(
        join(metadata, "objects", "info", "alternates"),
        `${alternate}\n`,
      );
      await writeFile(join(component, "HEAD"), "Ordinary source\n");
      await mkdir(join(component, "objects"));
      await mkdir(join(component, "refs"));
      await writeFile(
        join(component, "SECURITY.md"),
        "Component policy fixture",
      );
      policyGit(component, "init", "--quiet", "--bare", bare);
      policyGit(component, "init", "--quiet", "--bare", common);
      await rm(join(common, "HEAD"));
      for (const [store, objectDirectory] of [
        [bare, bareAlternate],
        [common, commonAlternate],
      ] as const) {
        await mkdir(join(objectDirectory, "info"), { recursive: true });
        await mkdir(join(objectDirectory, "pack"));
        await writeFile(
          join(store, "objects", "info", "alternates"),
          `${objectDirectory}\n`,
        );
      }
      await writeFile(join(bare, "SECURITY.md"), "Bare Git policy fixture");
      await f.security.generatePolicy(f.repository, {
        path: scope,
        outputDir: f.outputDir,
      });
      const filesystem = policyFilesystem(f);
      for (const path of [
        join(f.repository, ".git"),
        join(component, ".git"),
        metadata,
        bare,
        common,
        alternate,
        bareAlternate,
        commonAlternate,
      ]) {
        expect(filesystem[path]).toEqual({ ".": "deny" });
      }
      await writeCodexConfig(
        join(f.runtime.codexHome, "config.toml"),
        f.configuration().config!,
      );
      if (scope === "component")
        execFileSync(
          runtime.resolveCodexCommand({}).command,
          [
            ...f
              .configuration()
              .configOverrides!.flatMap((override) => ["--config", override]),
            "features",
            "list",
          ],
          {
            cwd: f.outputDir,
            env: {
              ...process.env,
              CODEX_HOME: f.runtime.codexHome,
              OPENAI_API_KEY: undefined,
              CODEX_API_KEY: undefined,
            },
            stdio: "pipe",
          },
        );
      expect(f.threads).toHaveLength(3);
      expect(f.prompts.join("\n")).not.toContain("Bare Git policy fixture");
      expect(f.prompts.join("\n")).toContain("Component policy fixture");
    },
  );

  test.each([
    ["component/docs/SECURITY.md", "separate"],
    [".github/SECURITY.md", "common"],
    ["SECURITY.md", "common"],
  ] as const)(
    "rejects %s when it links into %s Git metadata",
    async (name, kind) => {
      await using f = await setup();
      const component = join(f.repository, "component");
      const metadata = join(component, "saved-metadata");
      await mkdir(component);
      policyGit(component, "init", "--quiet", "--bare", metadata);
      if (kind === "separate") {
        policyGit(metadata, "config", "core.bare", "false");
        policyGit(metadata, "config", "core.worktree", component);
      } else await makeHeadless(metadata, component);
      const policy = join(f.repository, name);
      await mkdir(dirname(policy), { recursive: true });
      await symlink(join(metadata, "config"), policy, "file");
      await expect(f.preflight({ path: "component" })).rejects.toThrow(
        "Git metadata",
      );
      expect(f.prepare).not.toHaveBeenCalled();
    },
  );

  async function makeHeadless(metadata: string, component: string) {
    const administrative = join(component, "archived-admin");
    await mkdir(administrative);
    await writeFile(
      join(administrative, "HEAD"),
      await readFile(join(metadata, "HEAD")),
    );
    await writeFile(join(administrative, "commondir"), `${metadata}\n`);
    await rm(join(metadata, "HEAD"));
  }

  test("rejects a selected root used as common Git metadata", async () => {
    await using f = await setup();
    policyGit(f.repository, "init", "--quiet", "--bare");
    await makeHeadless(f.repository, f.repository);
    await expect(f.security.preflightPolicy(f.repository)).rejects.toThrow(
      "Git metadata",
    );
    expect(f.threads).toHaveLength(0);
  });

  test("keeps root policy output out of nested external Git metadata", async () => {
    await using f = await setup();
    const component = join(f.repository, "component");
    const metadata = join(f.root, "external-metadata");
    await mkdir(component);
    policyGit(component, "init", "--quiet", "--separate-git-dir", metadata);
    policyGit(component, "config", "core.worktree", component);
    await expect(
      f.security.preflightPolicy(f.repository, {
        outputDir: join(metadata, "policy-output"),
      }),
    ).rejects.toThrow("outside");
    expect(f.threads).toHaveLength(0);
  });

  test("keeps literal component names intact through generation and preview", async () => {
    for (const scope of ["-component", "~", "~/child"]) {
      await using f = await setup();
      const component = join(f.repository, scope);
      await mkdir(component, { recursive: true });
      await writeFile(
        join(f.repository, "SECURITY.md"),
        "# Root policy\nInherited guidance.\n",
      );
      const options = { path: `./${scope}`, outputDir: f.outputDir };
      const preflight = await f.security.preflightPolicy(f.repository, options);
      expect(preflight.scope).toBe(scope);
      expect(preflight.targetPath).toBe(join(component, "SECURITY.md"));
      expect(f.prepare).not.toHaveBeenCalled();
      const generated = await f.security.generatePolicy(f.repository, options);
      expect(generated.scope).toBe(scope);
      expect(f.prompts[0]).toContain("Inherited guidance.");
      expect(await securityPolicyDiff(generated, PYTHON)).toContain(
        `b/${scope}/SECURITY.md`,
      );
      expect(await readdir(component)).toEqual([]);
    }
  });

  test("rejects a closed policy client before resolving its target", async () => {
    await using f = await setup();
    await f.security.close();
    await expect(
      f.security.preflightPolicy(join(f.root, "missing-repository")),
    ).rejects.toThrow("CodexSecurity is closed");
    expect(f.threads).toHaveLength(0);
  });

  test("does not load instructions from the artifact checkout", async () => {
    await using f = await setup({
      config: {
        codexOverrides: {
          project_doc_max_bytes: 8192,
          project_root_markers: [".git"],
        },
      },
    });
    const unrelated = join(f.root, "unrelated");
    const outputDir = join(unrelated, "artifacts");
    const codexHome = join(f.root, "prompt-home");
    await mkdir(outputDir, { recursive: true, mode: 0o700 });
    await mkdir(codexHome);
    policyGit(unrelated, "init", "--quiet");
    await writeFile(join(unrelated, "AGENTS.md"), "SYNTHETIC_PROJECT_MARKER\n");
    await writeFile(join(codexHome, "AGENTS.md"), "SYNTHETIC_USER_MARKER\n");
    await writeCodexConfig(join(codexHome, "config.toml"), {
      model: "gpt-5.6-sol",
      features: { plugins: false, apps: false },
    });
    await f.security.generatePolicy(f.repository, { outputDir });
    const config = f.configuration().config!;
    const environment: NodeJS.ProcessEnv = {
      ...process.env,
      CODEX_HOME: codexHome,
    };
    delete environment["OPENAI_API_KEY"];
    delete environment["CODEX_API_KEY"];
    const result = Bun.spawnSync(
      [
        runtime.resolveCodexCommand({}).command,
        "debug",
        "prompt-input",
        "-c",
        `project_doc_max_bytes=${JSON.stringify(config["project_doc_max_bytes"])}`,
        "-c",
        `project_root_markers=${JSON.stringify(config["project_root_markers"])}`,
        "Synthetic policy request",
      ],
      { cwd: outputDir, env: environment, stdout: "pipe", stderr: "pipe" },
    );
    expect(result.exitCode, new TextDecoder().decode(result.stderr)).toBe(0);
    const visible = new TextDecoder().decode(result.stdout);
    expect(visible).not.toContain("SYNTHETIC_PROJECT_MARKER");
    expect(visible).toContain("SYNTHETIC_USER_MARKER");
    expect(config["project_root_markers"]).toEqual([]);
  });

  test("uses the shared runtime for three fresh, scoped, structured turns", async () => {
    await using f = await setup({ surface: "cli" });
    await writeFile(
      join(f.repository, "SECURITY.md"),
      "# Existing policy\nKeep the reporting channel.\n",
    );
    const observed: SecurityPolicyStage[] = [];
    const costs: number[] = [];
    const result = await f.generate({
      maxCostUsd: 0.0024,
      onStage: (stage) => observed.push(stage),
      onCost: (cost) => {
        costs.push(cost.estimatedUsd);
        cost.estimatedUsdRange!.max = 0;
      },
      answerQuestions: async () => "Authenticated clients only.",
    });
    expect(observed).toEqual(["architecture", "threat_model", "policy"]);
    expect(f.threads).toHaveLength(3);
    const readRoots = [f.repository, PLUGIN_ROOT];
    for (const thread of f.threads) {
      expect(thread.workingDirectory).toBe(f.outputDir);
      expect(thread.additionalDirectories).toEqual(readRoots);
      expect(thread.approvalPolicy).toBe("never");
      expect(thread.networkAccessEnabled).toBe(false);
      expect(thread.webSearchMode).toBe("disabled");
    }
    expect(f.turns.every((turn) => turn.outputSchema !== undefined)).toBe(true);
    const outputSchema = f.turns[0]!.outputSchema as AnySchema;
    expect(JSON.stringify(outputSchema)).not.toContain('"nullable"');
    expect(JSON.stringify(outputSchema)).not.toContain('"minLength"');
    const validate = new Ajv().compile(outputSchema);
    expect(validate(stageResult("architecture"))).toBe(true);
    expect(
      validate({ ...stageResult("architecture"), blockedReason: 42 }),
    ).toBe(false);
    expect(f.prompts[0]).toContain("Keep the reporting channel.");
    expect(f.prompts[1]).toContain("Authenticated clients only.");
    expect(f.configuration().config?.["features"]).toMatchObject({
      plugins: false,
      apps: false,
    });
    expect(f.configuration().config).toMatchObject({
      default_permissions: "codex_security_policy",
      mcp_servers: {},
      web_search: "disabled",
      sandbox_workspace_write: { network_access: false },
    });
    expect(requestMetadata(f.configuration().configOverrides)).toMatchObject({
      codex_security_surface: "cli",
      codex_security_command: "policy",
    });
    expect(f.configuration().env?.["CODEX_SECURITY_REPOSITORY"]).toBe(
      f.repository,
    );
    expect(f.configuration().env?.["CODEX_SECURITY_SCAN_ID"]).toBeUndefined();
    expect(result.cost?.inputTokens).toBe(300);
    expect(result.cost?.outputTokens).toBe(30);
    expect(result.cost?.estimatedUsd).toBe(0.0024);
    expect(result.cost?.estimatedUsdRange?.min).toBe(0.0024);
    expect(result.cost?.estimatedUsdRange?.max).toBe(0.00435);
    expect(result.cost?.estimatedUsdRange?.context).toBe("unknown");
    expect(result.cost?.pricing?.longContextUsdPerMillionTokens?.input).toBe(
      10,
    );
    expect(result.cost?.estimatedUsd).toBe(0.0024);
    expect(costs).toEqual([0.0008, 0.0016, result.cost!.estimatedUsd]);
    expect(await readFile(result.draftPath, "utf8")).toBe(POLICY);
    expect(await readFile(result.targetPath, "utf8")).toContain(
      "Keep the reporting channel.",
    );
  });

  test("rejects policy changes made while resolving generation guidance", async () => {
    for (const scope of [".", "component"]) {
      await using f = await setup();
      await mkdir(join(f.repository, "component"));
      await writeFile(join(f.repository, "SECURITY.md"), "# Original policy\n");
      const pluginRoot = await policyPlugin(
        f.root,
        [
          'import { readFileSync, writeFileSync } from "node:fs";',
          'import { join } from "node:path";',
          'const root = process.argv[process.argv.indexOf("--repo") + 1];',
          'const policy = join(root, "SECURITY.md");',
          'const previous = readFileSync(policy, "utf8");',
          'writeFileSync(policy, "# Concurrent policy\\n");',
          "console.log(previous);",
        ].join("\n"),
      );
      f.runtime.plugin = {
        ...f.runtime.plugin,
        pluginRoot,
      };
      await expect(
        f.security.generatePolicy(f.repository, {
          path: scope,
          outputDir: f.outputDir,
        }),
      ).rejects.toThrow("changed after");
      expect(f.threads).toHaveLength(0);
      expect(await readFile(join(f.repository, "SECURITY.md"), "utf8")).toBe(
        "# Concurrent policy\n",
      );
      expect(await readdir(f.outputDir)).not.toContain("policy-draft.json");
    }
  });

  test("keeps the original checkpoint when a policy changes after guidance resolution", async () => {
    let targetPath = "";
    await using f = await setup({
      onRevision: async () => {
        await writeFile(targetPath, "# Concurrent policy\n");
      },
    });
    targetPath = join(f.repository, "SECURITY.md");
    const original = "# Original policy\n";
    await writeFile(targetPath, original);
    await expect(f.generate()).rejects.toThrow("changed after");
    expect(f.prompts[0]).toContain(original.trim());
    expect(
      await readFile(join(f.outputDir, "previous-SECURITY.md"), "utf8"),
    ).toBe(original);
    expect(await policyCheckpoint(f)).toMatchObject({
      status: "threat_model_ready",
      threatModel: {
        format: "markdown",
        content: stageResult("threat_model").markdown,
      },
    });
  });

  test.each([".", "component"])(
    "rejects governing policy changes during generation for %s and preserves documents",
    async (scope) => {
      let policyPath = "";
      await using f = await setup({
        stream: async function* (stage) {
          if (stage === "policy")
            await writeFile(policyPath, "# Concurrent policy\n");
          yield* policyEvents(stage);
        },
      });
      await mkdir(join(f.repository, "component"));
      policyPath = join(f.repository, "SECURITY.md");
      await writeFile(policyPath, "# Original policy\n");
      await expect(
        f.security.generatePolicy(f.repository, {
          path: scope,
          outputDir: f.outputDir,
        }),
      ).rejects.toThrow("changed after");
      expect(f.threads).toHaveLength(3);
      expect((await readdir(f.outputDir)).sort()).toEqual([
        "SECURITY.md",
        "policy-draft.json",
        "previous-SECURITY.md",
        "project-spec.md",
        "threatmodel.md",
      ]);
      expect(await policyCheckpoint(f)).toMatchObject({
        status: "threat_model_ready",
        threatModel: {
          format: "markdown",
          content: stageResult("threat_model").markdown,
        },
      });
      expect(await readFile(join(f.outputDir, "SECURITY.md"), "utf8")).toBe(
        POLICY,
      );
    },
  );

  test("rejects an incomplete policy plugin before starting model work", async () => {
    await using f = await setup();
    const pluginRoot = await policyPlugin(f.root, "");
    await rm(join(pluginRoot, "references", "security-guidance.md"));
    f.runtime.plugin = {
      ...f.runtime.plugin,
      pluginRoot,
    };
    await expect(f.generate()).rejects.toThrow(
      "references/security-guidance.md",
    );
    expect(f.threads).toHaveLength(0);
    expect(await readdir(f.outputDir)).toEqual([]);
  });

  test("resolves quoted profiles before applying policy settings", async () => {
    await using f = await setup({
      config: {
        codexOverrides: {
          profile: "team.prod",
          features: { apps: true, goals: false, shell_snapshot: true },
          allow_login_shell: true,
          shell_environment_policy: {
            inherit: "all",
            ignore_default_excludes: true,
            set: { SYNTHETIC_SETTING: "root-setting" },
            include_only: ["SYNTHETIC_*"],
          },
          mcp_servers: { synthetic: { command: "synthetic-tool" } },
          sandbox_workspace_write: {
            network_access: true,
            writable_roots: ["/synthetic"],
          },
          profiles: {
            unused: { "features.apps": true },
            "team.prod": {
              model: "gpt-5.6-terra",
              model_reasoning_effort: "high",
              features: { apps: true, goals: true },
              mcp_servers: { synthetic: { command: "synthetic-profile-tool" } },
              web_search: "live",
              shell_environment_policy: {
                set: { SYNTHETIC_PROFILE_SETTING: "profile-setting" },
                experimental_use_profile: true,
              },
              sandbox_workspace_write: { network_access: true },
            },
          },
        },
      },
    });
    await f.security.preflightPolicy(f.repository);
    await f.generate();
    expect(f.configuration().config).toMatchObject({
      model: "gpt-5.6-terra",
      model_reasoning_effort: "high",
      default_permissions: "codex_security_policy",
      features: {
        plugins: false,
        apps: false,
        goals: true,
        shell_snapshot: false,
      },
      allow_login_shell: false,
      mcp_servers: {},
      web_search: "disabled",
      sandbox_workspace_write: { network_access: false },
    });
    expect(f.configuration().config?.["shell_environment_policy"]).toEqual({
      inherit: "core",
      ignore_default_excludes: false,
    });
    expect(f.configuration().config).not.toHaveProperty("profile");
    expect(f.configuration().config).not.toHaveProperty("profiles");
    const serialized = JSON.stringify(f.configuration().config);
    expect(serialized).not.toContain("synthetic-tool");
    expect(serialized).not.toContain("synthetic-profile-tool");
    expect(serialized).not.toContain("writable_roots");
  });

  test("rejects Codex override aliases before policy runtime setup", async () => {
    for (const codexOverrides of [
      { "features.plugins": true },
      { features: { '"apps"': true } },
      {
        profile: "selected",
        profiles: { selected: { "features.apps": true } },
      },
    ]) {
      await using f = await setup({
        config: { codexOverrides },
      });
      await rejectsBeforeRuntime(f, "dotted or quoted Codex override keys");
    }
  });

  test("leaves quoted model-provider names in the native configuration", async () => {
    const provider = "synthetic.provider";
    await using f = await setup({
      config: {
        codexOverrides: {
          model_provider: provider,
          model_providers: {
            [provider]: {
              name: "Synthetic provider",
              base_url: "https://example.invalid/v1",
              wire_api: "responses",
            },
          },
        },
      },
    });
    await f.generate();
    expect(f.configuration().config?.["model_provider"]).toBe(provider);
    expect(f.configuration().config).not.toHaveProperty("model_providers");
  });

  test("retains an explicit plugin selection without persisting its location", async () => {
    await using f = await setup({ config: { pluginPath: PLUGIN_ROOT } });
    const draft = await f.generate();
    expect(draft.customPlugin).toBe(true);
    expect(draft.pluginPath).toBe(resolve(PLUGIN_ROOT));
    const manifest = await policyCheckpoint(f);
    expect(manifest["customPlugin"]).toBe(true);
    expect(manifest).not.toHaveProperty("pluginPath");
  });

  test("keeps knowledge-base context with private review artifacts and removes it afterward", async () => {
    await using f = await setup();
    const context = join(f.root, "architecture.md");
    await writeFile(context, "The synthetic service is private.\n");
    await f.generate({ knowledgeBasePaths: [context] });
    const extracted = f.configuration().env?.["CODEX_SECURITY_KNOWLEDGE_BASE"];
    expect(extracted).toBeDefined();
    expect(dirname(extracted!)).toBe(f.outputDir);
    expect(f.threads[0]!.additionalDirectories).toContain(extracted);
    expect(
      f.prompts.every((prompt) => prompt.includes(JSON.stringify(extracted))),
    ).toBe(true);
    await expect(readFile(extracted!)).rejects.toThrow();
    expect(await readdir(f.repository)).toEqual([]);
  });

  test.each(["architecture", "threat_model"] as const)(
    "enforces priced policy usage despite an unpriced remainder in %s",
    async (crossingStage) => {
      const costs: number[] = [];
      const f = await setup({
        config: { codexOverrides: { model: "gpt-5.6-sol" } },
        stream: async function* (stage, signal) {
          if (stage !== crossingStage) {
            yield* policyEvents(stage);
            return;
          }
          const directory = join(f.root, "codex-home", "sessions");
          await mkdir(directory, { recursive: true });
          const thread = `policy-${stage}`;
          const input = stage === "architecture" ? 1_200 : 1_000;
          for (const [id, model, parent, inputTokens] of [
            [thread, "gpt-5.6-sol", undefined, input],
            ["unpriced-policy-worker", "synthetic-unpriced-model", thread, 100],
          ] as const) {
            await writeFile(
              join(directory, `${id}.jsonl`),
              [
                JSON.stringify({
                  type: "session_meta",
                  payload: {
                    id,
                    ...(parent === undefined
                      ? {}
                      : { parent_thread_id: parent }),
                  },
                }),
                JSON.stringify({ type: "turn_context", payload: { model } }),
                JSON.stringify({
                  type: "event_msg",
                  payload: {
                    type: "token_count",
                    info: {
                      total_token_usage: {
                        input_tokens: inputTokens,
                        output_tokens: 0,
                      },
                    },
                  },
                }),
                "",
              ].join("\n"),
            );
          }
          yield { type: "thread.started", thread_id: thread };
          await new Promise<void>((resolve) => {
            if (signal.aborted) resolve();
            else
              signal.addEventListener("abort", () => resolve(), { once: true });
          });
          throw signal.reason;
        },
      });
      const keepAlive = setTimeout(() => {}, 10_000);
      try {
        await expect(
          f.security.generatePolicy(f.repository, {
            outputDir: f.outputDir,
            maxCostUsd: 0.0045,
            signal: AbortSignal.timeout(5_000),
            onCost: (cost) => costs.push(cost.estimatedUsd),
          }),
        ).rejects.toThrow("exceeded its $0.0045 cost limit");
        expect(f.threads).toHaveLength(
          crossingStage === "architecture" ? 1 : 2,
        );
        if (crossingStage === "architecture") expect(costs).toEqual([]);
        else {
          expect(costs.length).toBeGreaterThan(0);
          for (const cost of costs) expect(cost).toBeCloseTo(0.0008, 12);
        }
        if (crossingStage === "threat_model") {
          expect(
            await readFile(join(f.outputDir, "project-spec.md"), "utf8"),
          ).toContain("src/service.ts:1");
        }
      } finally {
        clearTimeout(keepAlive);
        await f.security.close();
      }
    },
  );

  test("keeps unknown cache writes scoped to their policy stage in telemetry", async () => {
    const observed: OperationTelemetryEvent[] = [];
    await using f = await setup();
    await writeSession(
      f.runtime.codexHome,
      "policy-worker",
      basicUsage(1_000, 0),
      { parent: "policy-architecture" },
    );
    const result = await f.generate({
      onTelemetry: (event) => observed.push(event),
    });
    expect(result.cost?.inputTokens).toBe(1_300);
    expect(result.cost?.cacheWriteInputTokensReported).toBe(false);
    expect(observed.at(-1)?.measurement?.cost?.estimatedUsdRange).toEqual(
      result.cost?.estimatedUsdRange,
    );
  });

  test("enforces one cost budget across stages and preserves completed evidence", async () => {
    await using f = await setup();
    const observed: OperationTelemetryEvent[] = [];
    const result = f.generate({
      maxCostUsd: 0.001,
      onTelemetry: (event) => observed.push(event),
    });
    await expect(result).rejects.toBeInstanceOf(CodexSecurityError);
    await expect(result).rejects.toMatchObject({
      name: CodexSecurityError.name,
      message: `Security-policy generation exceeded its $0.001 cost limit; partial output remains at ${f.outputDir}.`,
    });
    expect(f.threads).toHaveLength(2);
    expect(
      await readFile(join(f.outputDir, "project-spec.md"), "utf8"),
    ).toContain("src/service.ts:1");
    expect(await readdir(f.repository)).toEqual([]);
    const saved = await readOperationTelemetry(join(f.root, "state"));
    expect(saved.parseFailures).toBe(0);
    expect(observed.map((event) => event.type)).toEqual([
      "attempt_started",
      "attempt_finished",
    ]);
    expect(observed[1]).toMatchObject({
      command: "policy",
      outcome: "failed",
      failureCategory: "budget",
    });
    expect(saved.events.map((event) => event.eventId)).toEqual(
      observed.map((event) => event.eventId),
    );
    expect(saved.events.at(-1)).toEqual(observed.at(-1));
  });

  test("a reasoning-only update preserves usage without repeating cost", async () => {
    const firstCost = Promise.withResolvers<void>();
    const onCost = mock(() => firstCost.resolve());
    await using f = await setup({
      stream: async function* (stage) {
        for await (const event of policyEvents(stage)) {
          if (stage === "architecture" && event.type === "turn.completed") {
            await firstCost.promise;
            event.usage.reasoning_output_tokens = 4;
          }
          yield event;
        }
      },
    });
    await writeSession(f.runtime.codexHome, "policy-architecture", {
      ...basicUsage(100, 10),
      cache_write_input_tokens: 0,
    });
    const onTelemetry = mock();
    await f.generate({ onCost, onTelemetry });
    expect(onCost).toHaveBeenCalledTimes(3);
    expect(
      onTelemetry.mock.lastCall?.[0].measurement.usage.reasoning_output_tokens,
    ).toBe(4);
  });

  test.each([false, true])("policy budget, read denied %p", async (deny) => {
    let interruptedStage: SecurityPolicyStage | undefined;
    await using f = await setup({
      stream: async function* (stage, signal) {
        yield { type: "thread.started", thread_id: `policy-${stage}` };
        yield { type: "turn.started" };
        if (!signal.aborted) await once(signal, "abort");
        interruptedStage = stage;
        throw signal.reason;
      },
    });
    await writeSession(
      f.runtime.codexHome,
      "policy-architecture",
      basicUsage(3_000, 0),
    );
    const worker = await writeSession(
      f.runtime.codexHome,
      "policy-worker",
      {},
      { parent: "policy-architecture", archived: true },
    );
    const open = filesystem.open;
    using _opening = spyOn(filesystem, "open").mockImplementation(
      async (...args: Parameters<typeof open>) => {
        if (deny && args[0] === worker)
          throw Object.assign(new Error("Worker read denied"), {
            code: "EACCES",
            syscall: "open",
          });
        return open(...args);
      },
    );
    const costs = mock();
    const observed: OperationTelemetryEvent[] = [];
    const cancellation = new AbortController();
    const timeout = setTimeout(
      () => cancellation.abort(new Error("Policy budget was not enforced.")),
      5_000,
    );
    try {
      await expect(
        f.generate({
          maxCostUsd: 0.004,
          signal: cancellation.signal,
          onCost: costs,
          onTelemetry: (event) => observed.push(event),
        }),
      ).rejects.toThrow(
        deny ? "Worker read denied" : "exceeded its $0.004 cost limit",
      );
      expect(interruptedStage).toBe("architecture");
      expect(f.threads).toHaveLength(1);
      expect(costs).not.toHaveBeenCalled();
      expect(observed.at(-1)).toMatchObject({
        command: "policy",
        outcome: "failed",
        failureCategory: deny ? "execution" : "budget",
        measurement: { coverage: "partial", usage: { input_tokens: 3_000 } },
      });
      await expect(
        readFile(join(f.outputDir, "project-spec.md")),
      ).rejects.toMatchObject({ code: "ENOENT" });
      expect(await readdir(f.repository)).toEqual([]);
    } finally {
      clearTimeout(timeout);
    }
  });

  test("optional observer failures do not stop policy generation", async () => {
    await using f = await setup();
    const errors: string[] = [];
    const fail = throwing("optional observer");
    const result = await f.generate({
      onStage: fail,
      onCost: fail,
      onOutputDirReady: fail,
      onObserverError: (observer) => errors.push(observer),
    });
    expect(result.content).toBe(POLICY);
    expect(errors).toContain("onStage");
    expect(errors).toContain("onCost");
    expect(errors).toContain("onOutputDirReady");
  });

  test("optional cost-tracking failures preserve the generated policy", async () => {
    await using f = await setup();
    await writeFile(join(f.root, "codex-home", "sessions"), "not a directory");
    const warnings: string[] = [];
    const costs = mock();
    const observed: OperationTelemetryEvent[] = [];
    const result = await f.generate({
      onWarning: (warning) => warnings.push(warning),
      onCost: costs,
      onTelemetry: (event) => observed.push(event),
    });
    expect(result.content).toBe(POLICY);
    expect(result.cost).toBeNull();
    expect(costs).not.toHaveBeenCalled();
    expect(observed.at(-1)).toMatchObject({
      outcome: "completed",
      measurement: {
        coverage: "partial",
        usage: { input_tokens: 300, output_tokens: 30 },
      },
    });
    expect(warnings.some((warning) => warning.includes("track"))).toBe(true);
  });

  test.each([false, true])(
    "requires complete policy receipt coverage for an explicit budget (gap: %p)",
    async (gap) => {
      for (const limited of [false, true]) {
        const f = await setup({
          config: { codexOverrides: { model: "gpt-5.6-sol" } },
          stream: async function* (stage) {
            const thread = `policy-${stage}`;
            const directory = join(f.root, "codex-home", "sessions");
            await mkdir(directory, { recursive: true });
            await writeFile(
              join(directory, `${thread}.jsonl`),
              [
                { type: "session_meta", payload: { id: thread } },
                ...[
                  ["first", 100, 100],
                  ["third", 50, gap ? 180 : 150],
                ].map(([id, input, cumulative]) => ({
                  type: "token_usage_record",
                  payload: {
                    thread_id: thread,
                    response_id: id,
                    model: "gpt-5.6-sol",
                    usage: { input_tokens: input, output_tokens: 0 },
                    thread_token_usage: {
                      input_tokens: cumulative,
                      output_tokens: 0,
                    },
                  },
                })),
              ]
                .map((event) => JSON.stringify(event))
                .join("\n") + "\n",
            );
            for await (const event of policyEvents(stage)) {
              yield event.type === "turn.completed"
                ? ({ ...event, usage: null } as unknown as typeof event)
                : event;
            }
          },
        });
        try {
          const result = f.security.generatePolicy(f.repository, {
            outputDir: f.outputDir,
            ...(limited ? { maxCostUsd: 1 } : {}),
          });
          if (limited && gap) {
            await expect(result).rejects.toThrow(
              "Could not verify the requested policy-generation cost limit",
            );
            expect(f.threads).toHaveLength(1);
          } else {
            const completed = await result;
            expect(completed.content).toBe(POLICY);
            expect(completed.cost?.inputTokens).toBe(450);
            expect(completed.cost?.coverage).toBe(gap ? "partial" : undefined);
          }
        } finally {
          await f.security.close();
        }
      }
    },
  );

  test("keeps both stages' usage when the second stream fails after completion", async () => {
    await using f = await setup({
      stream: async function* (stage) {
        yield* policyEvents(stage);
        if (stage === "threat_model") throw new Error("stream cleanup failed");
      },
    });
    const observed: OperationTelemetryEvent[] = [];
    await expect(
      f.generate({ onTelemetry: (event) => observed.push(event) }),
    ).rejects.toThrow("stream cleanup failed");
    expect(observed.at(-1)).toMatchObject({
      outcome: "failed",
      measurement: {
        coverage: "complete",
        threadCount: 2,
        usage: { input_tokens: 200, output_tokens: 20 },
        cost: { estimatedUsd: 0.0016 },
      },
    });
  });

  test("allows unavailable usage unless an explicit cost limit needs verification", async () => {
    for (const limited of [false, true]) {
      const observed: OperationTelemetryEvent[] = [];
      await using f = await setup({
        stream: async function* (stage) {
          for await (const event of policyEvents(stage)) {
            if (event.type === "turn.completed") {
              throw new TypeError(
                "Cannot read properties of null (reading 'cache_write_input_tokens')",
              );
            }
            yield event;
          }
        },
      });
      const result = f.generate({
        ...(limited ? { maxCostUsd: 1 } : {}),
        onTelemetry: (event) => observed.push(event),
      });
      if (limited) await expect(result).rejects.toThrow("cost limit");
      else expect((await result).cost).toBeNull();
      expect(observed.at(-1)).toMatchObject({
        command: "policy",
        outcome: limited ? "failed" : "completed",
        ...(limited ? { failureCategory: "execution" } : {}),
      });
    }
  });

  test("uses scan reconnect handling and rejects definitive access failures", async () => {
    const warnings: string[] = [];
    await using f = await setup({
      stream: async function* (stage) {
        yield {
          type: "error",
          message: "Reconnecting... 1/5 (connection reset)",
        };
        yield* policyEvents(stage);
      },
    });
    expect(
      (await f.generate({ onWarning: (warning) => warnings.push(warning) }))
        .content,
    ).toBe(POLICY);
    expect(warnings).toHaveLength(3);

    await using denied = await setup({
      stream: async function* () {
        yield {
          type: "error",
          message: "Reconnecting... 1/5 (HTTP 403 Forbidden)",
        };
        throw new Error("Must fail before retrying");
      },
    });
    await expect(
      denied.security.generatePolicy(denied.repository, {
        outputDir: denied.outputDir,
      }),
    ).rejects.toThrow("403 Forbidden");
  });

  test("rejects incomplete and invalid model responses", async () => {
    for (const [response, message] of [
      ["incomplete", "before the turn completed"],
      ["invalid", "invalid document"],
      ["empty", "returned an empty document"],
    ] as const) {
      await using f = await setup({
        stream: async function* (stage) {
          if (response === "empty") {
            yield* policyEvents(stage, {
              ...stageResult(stage),
              markdown: " \n",
            });
            return;
          }
          yield { type: "thread.started", thread_id: "policy-failed" };
          if (response === "invalid") {
            yield completedMessage("result", "not JSON");
            yield completedTurn({ input_tokens: 0, output_tokens: 0 });
          }
        },
      });
      await expect(f.generate()).rejects.toThrow(message);
      expect(await readdir(f.repository)).toEqual([]);
    }
  });

  test("stops when source inspection is blocked instead of synthesizing a policy", async () => {
    await using f = await setup({
      stream: (stage) =>
        policyEvents(stage, {
          ...stageResult(stage),
          blockedReason: "The source-inspection sandbox could not start.",
        }),
    });
    await expect(f.generate()).rejects.toThrow(
      "source-inspection sandbox could not start",
    );
    expect(f.threads).toHaveLength(1);
    expect(await readdir(f.outputDir)).toContain("project-spec.md");
    expect(await readdir(f.outputDir)).not.toContain("policy-draft.json");
    expect(await readdir(f.repository)).toEqual([]);
  });

  test("cancels through AbortSignal without writing source", async () => {
    const controller = new AbortController();
    await using f = await setup({
      stream: async function* (stage) {
        yield { type: "thread.started", thread_id: `policy-${stage}` };
        controller.abort(new Error("cancel"));
        yield* policyEvents(stage);
      },
    });
    await expect(f.generate({ signal: controller.signal })).rejects.toThrow(
      "interrupted",
    );
    expect(await readdir(f.repository)).toEqual([]);
  });

  test("close cancels an owner-question callback even if it never settles", async () => {
    await using f = await setup();
    const waiting = Promise.withResolvers<void>();
    let promptSignal: AbortSignal | undefined;
    const generation = f.generate({
      answerQuestions: (_questions, signal) => {
        promptSignal = signal;
        waiting.resolve();
        return new Promise(() => {});
      },
    });
    const interrupted = generation.catch((e: unknown) => e);
    await waiting.promise;
    await f.security.close();
    expect(await interrupted).toMatchObject({
      message: expect.stringContaining("interrupted"),
    });
    expect(promptSignal?.aborted).toBe(true);
    expect(f.threads).toHaveLength(1);
    expect(await readdir(f.repository)).toEqual([]);
    expect(await readdir(f.outputDir)).not.toContain("policy-draft.json");
  });
});
