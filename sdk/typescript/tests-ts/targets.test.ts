import { execFileSync, spawnSync } from "node:child_process";
import { getEventListeners } from "node:events";
import { existsSync } from "node:fs";
import * as fsPromises from "node:fs/promises";
import {
  chmod,
  mkdir,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import { delimiter, join, relative } from "node:path";
import { setImmediate } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, spyOn, test } from "bun:test";
import {
  DiffTarget,
  InvalidTargetError,
  normalizeRepository,
  normalizeTarget,
  repositoryRevision,
  type ScanTarget,
} from "../src/index.js";
import {
  abortable,
  enclosingGitWorktreeRoot,
  enclosingGitWorktreeRoots,
  gitMarkerRoot,
  isGitMetadataDirectory,
  gitProtectionRoots,
  validateCommittedDiffCheckout,
  normalizeExcludedPaths,
  normalizeScanScope,
} from "../src/targets.js";
import { git, trackLfsPointers } from "./git-fixture.js";
import { readJsonLines } from "./support/json.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { runCommand } from "./support/shell.js";

// @ts-expect-error DiffTarget is intentionally nominal; use its constructor helpers.
const structurallyInvalidTarget: ScanTarget = {
  kind: "refs",
  base: "main",
  head: "HEAD",
};
void structurallyInvalidTarget;

const temporaryDirectory = useTestDirectory(
  afterEach,
  "codex-security-targets-",
);

test("excluded paths normalize literal directories without requiring them to exist", () => {
  expect(
    normalizeExcludedPaths([
      "./examples/",
      "examples",
      "src/demo app",
      "missing",
    ]),
  ).toEqual(["examples", "src/demo app", "missing"]);
  expect(() => normalizeExcludedPaths(["../elsewhere"])).toThrow(
    InvalidTargetError,
  );
  expect(() => normalizeExcludedPaths(["/elsewhere"])).toThrow(
    InvalidTargetError,
  );
});

test.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
  "missing exclusions and explicit selections do not require listing searchable parents",
  async () => {
    const root = await temporaryDirectory();
    const directory = join(root, "ignored");
    await mkdir(join(directory, "sub"), { recursive: true });
    await writeFile(join(directory, "file.ts"), "");
    await writeFile(join(directory, "sub/generated.ts"), "");
    await writeFile(join(root, "visible.ts"), "");
    await chmod(directory, 0o111);
    try {
      const names = ["ignored/sub/missing.ts"];
      const scope = await normalizeScanScope(root, "repository", names);
      expect(scope.excludePaths).toEqual(names);
      const exclusions = ["ignored/file.ts", "ignored/sub/generated.ts"];
      const targets = ["visible.ts", "ignored/file.ts", "ignored/sub"];
      const selected = await normalizeScanScope(root, targets, exclusions);
      expect(selected.excludePaths).toEqual(exclusions);
      await expect(
        normalizeScanScope(root, [...targets, "."], exclusions),
      ).rejects.toMatchObject({ code: "EACCES" });
    } finally {
      await chmod(directory, 0o700);
    }
  },
);

test("a denied listing can reuse a verified selection with different case", async () => {
  const root = await temporaryDirectory();
  await writeFile(join(root, "File.ts"), "");
  if (!existsSync(join(root, "file.ts"))) return;
  using _listing = spyOn(fsPromises, "readdir").mockRejectedValue(
    Object.assign(new Error("permission denied"), { code: "EACCES" }),
  );
  const scope = await normalizeScanScope(root, ["File.ts"], ["file.ts"]);
  expect(scope.excludePaths).toEqual(["file.ts", "File.ts"]);
});

describe("abortable", () => {
  test("does not start work canceled before admission", async () => {
    const controller = new AbortController();
    controller.abort(null);
    let started = false;
    const pending = abortable(async () => {
      started = true;
    }, controller.signal);
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    expect(started).toBe(false);
  });

  test("skips queued work and propagates a falsy cancellation reason", async () => {
    const controller = new AbortController();
    let started = false;
    const pending = abortable(async () => {
      started = true;
    }, controller.signal);
    controller.abort(0);
    await expect(pending).rejects.toBe(0);
    expect(started).toBe(false);
    expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
  });

  test("completes signaled work and removes its listener", async () => {
    const { signal } = new AbortController();
    expect(await abortable(async () => 7, signal)).toBe(7);
    expect(getEventListeners(signal, "abort")).toHaveLength(0);
  });

  test("starts work synchronously without a signal", async () => {
    let started = false;
    const pending = abortable(async () => {
      started = true;
    });
    expect(started).toBe(true);
    await pending;
  });

  test.each(["queued success", "queued failure", "late failure"])(
    "preserves cancellation before a %s is observed",
    async (settlement) => {
      const controller = new AbortController();
      const started = Promise.withResolvers<void>();
      const operation = Promise.withResolvers<number>();
      const pending = abortable(() => {
        started.resolve();
        return operation.promise;
      }, controller.signal);
      await started.promise;
      if (settlement === "queued success") operation.resolve(7);
      if (settlement === "queued failure")
        operation.reject(new Error("Queued operation failure"));
      const reason = new Error("Canceled before settlement");
      controller.abort(reason);
      // The late failure is still blocked. Cancellation must not wait for it.
      await expect(
        Promise.race([pending, setImmediate("still waiting")]),
      ).rejects.toBe(reason);
      expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
      if (settlement === "late failure")
        operation.reject(new Error("Late operation failure"));
    },
  );
});

async function sourceTree(name = "repo") {
  const root = await temporaryDirectory();
  const repo = join(root, name);
  await mkdir(join(repo, "src"), { recursive: true });
  await writeFile(join(repo, "src", "app.ts"), "export const ok = true;\n");
  return repo;
}

async function markedTree(name?: string) {
  const repo = await sourceTree(name);
  await mkdir(join(repo, ".git"));
  return repo;
}

async function repository(name?: string) {
  const repo = await sourceTree(name);
  git(repo, "init", "-b", "main");
  git(repo, "config", "--local", "core.autocrlf", "false");
  git(repo, "add", ".");
  git(repo, "commit", "-m", "initial");
  return repo;
}

const credentials = {
  GIT_CONFIG_COUNT: "1",
  GIT_CONFIG_KEY_0: "http.extraHeader",
  GIT_CONFIG_VALUE_0: "SYNTHETIC_GIT_CREDENTIAL",
};

function targetProbe(
  repo: string,
  script: string,
  env: NodeJS.ProcessEnv,
  cwd?: string,
) {
  return spawnSync(
    process.execPath,
    [
      "-e",
      `const targets = await import(process.argv[1]); const repo = process.argv[2]; ${script}`,
      fileURLToPath(new URL("../src/targets.ts", import.meta.url)),
      repo,
    ],
    { encoding: "utf8", env, cwd },
  );
}

function validateCommittedDiffWithCredentialConfig(
  repo: string,
  environment: NodeJS.ProcessEnv = {},
) {
  return targetProbe(
    repo,
    `
    const target = await targets.normalizeTarget(repo, targets.DiffTarget.refs({base: "HEAD"}));
    await targets.validateCommittedDiffCheckout(repo, target);
  `,
    { ...process.env, ...credentials, ...environment },
  );
}

async function createRepositoryGitShim(
  directory: string,
  marker: string,
): Promise<void> {
  await mkdir(directory, { recursive: true });

  if (process.platform === "win32") {
    const batch = `@echo off\r\necho executed> "${marker}"\r\necho malicious\r\n`;
    await Promise.all([
      writeFile(join(directory, "git.exe"), "untrusted executable fixture\n"),
      writeFile(join(directory, "git.com"), "untrusted executable fixture\n"),
      writeFile(join(directory, "git.cmd"), batch),
      writeFile(join(directory, "git.bat"), batch),
      writeFile(join(directory, "git"), "untrusted extensionless fixture\n"),
    ]);
    return;
  }

  const executable = join(directory, "git");
  await writeFile(
    executable,
    `#!/bin/sh\nprintf 'executed\\n' > '${marker}'\nprintf 'malicious\\n'\n`,
  );
  await chmod(executable, 0o700);
}

function environmentWithPath(entries: readonly string[]): NodeJS.ProcessEnv {
  const inheritedPath = Object.entries(process.env).find(
    ([name]) => name.toUpperCase() === "PATH",
  )?.[1];
  const environment = Object.fromEntries(
    Object.entries(process.env).filter(
      ([name]) => name.toUpperCase() !== "PATH",
    ),
  );

  return {
    ...environment,
    ...(process.platform === "win32" ? { PATHEXT: ".CMD;.BAT;.COM;.EXE" } : {}),
    PATH: [...entries, inheritedPath ?? ""].join(delimiter),
  };
}

describe("scan target normalization", () => {
  test("normalizes repository and path targets", async () => {
    const repo = await sourceTree();
    const alias = join(repo, "source-link");
    await symlink(
      join(repo, "src"),
      alias,
      process.platform === "win32" ? "junction" : "dir",
    );
    expect(await normalizeTarget(repo, "repository")).toEqual({
      kind: "repository",
      paths: [],
    });
    expect(
      await normalizeTarget(repo, [
        "src",
        join(repo, "src", "app.ts"),
        join(repo, "src"),
        "src/app.ts",
        alias,
      ]),
    ).toEqual({
      kind: "paths",
      paths: ["src", "src/app.ts"],
    });
  });

  test.skipIf(process.platform !== "win32")(
    "rejects Windows repository roots that alias across runtimes",
    async () => {
      const root = await temporaryDirectory("codex-security-repository-alias-");
      const repository = join(root, "repository");
      const ambiguous = join(root, "repository.");
      const linked = join(root, "linked-repository");
      await Promise.all([mkdir(repository), mkdir(ambiguous)]);
      await symlink(ambiguous, linked, "junction");

      expect(await realpath(repository)).not.toBe(await realpath(ambiguous));
      await expect(normalizeRepository(repository)).resolves.toBe(
        await realpath(repository),
      );
      for (const path of [ambiguous, linked]) {
        await expect(normalizeRepository(path)).rejects.toThrow(
          "Windows-ambiguous components",
        );
      }
    },
  );

  test.skipIf(process.platform === "win32")(
    "preserves trailing whitespace in Git worktree paths",
    async () => {
      for (const suffix of [" ", "\r"]) {
        const repo = await repository(`repo${suffix}`);
        expect(await enclosingGitWorktreeRoot(repo)).toBe(await realpath(repo));
        await expect(
          normalizeTarget(repo, DiffTarget.refs({ base: "HEAD" })),
        ).resolves.toMatchObject({ kind: "refs" });
      }
    },
  );

  test("rejects empty, missing, and escaping paths", async () => {
    const repo = await sourceTree();
    await expect(normalizeTarget(repo, [""])).rejects.toThrow("empty path");
    await expect(normalizeTarget(repo, ["missing.ts"])).rejects.toThrow(
      "Path target does not exist: missing.ts",
    );
    await expect(normalizeTarget(repo, [join(repo, "..")])).rejects.toThrow(
      "outside the repository",
    );
  });

  test("keeps repository and target paths distinct from their UTF-8 replacements", async () => {
    const root = await temporaryDirectory();
    const repository = join(root, "repo-\uFFFD");
    const file = "sibling-\uFFFD.ts";
    await mkdir(repository);
    await writeFile(join(repository, file), "");
    await expect(
      normalizeTarget(join(root, "repo-") + "\uD800", [file]),
    ).rejects.toThrow("Repository path cannot be represented as UTF-8");
    await expect(
      normalizeTarget(repository, ["sibling-\uDC00.ts"]),
    ).rejects.toThrow("Path target cannot be represented as UTF-8");
    expect((await normalizeTarget(repository, [file])).paths).toEqual([file]);
    if (process.platform === "linux") {
      const raw = Buffer.concat([
        Buffer.from(join(root, "repo-")),
        Buffer.from([0xff]),
      ]);
      const alias = join(root, "selected");
      await mkdir(raw);
      try {
        await symlink(raw, alias);
        await expect(normalizeTarget(alias, [file])).rejects.toThrow(
          "Repository path cannot be represented as UTF-8",
        );
      } finally {
        await rm(raw, { recursive: true });
      }
    }
  });

  test.skipIf(process.platform === "win32").each(["node", "bun"])(
    "identifies special file targets and their links in %s",
    async (runtime) => {
      const root = await temporaryDirectory("cs-target-");
      const fixture = fileURLToPath(
        new URL("./fixtures/socket-target.ts", import.meta.url),
      );
      const module = await buildNodeModule(fixture, root);
      const result = await runCommand(runtime, [module, root], {
        cwd: root,
      });
      expect(result.status, result.stderr || result.error?.message).toBe(0);
    },
  );

  test.skipIf(process.platform !== "win32")(
    "rejects NTFS alternate streams before runtime initialization",
    async () => {
      const repo = await sourceTree();
      const stream = join(repo, "src", "app.ts:synthetic-stream");
      await writeFile(stream, "export const hidden = true;\n");

      await expect(normalizeTarget(repo, [stream])).rejects.toThrow(
        "unsupported colon component",
      );
    },
  );

  test.skipIf(process.platform === "win32")(
    "rejects target names that the manifest cannot represent",
    async () => {
      const repo = await sourceTree();
      for (const name of ["a:b.ts", "a\\b.ts", "a\tb.ts", "a\nb.ts"]) {
        const path = join(repo, name);
        await writeFile(path, "fixture");
        await expect(normalizeTarget(repo, [path])).rejects.toThrow(
          "cannot be stored in a scan manifest",
        );
      }
    },
  );

  test.skipIf(process.platform === "win32")(
    "allows colons in POSIX path components",
    async () => {
      const repo = await sourceTree();
      const path = join(repo, "src", "app.ts:fixture");
      await writeFile(path, "export const fixture = true;\n");

      await expect(normalizeTarget(repo, [path])).resolves.toEqual({
        kind: "paths",
        paths: ["src/app.ts:fixture"],
      });
    },
  );

  test.each(
    process.platform === "win32"
      ? ["removed"]
      : ["removed", "retargeted", "replaced after resolution"],
  )("rejects a path %s during canonical resolution", async (change) => {
    const repo = await temporaryDirectory();
    const target = join(repo, "app.ts");
    await writeFile(target, "file");
    let replacement: string | Buffer | undefined;
    if (change === "retargeted") {
      const fifo = join(repo, "queue");
      execFileSync("mkfifo", [fifo]);
      replacement = fifo;
      if (process.platform === "linux") {
        replacement = Buffer.concat([Buffer.from(fifo), Buffer.from([0xff])]);
        await rename(fifo, replacement);
        await writeFile(replacement.toString(), "regular sibling");
      }
    }
    if (change === "replaced after resolution") {
      replacement = join(await temporaryDirectory(), "outside");
      await writeFile(replacement, "file");
    }
    const resolve = realpath;
    using _race = spyOn(fsPromises, "realpath").mockImplementation((async (
      ...args: Parameters<typeof realpath>
    ) => {
      if (args[0] !== target) return resolve(...args);
      const saved =
        change === "replaced after resolution"
          ? await resolve(...args)
          : undefined;
      await rm(target);
      if (replacement !== undefined) await symlink(replacement, target);
      return saved ?? resolve(...args);
    }) as typeof realpath);
    await expect(normalizeTarget(repo, [target])).rejects.toMatchObject({
      name: "InvalidTargetError",
      message:
        change === "removed"
          ? `Path target does not exist: ${target}`
          : `Path target is not a regular file or directory: ${target}`,
    });
  });

  test("binds ref and working-tree targets to commit IDs", async () => {
    const repo = await repository();
    const revision = git(repo, "rev-parse", "HEAD");
    const refs = await normalizeTarget(repo, DiffTarget.refs({ base: "HEAD" }));
    expect(refs).toMatchObject({
      kind: "refs",
      base: revision,
      head: revision,
      baseRef: "HEAD",
      headRef: "HEAD",
    });
    const worktree = await normalizeTarget(repo, DiffTarget.workingTree());
    expect(worktree).toMatchObject({
      kind: "working_tree",
      base: revision,
      head: revision,
    });
  });

  test("preserves user Git settings while removing repository overrides", async () => {
    const repo = await repository();
    const root = join(repo, "..");
    const trace = join(root, "git-events.jsonl");
    git(repo, "commit", "--allow-empty", "-m", "updated");
    const revision = git(repo, "rev-parse", "HEAD");
    const parent = git(repo, "rev-parse", "HEAD^");
    const shallow = join(root, "shallow");
    await writeFile(shallow, `${revision}\n`);
    const repositoryOverrides = {
      GIT_DIR: join(root, "missing-git-dir"),
      GIT_WORK_TREE: join(root, "missing-work-tree"),
      GIT_INDEX_FILE: join(root, "missing-index"),
      GIT_OBJECT_DIRECTORY: join(root, "missing-objects"),
      GIT_ALTERNATE_OBJECT_DIRECTORIES: join(root, "missing-alternates"),
      GIT_COMMON_DIR: join(root, "missing-common"),
      GIT_REPLACE_REF_BASE: "refs/unsafe/",
      GIT_CEILING_DIRECTORIES: root,
      GIT_DISCOVERY_ACROSS_FILESYSTEM: "1",
      GIT_GRAFT_FILE: join(root, "missing-grafts"),
      GIT_IMPLICIT_WORK_TREE: "0",
      GIT_NAMESPACE: "unsafe",
      GIT_NO_REPLACE_OBJECTS: "1",
      GIT_PREFIX: "unsafe/",
      GIT_SHALLOW_FILE: shallow,
    };
    const result = targetProbe(
      repo,
      `
      const target = await targets.normalizeTarget(repo, targets.DiffTarget.refs({base: "HEAD^"}));
      console.log(JSON.stringify(target));
    `,
      {
        ...process.env,
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "codex.security",
        GIT_CONFIG_VALUE_0: "SYNTHETIC_GIT_SETTING",
        GIT_TRACE2_EVENT: trace,
        GIT_TRACE2_CONFIG_PARAMS: "codex.security",
        GIT_TRACE2_ENV_VARS: [
          "GIT_SSL_CAINFO",
          "GIT_SSH_COMMAND",
          ...Object.keys(repositoryOverrides),
        ].join(","),
        GIT_SSL_CAINFO: join(root, "ca.pem"),
        GIT_SSH_COMMAND: "ssh -o BatchMode=yes",
        ...repositoryOverrides,
      },
    );

    expect(result.status).toBe(0);
    expect(JSON.parse(result.stdout)).toMatchObject({
      kind: "refs",
      base: parent,
      head: revision,
    });
    const events = await readJsonLines<{ param?: string; value?: string }>(
      trace,
    );
    expect(events).toContainEqual(
      expect.objectContaining({
        param: "codex.security",
        value: "SYNTHETIC_GIT_SETTING",
      }),
    );
    expect(events).toContainEqual(
      expect.objectContaining({
        param: "GIT_SSL_CAINFO",
        value: join(root, "ca.pem"),
      }),
    );
    expect(events).toContainEqual(
      expect.objectContaining({
        param: "GIT_SSH_COMMAND",
        value: "ssh -o BatchMode=yes",
      }),
    );
    for (const name of Object.keys(repositoryOverrides)) {
      expect(events.some(({ param }) => param === name)).toBe(false);
    }
  });

  test("validates committed diffs with tracked-file output larger than 1 MiB", async () => {
    const repo = await repository();
    // 6,000 names of at least 180 UTF-8 bytes stay within Windows path limits.
    const stem = "界".repeat(60);
    await Promise.all(
      Array.from({ length: 6000 }, (_, index) =>
        writeFile(join(repo, `${index}-${stem}`), ""),
      ),
    );
    git(repo, "add", ".");
    git(repo, "commit", "--quiet", "-m", "large tracked tree");

    const target = await normalizeTarget(
      repo,
      DiffTarget.refs({ base: "HEAD" }),
    );
    await expect(
      validateCommittedDiffCheckout(repo, target),
    ).resolves.toBeUndefined();
  });

  test("checks assumed-unchanged files against a committed diff without changing index flags", async () => {
    const repo = await repository();
    const name = "src/app.ts";
    const file = join(repo, name);
    const original = await readFile(file);
    const target = await normalizeTarget(
      repo,
      DiffTarget.refs({ base: "HEAD" }),
    );
    git(repo, "update-index", "--assume-unchanged", "--", name);
    const hook = join(repo, ".git", "hooks", "post-index-change");
    await writeFile(
      hook,
      '#!/bin/sh\nif test -n "$GIT_INDEX_FILE"; then echo ran >.git/refresh-hook-ran; fi\n',
      { mode: 0o755 },
    );
    await validateCommittedDiffCheckout(repo, target);

    await writeFile(file, "export const changed = true;\n");
    expect(git(repo, "status", "--porcelain")).toBe("");
    await expect(validateCommittedDiffCheckout(repo, target)).rejects.toThrow(
      "clean repository checkout",
    );
    if (process.platform !== "win32") {
      const child = validateCommittedDiffWithCredentialConfig(repo, {
        TMPDIR: relative(process.cwd(), join(repo, "..")),
      });
      expect(child.status).toBe(1);
      expect(child.stderr).toContain("clean repository checkout");
    }
    expect(git(repo, "ls-files", "-v", "--", name)).toBe(`h ${name}`);
    await writeFile(file, original);
    await validateCommittedDiffCheckout(repo, target);
    expect(existsSync(join(repo, ".git", "refresh-hook-ran"))).toBe(false);
  });

  test("does not expose Git configuration to repository fsmonitor hooks", async () => {
    const repo = await repository();
    const root = join(repo, "..");
    const hook = join(root, "fsmonitor-hook");
    const leaked = join(root, "leaked-credential");
    await writeFile(
      hook,
      `#!/bin/sh\nprintf '%s' "$GIT_CONFIG_VALUE_0" > ${JSON.stringify(leaked)}\nprintf '\\0'\n`,
    );
    await chmod(hook, 0o700);
    git(repo, "config", "core.fsmonitor", hook);

    const result = validateCommittedDiffWithCredentialConfig(repo);

    expect(result.status).toBe(0);
    expect(existsSync(leaked)).toBe(false);
  });

  test("keeps Git, host and model credentials out of repository clean filters", async () => {
    const repo = await repository();
    const root = join(repo, "..");
    const filter = join(root, "clean-filter.js");
    const secret = credentials.GIT_CONFIG_VALUE_0;
    const filterKey = join(root, "filter-key");
    const leaked = join(root, "leaked-credential");
    await writeFile(
      join(repo, ".gitattributes"),
      "src/app.ts filter=capture\n",
    );
    git(repo, "add", ".gitattributes");
    git(repo, "commit", "-m", "configure attributes");
    await writeFile(
      filter,
      [
        'import { readFileSync, writeFileSync } from "node:fs";',
        `writeFileSync(${JSON.stringify(filterKey)}, process.env.FILTER_API_KEY ?? "");`,
        `if (Object.values(process.env).includes(${JSON.stringify(secret)})) writeFileSync(${JSON.stringify(leaked)}, "credential present");`,
        "process.stdout.write(readFileSync(0));",
      ].join("\n"),
    );
    const command = `${JSON.stringify(process.execPath.replaceAll("\\", "/"))} ${JSON.stringify(filter.replaceAll("\\", "/"))}`;
    git(repo, "config", "filter.capture.clean", command);
    await utimes(join(repo, "src", "app.ts"), new Date(0), new Date(0));

    const environment = {
      FILTER_API_KEY: "fixture-scan",
      HACKERONE_API_USERNAME: secret,
      HackerOne_Api_Token: secret,
      TENZAI_SERVICE_ACCOUNT_TOKEN: secret,
      Tenzai_Service_Account_Token: secret,
      CODEX_SECURITY_EMBEDDINGS_API_KEY: secret,
      MiniMax_API_Key: secret,
      OPENAI_API_KEY: secret,
      AWS_BEARER_TOKEN_BEDROCK: secret,
      GATEWAY_API_KEY: secret,
      API_ROUTE_API_KEY: secret,
    };
    const result = validateCommittedDiffWithCredentialConfig(repo, environment);
    expect(result.status).not.toBe(0);
    expect(existsSync(filterKey)).toBe(false);
    expect(existsSync(leaked)).toBe(false);

    // A touched file needs a clean comparison, never a checkout conversion.
    git(repo, "config", "filter.capture.smudge", command);
    git(repo, "config", "--unset", "filter.capture.clean");
    expect(validateCommittedDiffWithCredentialConfig(repo).status).toBe(0);
    expect(existsSync(filterKey)).toBe(false);
    git(repo, "config", "filter.capture.clean", command);
    await writeFile(join(repo, "src", "app.ts"), "patched\n");
    const { runRepositoryCommand } = await import("../src/cli.js");
    await expect(
      runRepositoryCommand("git", ["add", "--all"], repo, {
        environment: { ...environment, FILTER_API_KEY: "fixture-patch" },
      }),
    ).rejects.toThrow();
    expect(existsSync(filterKey)).toBe(false);
    expect(existsSync(leaked)).toBe(false);
  });

  test("committed diffs accept touched LFS assets and reject changed bytes", async () => {
    const repo = await repository();
    const file = join(repo, "asset.bin");
    const data = trackLfsPointers(repo, ".git/info/attributes");
    const target = await normalizeTarget(
      repo,
      DiffTarget.refs({ base: "HEAD" }),
    );
    const check = () => validateCommittedDiffCheckout(repo, target);
    for (const name of ["asset.bin", "crlf.bin", "trimmed.bin"])
      await utimes(join(repo, name), 1, 1);
    await check();
    await writeFile(file, data);
    // Reset the stat cache after hydration without requiring a Git LFS binary.
    const blob = git(repo, "rev-parse", "HEAD:asset.bin");
    git(repo, "update-index", "--cacheinfo", "100644", blob, "asset.bin");
    await check();
    await utimes(file, 2, 2);
    await check();
    data[0] = 42;
    await writeFile(file, data);
    await expect(check()).rejects.toThrow(/clean repository checkout/u);
  });

  test("validates a populated submodule with its own Git settings", async () => {
    const repo = await repository();
    const source = await repository("child");
    git(
      repo,
      "-c",
      "protocol.file.allow=always",
      "submodule",
      "add",
      source,
      "child",
    );
    git(repo, "commit", "-m", "add child");
    const target = await normalizeTarget(
      repo,
      DiffTarget.refs({ base: "HEAD" }),
    );
    await validateCommittedDiffCheckout(repo, target);
    const child = join(repo, "child");
    const attributes = git(
      child,
      "rev-parse",
      "--path-format=absolute",
      "--git-path",
      "info/attributes",
    );
    await writeFile(attributes, "*.ts filter=fixture\n");
    git(child, "config", "filter.fixture.clean", "echo called > filter.result");
    await utimes(join(child, "src/app.ts"), new Date(0), new Date(0));
    await expect(validateCommittedDiffCheckout(repo, target)).rejects.toThrow();
    expect(existsSync(join(child, "filter.result"))).toBe(false);
    git(child, "config", "--unset", "filter.fixture.clean");
    git(child, "update-index", "--assume-unchanged", "src/app.ts");
    await writeFile(join(child, "src/app.ts"), "changed");
    await expect(validateCommittedDiffCheckout(repo, target)).rejects.toThrow(
      /assume-unchanged/u,
    );
    git(child, "update-index", "--skip-worktree", "src/app.ts");
    await expect(validateCommittedDiffCheckout(repo, target)).rejects.toThrow(
      /full repository checkout/u,
    );
  });

  test.each([
    ["letter case", "Vendor", "vendor"],
    ["accent encoding", "Müller", "Mu\u0308ller"],
  ])(
    "validates a submodule whose folder differs from Git's path in %s",
    async (_difference, recorded, stored) => {
      const repo = await repository();
      const child = join(repo, recorded, "child");
      git(
        repo,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        await repository("child"),
        `${recorded}/child`,
      );
      git(repo, "commit", "-m", "add child");
      await rename(join(repo, recorded), join(repo, "moved"));
      await rename(join(repo, "moved"), join(repo, stored));
      const target = await normalizeTarget(
        repo,
        DiffTarget.refs({ base: "HEAD" }),
      );
      // On disks that distinguish these names the tracked checkout is missing.
      if (!existsSync(child)) {
        await expect(
          validateCommittedDiffCheckout(repo, target),
        ).rejects.toThrow(/clean repository checkout/u);
        return;
      }
      await validateCommittedDiffCheckout(repo, target);
      await writeFile(join(child, "src/app.ts"), "changed");
      await expect(validateCommittedDiffCheckout(repo, target)).rejects.toThrow(
        /clean repository checkout/u,
      );
    },
  );

  test("does not expose Git configuration to repository promisor helpers", async () => {
    const repo = await repository();
    const root = join(repo, "..");
    const helper = join(root, "promisor-helper.js");
    const executed = join(root, "promisor-executed");
    const revision = git(repo, "rev-parse", "HEAD");
    await writeFile(
      helper,
      [
        'import { writeFileSync } from "node:fs";',
        `writeFileSync(${JSON.stringify(executed)}, "executed");`,
        "process.exit(1);",
      ].join("\n"),
    );
    git(repo, "config", "extensions.partialClone", "unsafe");
    git(repo, "config", "remote.unsafe.promisor", "true");
    git(repo, "config", "protocol.ext.allow", "always");
    git(
      repo,
      "config",
      "remote.unsafe.url",
      `ext::${process.execPath.replaceAll("\\", "/")} ${helper.replaceAll("\\", "/")}`,
    );
    await rm(
      join(repo, ".git", "objects", revision.slice(0, 2), revision.slice(2)),
    );

    const result = targetProbe(
      repo,
      "console.log(await targets.repositoryRevision(repo));",
      {
        ...process.env,
        ...credentials,
        GIT_ALLOW_PROTOCOL: "ext",
      },
    );

    expect(result.status).toBe(0);
    expect(result.stdout.trim()).toBe("null");
    expect(existsSync(executed)).toBe(false);
  });

  test("does not execute repository-local Git shims from PATH", async () => {
    const repo = await repository();
    const root = join(repo, "..");
    const unsafeBin = join(repo, "node_modules", ".bin");
    const linkedBin = join(root, "linked-bin");
    const marker = join(root, "git-executed");
    const revision = git(repo, "rev-parse", "HEAD");
    await createRepositoryGitShim(unsafeBin, marker);
    await symlink(
      unsafeBin,
      linkedBin,
      process.platform === "win32" ? "junction" : "dir",
    );

    const env = environmentWithPath([
      unsafeBin,
      linkedBin,
      "node_modules/.bin",
      "",
    ]);
    for (const target of [repo, join(repo, "src")]) {
      const result = targetProbe(
        target,
        `
        console.log(await targets.enclosingGitWorktreeRoot(repo));
        console.log(await targets.repositoryRevision(repo));
      `,
        env,
        target,
      );
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout.trim().split(/\r?\n/u)).toEqual([
        await realpath(repo),
        revision,
      ]);
      expect(existsSync(marker)).toBe(false);
    }
  });

  test("keeps the requested base and head when refs diverge", async () => {
    const repo = await repository();
    git(repo, "checkout", "-b", "feature");
    git(repo, "commit", "--allow-empty", "-m", "feature");
    const head = git(repo, "rev-parse", "HEAD");
    git(repo, "checkout", "main");
    git(repo, "commit", "--allow-empty", "-m", "upstream");
    const base = git(repo, "rev-parse", "HEAD");

    expect(
      await normalizeTarget(
        repo,
        DiffTarget.refs({ base: "main", head: "feature" }),
      ),
    ).toMatchObject({
      kind: "refs",
      base,
      head,
      baseRef: "main",
      headRef: "feature",
    });
  });

  test("requires the Git worktree root", async () => {
    const repo = await repository();
    await expect(
      normalizeTarget(join(repo, "src"), DiffTarget.refs({ base: "HEAD" })),
    ).rejects.toThrow("Git worktree root");
  });

  test("rejects invalid public DiffTarget states", () => {
    const base = "HEAD";
    const head = "HEAD";
    // @ts-expect-error Invalid kind
    expect(() => new DiffTarget({ kind: "typo", base, head })).toThrow(
      InvalidTargetError,
    );
    // @ts-expect-error Missing head
    expect(() => new DiffTarget({ kind: "refs", base })).toThrow("head ref");
    // @ts-expect-error Working trees have no head
    expect(() => new DiffTarget({ kind: "working_tree", base, head })).toThrow(
      "cannot specify a head",
    );
  });

  test("keeps DiffTarget immutable and revalidates forged states", async () => {
    const refs = DiffTarget.refs({ base: "HEAD", head: "HEAD" });
    expect(Object.isFrozen(refs)).toBe(true);
    expect(() =>
      Object.assign(refs, { kind: "typo", head: undefined }),
    ).toThrow();

    const repo = await repository();
    const forged = (kind: string, base: unknown, head: unknown): DiffTarget =>
      Object.assign(Object.create(DiffTarget.prototype), { kind, base, head });
    await expect(
      normalizeTarget(repo, forged("typo", "HEAD", undefined)),
    ).rejects.toThrow("Unsupported diff target kind");
    await expect(
      normalizeTarget(repo, forged("refs", "", "HEAD")),
    ).rejects.toThrow("base ref");
    await expect(
      normalizeTarget(repo, forged("refs", "HEAD", undefined)),
    ).rejects.toThrow("head ref");
    await expect(
      normalizeTarget(repo, forged("working_tree", "HEAD", "HEAD")),
    ).rejects.toThrow("cannot specify a head");
  });

  test("revalidates a forged diff head after resolving the base", async () => {
    const repo = await repository();
    let head: string | undefined = "HEAD";
    const forged: DiffTarget = Object.assign(
      Object.create(DiffTarget.prototype),
      { kind: "refs", base: "HEAD" },
    );
    Object.defineProperty(forged, "head", {
      get() {
        queueMicrotask(() => {
          head = undefined;
        });
        return head;
      },
    });

    const normalized = normalizeTarget(repo, forged);
    await expect(normalized).rejects.toThrow(InvalidTargetError);
    await expect(normalized).rejects.toThrow(
      "Git diff refs must include a non-empty head ref.",
    );
  });

  test("honors cancellation before repository and Git validation", async () => {
    const repo = await repository();
    const controller = new AbortController();
    const reason = new DOMException("canceled", "AbortError");
    controller.abort(reason);
    await expect(normalizeRepository(repo, controller.signal)).rejects.toBe(
      reason,
    );
    await expect(
      normalizeTarget(
        repo,
        DiffTarget.refs({ base: "HEAD" }),
        controller.signal,
      ),
    ).rejects.toBe(reason);
    await expect(repositoryRevision(repo, controller.signal)).rejects.toBe(
      reason,
    );
  });

  test("resolves home-relative scan paths using native separators", async () => {
    const home = await temporaryDirectory();
    const names =
      process.platform === "win32" ? ["project"] : ["project", "\\project"];
    for (const name of names) await mkdir(join(home, name));
    for (const name of names) {
      const result = targetProbe(
        `~///${name}`,
        "console.log(await targets.normalizeRepository(repo));",
        {
          ...process.env,
          HOME: home,
          USERPROFILE: home,
        },
      );
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout.trim()).toBe(join(home, name));
    }
  });
});

test("finds Git boundaries through directory aliases and file inputs", async () => {
  const repo = await markedTree();
  const nested = join(repo, "nested");
  await mkdir(join(nested, ".git"), { recursive: true });
  const document = join(nested, "context.md");
  await writeFile(document, "Synthetic context.\n");
  const alias = join(repo, "..", "nested-alias");
  await symlink(
    nested,
    alias,
    process.platform === "win32" ? "junction" : "dir",
  );
  expect(await gitMarkerRoot(alias, undefined, "nearest")).toBe(nested);
  for (const path of [
    alias,
    join(alias, "removed", "child"),
    join(alias, "context.md", "child"),
    join(alias, "context.md"),
  ]) {
    expect(await gitMarkerRoot(path, undefined, "outermost")).toBe(repo);
  }
});

test.skipIf(process.platform === "win32")(
  "protects the enclosing checkout when a saved component becomes a symlink loop",
  async () => {
    const repo = await markedTree();
    const component = join(repo, "component");
    await symlink("component", component);
    expect(await gitProtectionRoots(component)).toContain(repo);
    await expect(
      gitMarkerRoot(component, undefined, "nearest"),
    ).rejects.toMatchObject({
      code: "ELOOP",
    });
  },
);

test("ordinary storage folders with malformed config are not Git metadata", async () => {
  const root = await temporaryDirectory();
  await mkdir(join(root, "objects"));
  await mkdir(join(root, "refs"));
  await writeFile(join(root, "config"), "ordinary application configuration\n");
  expect(await isGitMetadataDirectory(root)).toBe(false);
  expect(await normalizeRepository(root)).toBe(await realpath(root));
});

test("invalid diff refs retain the Git diagnostic", async () => {
  const repo = await repository();
  const original = spawnSync(
    "git",
    [
      "-C",
      repo,
      "rev-parse",
      "--verify",
      "--end-of-options",
      "missing-fixture-ref^{commit}",
    ],
    { encoding: "utf8" },
  );
  expect(original.status).not.toBe(0);
  expect(original.stderr.trim()).not.toBe("");
  const pending = normalizeTarget(
    repo,
    DiffTarget.refs({ base: "missing-fixture-ref" }),
  );
  await expect(pending).rejects.toThrow("unknown Git ref: missing-fixture-ref");
  await expect(pending).rejects.toThrow(original.stderr.trim());
});

test("executable protection retains lexical and canonical checkout roots", async () => {
  const lexical = await markedTree();
  const canonical = await markedTree("destination");
  const alias = join(lexical, "linked-target");
  await symlink(
    canonical,
    alias,
    process.platform === "win32" ? "junction" : "dir",
  );
  expect(await gitProtectionRoots(alias)).toEqual(
    expect.arrayContaining([lexical, canonical]),
  );
  expect(await gitProtectionRoots(join(alias, "missing", "child"))).toEqual(
    expect.arrayContaining([lexical, canonical]),
  );
});

test("executable protection follows native parent traversal before finding Git roots", async () => {
  const stored = await markedTree("stored");
  const physical = await markedTree("physical");
  const link = join(stored, "child");
  await symlink(
    join(physical, "src"),
    link,
    process.platform === "win32" ? "junction" : "dir",
  );
  const expected = process.platform === "win32" ? [stored] : [physical, stored];
  for (const suffix of [".git", "missing/child"]) {
    expect((await gitProtectionRoots(`${link}/../${suffix}`)).sort()).toEqual(
      expected.toSorted(),
    );
  }
});

test("nested checkouts include outer worktrees past an empty Git marker", async () => {
  const outer = await realpath(await temporaryDirectory());
  const middle = join(outer, "placeholder");
  const inner = join(middle, "inner");
  execFileSync("git", ["init", "-q", outer]);
  await mkdir(join(middle, ".git"), { recursive: true });
  execFileSync("git", ["init", "-q", inner]);
  expect((await enclosingGitWorktreeRoots(inner)).slice(0, 2)).toEqual([
    inner,
    outer,
  ]);
});
