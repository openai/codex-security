import { resolvePluginSource, runWorkbench } from "../src/runtime.js";
import { strToU8, zipSync } from "fflate";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { Database } from "bun:sqlite";
import { captureCli } from "./support/cli-run.js";
import {
  appendFile,
  cp,
  mkdir,
  readFile,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, test, mock } from "bun:test";
import type { ScanOptions } from "../src/index.js";
import { main } from "../src/cli.js";
import { capture, dependencies } from "./cli-fixtures.js";
import { TestClient, mockWorkbench } from "./support/api-client.js";
import { preparedRuntime } from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { rejecting } from "./support/errors.js";
import {
  prepareKnowledgeBase,
  readKnowledgeBaseSnapshot,
} from "../src/knowledge-base.js";
import {
  restoreScanKnowledge,
  saveScanKnowledge,
  scanInputIdentity,
} from "../src/scan-inputs.js";
import { workbenchCommand } from "./support/workbench-command.js";
import { useTestPython } from "./support/python.js";

const pythonExecutable = useTestPython(false);

const { cleanup, temporaryDirectory } = createApiTestFixtures();
afterEach(cleanup);

async function register(repository: string, options: ScanOptions) {
  const home = await temporaryDirectory();
  const state = join(home, "state");
  const scanDir = join(home, "scan");
  await mkdir(scanDir, { mode: 0o700 });
  const python = pythonExecutable()!;
  const command = workbenchCommand(python, state);
  let scanId: string | undefined;
  await using client = TestClient.withDependencies({
    environment: { CODEX_SECURITY_STATE_DIR: state },
    prepareRuntime: async () => preparedRuntime(home),
    resolvePluginPython: async () => python,
    prepareOutputDir: async () => scanDir,
    createCodex: rejecting("Stop after registration"),
    async runWorkbench(_options, args, input) {
      const response = await command(args, input);
      if (args[0] === "register-cli-scan")
        scanId = response["scanId"] as string;
      return response;
    },
  });
  await expect(client.run(repository, options)).rejects.toThrow(
    "Stop after registration",
  );
  expect(scanId).toBeDefined();
  const onTurn = mock();
  return {
    scanId: scanId!,
    onTurn,
    args: ["scans", "rerun", scanId!, "--json"],
    deps: dependencies({
      currentDirectory: repository,
      onWorkbench: command,
      onTurn,
    }),
  };
}

test("rerun compares current instructions and knowledge with the SDK registration", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  await mkdir(repository);
  let context = root;
  if (process.platform !== "win32") {
    const physical = join(root, "physical");
    await mkdir(join(physical, "child"), { recursive: true });
    const link = join(root, "context");
    await symlink(join(physical, "child"), link);
    context = `${link}/..`;
    await writeFile(`${context}/architecture.md`, "Outside architecture.");
    await writeFile(join(root, "instructions.md"), "Other instructions.");
  }
  const document = `${context}/architecture.md`;
  const prompt = `${context}/instructions.md`;
  const selectedDocument = join(root, "architecture.md");
  await writeFile(selectedDocument, "Original architecture.");
  await writeFile(prompt, "Original instructions.");
  const { scanId, args, deps, onTurn } = await register(repository, {
    scanPrompt: "Original instructions.",
    knowledgeBasePaths: [document],
  });
  const missing = captureCli(main, "stderr");
  expect(await missing.run(args, deps)).toBe(2);
  expect(missing.text()).toContain("additional instructions");
  expect(onTurn).not.toHaveBeenCalled();

  const flags = [...args, "--scan-prompt-file", prompt];
  const same = captureCli(main, "stderr");
  expect(await same.run(flags, deps), same.text()).toBe(0);
  expect(same.text()).toContain("Starting a new scan");
  expect(same.text()).not.toContain("Changed inputs:");
  expect(onTurn).toHaveBeenCalledTimes(1);

  await writeFile(selectedDocument, "Current architecture.");
  await writeFile(prompt, "Current instructions.");
  const changed = captureCli(main, "stderr");
  expect(
    await changed.run([...flags, "--validation-prompt-file", prompt], deps),
    changed.text(),
  ).toBe(0);
  expect(onTurn.mock.calls.at(-1)?.[1]).toMatchObject({
    parentScanId: scanId,
    scanPrompt: "Current instructions.",
    validationPrompt: "Current instructions.",
    knowledgeBaseSnapshot: {
      documents: { "0-architecture.md.txt": "Current architecture." },
    },
  });
  expect(changed.text()).toContain(
    "Changed inputs: scan instructions, knowledge base",
  );
});

test("blank inline instructions allow rerun even if its notice fails", async () => {
  const { args, deps, onTurn } = await register(await temporaryDirectory(), {
    scanPrompt: " \n\t",
  });
  const stdout = capture();
  let attempted = false;
  const code = await main(
    args,
    stdout.stream,
    {
      write(value) {
        if (String(value).includes("Starting a new scan")) {
          attempted = true;
          throw new Error("Synthetic diagnostic sink failure");
        }
        return true;
      },
    },
    deps,
  );
  expect(attempted).toBe(true);
  expect(code).toBe(0);
  expect(onTurn).toHaveBeenCalledTimes(1);
  expect(JSON.parse(stdout.text())).toHaveProperty("manifest");
});

test.skipIf(process.platform === "win32")(
  "saved knowledge preserves a POSIX backslash filename through capture and restoration",
  async () => {
    const root = await temporaryDirectory();
    const directory = join(root, "documents");
    const scanDir = join(root, "scan");
    await mkdir(directory);
    await mkdir(scanDir);
    await writeFile(
      join(directory, "architecture\\v1.md"),
      "Original architecture.",
    );
    const captured = await readKnowledgeBaseSnapshot([directory]);
    await saveScanKnowledge(scanDir, captured);
    const restored = await restoreScanKnowledge(
      scanDir,
      root,
      scanInputIdentity(undefined, captured),
    );
    const staged = await prepareKnowledgeBase(restored, undefined, root);
    try {
      expect(
        await readFile(join(staged.path, "0-architecture\\v1.md.txt"), "utf8"),
      ).toBe("Original architecture.");
    } finally {
      await staged.cleanup();
    }
  },
);

test("saved knowledge cannot stage documents outside its input directory", async () => {
  const root = await temporaryDirectory();
  const scanDir = join(root, "scan");
  await mkdir(scanDir);
  const captured = {
    sources: [],
    protectedRoots: [],
    documents: { "../outside.txt": "Synthetic document." },
  };
  await saveScanKnowledge(scanDir, captured);
  await expect(
    restoreScanKnowledge(scanDir, root, scanInputIdentity(undefined, captured)),
  ).rejects.toThrow("plain filenames");
});

test("prompt files reject directories and links out of the source checkout", async () => {
  const repository = await temporaryDirectory();
  const external = await temporaryDirectory();
  const linked = join(repository, "linked");
  const file = join(external, "prompt.md");
  await writeFile(file, "Synthetic private instructions.");
  await symlink(
    external,
    linked,
    process.platform === "win32" ? "junction" : "dir",
  );
  await using client = TestClient.withDependencies({
    environment: { CODEX_SECURITY_STATE_DIR: join(external, "state") },
    prepareRuntime: rejecting("Runtime must not start"),
  });
  await expect(
    client.run(repository, { validationPromptFile: external }),
  ).rejects.toThrow("regular files");
  await expect(
    client.preflight(repository, {
      postScanPromptFile: join(linked, "prompt.md"),
    }),
  ).rejects.toThrow("repository directory links");
  const result = await client.preflight(repository, {
    scanPromptFile: file,
    validationPromptFile: file,
    postScanPromptFile: file,
  });
  expect(JSON.stringify(result)).not.toContain(
    "Synthetic private instructions.",
  );
  const missing = join(external, "missing.md");
  await expect(
    client.preflight(repository, {
      scanPrompt: "Inline scan.",
      scanPromptFile: missing,
      validationPrompt: "Inline validation.",
      validationPromptFile: missing,
      postScanPrompt: "Inline follow-up.",
      postScanPromptFile: missing,
    }),
  ).resolves.toMatchObject({ mode: "standard" });
});

test("SDK prompt files retain empty-file and deep-validation behavior", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  await mkdir(repository);
  const empty = join(root, "empty.md");
  const validation = join(root, "validation.md");
  await writeFile(empty, " \n");
  await writeFile(validation, "Validate the synthetic fixture.");
  await using client = TestClient.withDependencies({
    environment: {
      CODEX_HOME: join(root, "ambient"),
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
    },
  });
  await expect(
    client.preflight(repository, {
      scanPromptFile: empty,
      postScanPromptFile: empty,
    }),
  ).resolves.toMatchObject({ mode: "standard" });
  await expect(
    client.preflight(repository, { validationPromptFile: empty }),
  ).rejects.toThrow("The validation prompt must not be empty");
  await expect(
    client.preflight(repository, {
      mode: "deep",
      validationPromptFile: validation,
    }),
  ).rejects.toThrow("Custom validation is not supported for Deep scans");
});

test("SDK registration measures the shell-visible instructions separately from user prompts", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const state = join(root, "state");
  const codexHome = join(root, "codex-home");
  const plugin = join(root, "shell-plugin");
  const reference = join(plugin, "references", "core-scan.md");
  await mkdir(repository);
  await mkdir(codexHome);
  await mkdir(plugin);
  await writeFile(join(repository, "example.ts"), "export {};");
  for (const dir of [
    ".codex-plugin",
    "scripts",
    "shared",
    "schemas",
    "skills",
    "references",
  ]) {
    await cp(join(PLUGIN_ROOT, dir), join(plugin, dir), { recursive: true });
  }
  const runtime = preparedRuntime(codexHome);
  runtime.plugin.pluginRoot = plugin;
  const installed = join(root, "installed-plugin");
  for (const entry of ["skills", "references", ".mcp.json"]) {
    await cp(join(PLUGIN_ROOT, entry), join(installed, entry), {
      recursive: true,
    });
  }
  runtime.plugin.installedRoot = installed;
  const python = pythonExecutable()!;
  const register = async (
    options: { scanPrompt?: string; validationPrompt?: string },
    beforeRegistration?: () => Promise<void>,
  ) => {
    const scanDir = await temporaryDirectory();
    let digest: string | null | undefined;
    await using client = TestClient.withDependencies({
      environment: {
        CODEX_SECURITY_STATE_DIR: state,
        _CODEX_SECURITY_INSTRUCTION_ROOT: PLUGIN_ROOT,
      },
      prepareRuntime: async () => runtime,
      resolvePluginPython: async () => python,
      prepareOutputDir: async () => scanDir,
      runWorkbench: async (workbench, args, input) => {
        if (args[0] !== "register-cli-scan") return mockWorkbench(args, input);
        await beforeRegistration?.();
        const { scanId } = await runWorkbench(workbench, args, input);
        using database = new Database(join(state, "workbench.sqlite3"), {
          readwrite: true,
          create: false,
        });
        database.exec("PRAGMA query_only = ON");
        digest = database
          .query<{ digest: string | null }, [string]>(
            "SELECT instruction_digest AS digest FROM scans WHERE id = ?",
          )
          .get(String(scanId))!.digest;
        throw new Error("registration recorded");
      },
    });
    await expect(client.run(repository, options)).rejects.toThrow(
      "registration recorded",
    );
    return digest;
  };
  const original = await register({});
  expect(original).toMatch(/^sha256:[0-9a-f]{64}$/);
  expect(await register({ scanPrompt: "Focus on synthetic cases." })).toBe(
    original,
  );
  expect(
    await register({ validationPrompt: "Validate synthetic candidates." }),
  ).toBe(original);
  await appendFile(reference, "\n");
  const edited = await register({});
  expect(edited).toMatch(/^sha256:[0-9a-f]{64}$/);
  expect(edited).not.toBe(original);
  expect(
    await register({ validationPrompt: "Validate synthetic candidates." }),
  ).toBeNull();
  // The adapter already rendered the installed core before both copies agree on a new version.
  const installedCore = join(installed, "references", "core-scan.md");
  const originalCore = await readFile(installedCore, "utf8");
  await writeFile(reference, originalCore);
  const changedEol = originalCore.includes("\r\n")
    ? originalCore.replaceAll("\r\n", "\n")
    : originalCore.replaceAll("\n", "\r\n");
  const custom = { validationPrompt: "Validate synthetic candidates." };
  expect(
    await register(custom, async () => {
      await Promise.all(
        [reference, installedCore].map((path) => writeFile(path, changedEol)),
      );
    }),
  ).toBeNull();
  const current = await register(custom);
  expect(current).toMatch(/^sha256:[0-9a-f]{64}$/);

  // A Windows ZIP scan reads a fresh extraction, even if the prepared directory changes.
  const zipPath = join(root, "selected.zip");
  const zip = zipSync({
    ".codex-plugin/plugin.json": await readFile(
      join(plugin, ".codex-plugin", "plugin.json"),
    ),
    "skills/security-scan/SKILL.md": strToU8("# Staged workflow"),
    "references/core-scan.md": strToU8("Staged reference"),
  });
  await writeFile(zipPath, zip);
  runtime.pluginZipSource = (
    await resolvePluginSource(zipPath, root, undefined, true)
  ).zip;
  const staged = await register({});
  expect(staged).toMatch(/^sha256:[0-9a-f]{64}$/);
  expect(staged).not.toBe(current);
});
