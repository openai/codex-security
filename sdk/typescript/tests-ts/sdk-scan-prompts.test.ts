import { captureCli } from "./support/cli-run.js";
import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, test, mock } from "bun:test";
import type { ScanOptions } from "../src/index.js";
import { main } from "../src/cli.js";
import { capture, dependencies } from "./cli-fixtures.js";
import { TestClient } from "./support/api-client.js";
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

test.each([
  "scanPromptFile",
  "validationPromptFile",
  "postScanPromptFile",
] as const)("preflight rejects malformed UTF-8 in %s", async (option) => {
  const root = await temporaryDirectory();
  const repository = await temporaryDirectory();
  const file = join(root, "prompt.md");
  await using client = TestClient.withDependencies({
    environment: {
      CODEX_HOME: join(root, "ambient"),
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
    },
  });
  await writeFile(file, Buffer.from([0x61, 0xc3, 0x28]));
  await expect(
    client.preflight(repository, { [option]: file }),
  ).rejects.toThrow("Prompt file must be valid UTF-8");
  await writeFile(file, "Review the replacement character �.");
  await expect(
    client.preflight(repository, { [option]: file }),
  ).resolves.toMatchObject({ mode: "standard" });
});
