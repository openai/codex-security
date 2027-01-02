import { expectCliExit } from "./support/cli-expect.js";
import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, test, mock } from "bun:test";
import type { ScanOptions } from "../src/index.js";
import { main } from "../src/cli.js";
import { capture, dependencies } from "./cli-fixtures.js";
import { git } from "./git-fixture.js";
import { TestClient } from "./support/api-client.js";
import { preparedRuntime } from "./support/api-events.js";
import { useTestDirectory } from "./support/temporary-directories.js";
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

const temporaryDirectory = useTestDirectory(afterEach);

async function register(repository: string, options: ScanOptions) {
  const home = await temporaryDirectory();
  const state = join(home, "state");
  const scanDir = join(home, "scan");
  await mkdir(scanDir, { mode: 0o700 });
  const command = workbenchCommand(state);
  let scanId: string | undefined;
  await using client = TestClient.withDependencies({
    environment: { CODEX_SECURITY_STATE_DIR: state },
    prepareRuntime: async () => preparedRuntime(home),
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
  const { stderr: missing } = await expectCliExit(2, args, deps);
  expect(missing).toContain("additional instructions");
  expect(onTurn).not.toHaveBeenCalled();

  const flags = [...args, "--scan-prompt-file", prompt];
  const { stderr: same } = await expectCliExit(0, flags, deps);
  expect(same).toContain("Starting a new scan");
  expect(same).not.toContain("Changed inputs:");
  expect(onTurn).toHaveBeenCalledTimes(1);

  await writeFile(selectedDocument, "Current architecture.");
  await writeFile(prompt, "Current instructions.");
  const { stderr: changed } = await expectCliExit(
    0,
    [...flags, "--validation-prompt-file", prompt],
    deps,
  );
  expect(onTurn.mock.calls.at(-1)?.[1]).toMatchObject({
    parentScanId: scanId,
    scanPrompt: "Current instructions.",
    validationPrompt: "Current instructions.",
    knowledgeBaseSnapshot: {
      documents: { "0-architecture.md.txt": "Current architecture." },
    },
  });
  expect(changed).toContain(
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

test("saved and supplied knowledge cannot stage documents outside the staging directory", async () => {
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
  const outside = join(root, "outside.txt");
  await writeFile(outside, "Original document.");
  await expect(prepareKnowledgeBase(captured, undefined, root)).rejects.toThrow(
    "plain filenames",
  );
  expect(await readFile(outside, "utf8")).toBe("Original document.");
});

test("prompt files must be regular UTF-8 files and respect checkout boundaries", async () => {
  const repository = await temporaryDirectory();
  const external = await temporaryDirectory();
  const linked = join(repository, "linked");
  const file = join(external, "prompt.md");
  await writeFile(file, "Synthetic private instructions. \uFFFD");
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
  git(repository, "init", "-q");
  const nested = join(repository, "package");
  await mkdir(nested);
  const promptOptions = [
    "scanPromptFile",
    "validationPromptFile",
    "postScanPromptFile",
  ] as const;
  for (const option of promptOptions) {
    await expect(
      client.run(nested, { [option]: join(linked, "prompt.md") }),
    ).rejects.toThrow("repository directory links");
  }
  // A nearer Git marker must not hide the checkout that owns the link.
  git(nested, "init", "-q");
  await expect(
    client.preflight(nested, { scanPromptFile: join(linked, "prompt.md") }),
  ).rejects.toThrow("repository directory links");
  const result = await client.preflight(nested, {
    scanPromptFile: file,
    validationPromptFile: file,
    postScanPromptFile: file,
  });
  expect(JSON.stringify(result)).not.toContain(
    "Synthetic private instructions.",
  );
  await writeFile(file, Buffer.from("Café", "latin1"));
  for (const option of promptOptions) {
    await expect(client.preflight(nested, { [option]: file })).rejects.toThrow(
      "UTF-8",
    );
  }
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
