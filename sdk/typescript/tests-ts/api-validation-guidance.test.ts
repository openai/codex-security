import { git } from "./git-fixture.js";
import {
  cp,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import * as fsPromises from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, spyOn, test } from "bun:test";

import { PLUGIN_ROOT } from "./plugin-root.js";
import { shellEnvironmentReference } from "./support/api-client.js";
import { readKnowledgeBaseSnapshot } from "../src/knowledge-base.js";
import { createValidationFixtures } from "./support/validation.js";
import { workbenchInProcess } from "./support/workbench-fixtures.js";

describe("CodexSecurity finding validation", () => {
  const {
    assessment,
    validationEvents,
    validationClient,
    persistedValidationClient,
  } = createValidationFixtures();

  for (const sourceOwned of [false, true]) {
    test(`validates knowledge directory links against the traversed repository (source-owned=${sourceOwned})`, async () => {
      const fixture = await validationClient();
      await using client = fixture.client;
      const spelling = join(fixture.root, "spelling");
      const child = join(fixture.root, "child");
      const documents = join(fixture.root, "documents");
      await Promise.all([mkdir(spelling), mkdir(child), mkdir(documents)]);
      await symlink(child, join(spelling, "jump"), "junction");
      const lexical = join(spelling, "repository");
      if (sourceOwned || process.platform === "win32") {
        await mkdir(lexical);
        git(lexical, "init", "--quiet");
      }
      const repository =
        process.platform === "win32" ? lexical : fixture.options.repositoryPath;
      const alias = join(sourceOwned ? repository : spelling, "knowledge");
      await symlink(documents, alias, "junction");
      await writeFile(
        join(documents, "policy.md"),
        "Synthetic operator guidance.",
      );
      const result = client.validate({
        ...fixture.options,
        repositoryPath: `${spelling}/jump/../repository`,
        knowledgeBasePaths: [join(alias, "policy.md")],
      });
      if (sourceOwned) {
        await expect(result).rejects.toThrow(
          "repository directory links outside the selected repository",
        );
        expect(fixture.captured.thread).toBeUndefined();
      } else {
        await expect(result).resolves.toMatchObject(assessment);
        expect(fixture.captured.codex?.env?.["CODEX_SECURITY_REPOSITORY"]).toBe(
          await fsPromises.realpath(repository),
        );
      }
    });
  }

  test("cached validation follows installed instructions and bypasses the cache for a custom plugin", async () => {
    const installed = await persistedValidationClient();
    await using client = installed.client;
    const plugin = join(installed.root, "plugin");
    const references = join(plugin, "references");
    await cp(join(PLUGIN_ROOT, "references"), references, { recursive: true });
    await symlink(join(PLUGIN_ROOT, "mcp"), join(plugin, "mcp"), "junction");
    installed.runtime.plugin.pluginRoot = plugin;
    const request = await installed.workflowRequest();
    const first = await client.validate(request);
    const guidance = "Consult the service's deployment policy.";
    await writeFile(join(references, "standalone-validation.md"), guidance);
    const updated = await client.validate(request);
    expect(updated.outputDir).not.toBe(first.outputDir);
    expect(installed.captured.prompt).toContain(guidance);
    expect(await client.validate(request)).toEqual(updated);
    expect(installed.model).toHaveBeenCalledTimes(2);

    const custom = await persistedValidationClient(
      undefined,
      plugin,
      installed.root,
    );
    await using selected = custom.client;
    expect((await selected.validate(request)).outputDir).not.toBe(
      updated.outputDir,
    );
    expect(custom.captured.prompt).toContain(guidance);
  });

  test.each(["top-level", "selected profile"] as const)(
    "leaves %s file-backed validation instructions to Codex",
    async (setting) => {
      const fixture = await persistedValidationClient();
      await using client = fixture.client;
      const instructions = join(fixture.root, "instructions.md");
      await writeFile(instructions, "Synthetic validation instructions.");
      if (setting === "top-level") {
        client.config.codexOverrides!["model_instructions_file"] = instructions;
      } else {
        client.config.codexOverrides!["profile"] = "selected";
        client.config.codexOverrides!["profiles"] = {
          selected: { model_instructions_file: instructions },
        };
      }
      const request = await fixture.workflowRequest();
      await client.validate(request);
      await client.validate(request);
      expect(fixture.model).toHaveBeenCalledTimes(2);
      expect(fixture.captured.codex?.config).toHaveProperty(
        "model_instructions_file",
        instructions,
      );
    },
  );

  test.each([false, true])(
    "preserves the validation outcome when temporary knowledge cleanup fails (model failed=%p)",
    async (modelFails) => {
      const modelError = new Error("Synthetic validation failure.");
      const cleanupError = new Error(
        "Synthetic temporary knowledge cleanup failure.",
      );
      async function* events() {
        if (modelFails) throw modelError;
        yield* validationEvents();
      }
      const fixture = await validationClient(events);
      await using client = fixture.client;
      const document = join(fixture.root, "knowledge.md");
      await writeFile(document, "Synthetic primary project guidance.");
      const actualRm = fsPromises.rm;
      let cleanupPath: string | undefined;
      const cleanupSpy = spyOn(fsPromises, "rm").mockImplementation(
        async (path, options) => {
          if (
            path ===
            fixture.captured.codex?.env?.["CODEX_SECURITY_KNOWLEDGE_BASE"]
          ) {
            cleanupPath = String(path);
            throw cleanupError;
          }
          return await actualRm(path, options);
        },
      );
      try {
        const result = client.validate({
          ...fixture.options,
          knowledgeBasePaths: [document],
        });
        if (modelFails) await expect(result).rejects.toBe(modelError);
        else await expect(result).resolves.toMatchObject(assessment);
        expect(cleanupPath).toBeDefined();
        expect(await readFile(document, "utf8")).toBe(
          "Synthetic primary project guidance.",
        );
      } finally {
        cleanupSpy.mockRestore();
        if (cleanupPath !== undefined)
          await actualRm(cleanupPath, { recursive: true, force: true });
      }
    },
  );

  test("keeps captured knowledge separate from live documents across validation and reuse", async () => {
    const temporaryPaths: string[] = [];
    async function* events() {
      const path =
        fixture.captured.codex!.env!["CODEX_SECURITY_KNOWLEDGE_BASE"]!;
      temporaryPaths.push(path);
      const [file] = await readdir(path);
      const report = await readFile(join(path, file!), "utf8");
      yield* validationEvents(JSON.stringify({ ...assessment, report }));
    }
    const fixture = await persistedValidationClient(events);
    await using client = fixture.client;
    fixture.workbench.mockImplementation(workbenchInProcess);
    const document = join(fixture.root, "policy.md");
    const original = "Original synthetic policy.";
    const updated = "Updated synthetic policy.";
    await writeFile(document, original);
    const live = {
      ...(await fixture.workflowRequest()),
      knowledgeBasePaths: [document],
    };
    const frozen = {
      ...live,
      knowledgeBaseSnapshot: await readKnowledgeBaseSnapshot([document]),
    };
    const first = await client.validate(live);
    expect(first.report).toBe(original);
    expect(fixture.captured.prompt).toContain(
      shellEnvironmentReference("CODEX_SECURITY_KNOWLEDGE_BASE"),
    );
    expect(fixture.captured.prompt).not.toContain(original);
    expect(await client.validate(live)).toEqual(first);
    await writeFile(document, updated);
    expect(await client.validate(frozen)).toEqual(first);
    expect((await client.validate(live)).report).toBe(updated);
    const moved = join(fixture.root, "moved-policy.md");
    await rename(document, moved);
    expect(await client.validate(frozen)).toEqual(first);
    const fresh = await client.validate({
      ...frozen,
      finding: "Another candidate",
    });
    expect(fresh.report).toBe(original);
    expect(await readFile(moved, "utf8")).toBe(updated);
    expect(existsSync(document)).toBe(false);
    expect(temporaryPaths.map((path) => existsSync(path))).toEqual([
      false,
      false,
      false,
    ]);
  });

  test.skipIf(process.platform === "win32")(
    "validates an ignored FIFO and resumes caching once it becomes a regular file",
    async () => {
      const fixture = await persistedValidationClient();
      await using client = fixture.client;
      const repository = fixture.options.repositoryPath;
      git(repository, "init", "-q");
      const entry = join(repository, "ignored-pipe");
      await writeFile(join(repository, ".gitignore"), "ignored-pipe\n");
      execFileSync("mkfifo", [entry]);
      const request = await fixture.workflowRequest();
      expect(await client.validate(request)).toMatchObject(assessment);
      expect(await client.validate(request)).toMatchObject(assessment);
      expect(fixture.model).toHaveBeenCalledTimes(2);
      await rm(entry);
      await writeFile(entry, "Readable content");
      const saved = await client.validate(request);
      expect(await client.validate(request)).toEqual(saved);
      expect(fixture.model).toHaveBeenCalledTimes(3);
    },
  );
});
