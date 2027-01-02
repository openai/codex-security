import { afterEach, expect, test } from "bun:test";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { main } from "../src/cli.js";
import { resolveCodexCommand, runCodexCommand } from "../src/runtime.js";
import { capture, dependencies } from "./cli-fixtures.js";
import { copyCredentialTestPlugin } from "./plugin-root.js";
import { TestClient } from "./support/api-client.js";
import { chatGptTokens } from "./support/chatgpt-credentials.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach);

test.each(["CLI", "SDK"] as const)(
  "%s status keeps a later scan authenticated after the ambient login file disappears",
  async (surface) => {
    const root = await temporaryDirectory();
    const ambientHome = join(root, "ambient-home");
    const state = join(root, "state");
    const repository = join(root, "repository");
    const scanDir = join(root, "scan");
    for (const directory of [ambientHome, repository, scanDir])
      await mkdir(directory, { mode: 0o700 });
    const source = join(ambientHome, "auth.json");
    const original =
      JSON.stringify({ auth_mode: "chatgpt", tokens: chatGptTokens }) + "\n";
    await writeFile(source, original, { mode: 0o600 });
    const managed = join(state, "codex-home");
    const environment = {
      PATH: process.env["PATH"],
      HOME: root,
      USERPROFILE: root,
      CODEX_HOME: ambientHome,
      CODEX_SECURITY_STATE_DIR: state,
    };

    const relativeHome = { ...environment, CODEX_HOME: "~/ambient-home" };
    if (surface === "CLI") {
      const stderr = capture();
      expect(
        await main(
          ["login", "status"],
          capture().stream,
          stderr.stream,
          dependencies({
            environment: relativeHome,
            onCodex: async (args, _output, childEnvironment) => {
              expect(childEnvironment?.["CODEX_HOME"]).toBe(managed);
              const result = await runCodexCommand(
                resolveCodexCommand(childEnvironment!),
                args,
                childEnvironment!,
              );
              return result.exitCode ?? 1;
            },
          }),
        ),
        stderr.text(),
      ).toBe(0);
    } else {
      await using client = TestClient.withDependencies({
        environment: relativeHome,
      });
      expect((await client.account()).authenticated).toBe(true);
    }

    const copy = join(managed, "auth.json");
    expect(await readFile(copy, "utf8")).toBe(original);
    if (surface === "SDK") {
      await writeFile(source, '{"token":"other"}');
      await using later = TestClient.withDependencies({ environment });
      expect((await later.account()).authenticated).toBe(true);
      expect(await readFile(copy, "utf8")).toBe(original);
    }
    await rm(source);
    await using scanner = new TestClient(
      { pluginPath: await copyCredentialTestPlugin(root) },
      {
        environment,
        prepareOutputDir: async () => scanDir,
        repositoryRevision: async () => "deadbeef",
        createCodex: (options) => {
          expect(options.env?.["CODEX_HOME"]).toBe(managed);
          throw new Error("authenticated scan reached execution");
        },
      },
    );
    await expect(scanner.run(repository, { auth: "chatgpt" })).rejects.toThrow(
      "authenticated scan reached execution",
    );
  },
  60_000,
);
