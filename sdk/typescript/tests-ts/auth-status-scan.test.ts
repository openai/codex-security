import { afterEach, expect, test } from "bun:test";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { main } from "../src/cli.js";
import { resolveCodexCommand, runCodexCommand } from "../src/runtime.js";
import { dependencies } from "./cli-fixtures.js";
import { copyCredentialTestPlugin } from "./plugin-root.js";
import { TestClient } from "./support/api-client.js";
import {
  chatGptTokens,
  fileStatusCommand,
} from "./support/chatgpt-credentials.js";
import { createCliTest } from "./support/cli-run.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { cleanup, temporaryDirectory } = createApiTestFixtures();
afterEach(cleanup);

async function ambientLogin(credentials: string) {
  const root = await temporaryDirectory();
  const ambientHome = join(root, "ambient-home");
  const source = join(ambientHome, "auth.json");
  const state = join(root, "state");
  const credentialHome = join(state, "codex-home");
  await mkdir(ambientHome, { mode: 0o700 });
  await writeFile(source, credentials, { mode: 0o600 });
  const environment = {
    PATH: process.env["PATH"],
    HOME: root,
    USERPROFILE: root,
    CODEX_HOME: ambientHome,
    CODEX_SECURITY_STATE_DIR: state,
  };

  async function checkStatus(
    surface: "CLI" | "SDK",
    resolveCommand = resolveCodexCommand,
  ) {
    let details: string | undefined;
    if (surface === "CLI") {
      const { runCli, stderr } = createCliTest(main);
      const code = await runCli(
        ["login", "status"],
        dependencies({
          environment,
          onCodex: async (args, _output, childEnvironment) => {
            expect(childEnvironment?.["CODEX_HOME"]).toBe(credentialHome);
            const result = await runCodexCommand(
              resolveCommand(childEnvironment!),
              args,
              childEnvironment!,
            );
            details = result.stderr;
            return result.exitCode ?? 1;
          },
        }),
      );
      expect(code, stderr.text()).toBe(0);
    } else {
      await using client = TestClient.withDependencies({
        environment,
        resolveCodexCommand: () => resolveCommand(environment),
      });
      const status = await client.account();
      expect(status.authenticated).toBe(true);
      details = status.details;
    }
    expect(details).toContain("Logged in using ChatGPT");
    expect(await readFile(join(credentialHome, "auth.json"), "utf8")).toBe(
      credentials,
    );
  }
  return { root, state, source, credentialHome, environment, checkStatus };
}

test.each([
  ["CLI", false],
  ["CLI", true],
  ["SDK", false],
  ["SDK", true],
] as const)(
  "%s status imports ambient credentials into an empty state (home-relative: %p)",
  async (surface, homeRelative) => {
    const { state, environment, credentialHome, checkStatus } =
      await ambientLogin('{"auth_mode":"chatgpt"}\n');
    await mkdir(state, { mode: 0o700 });
    if (homeRelative) environment.CODEX_HOME = "~/ambient-home";
    await checkStatus(surface, () => fileStatusCommand(credentialHome));
  },
);

test.each(["CLI", "SDK"] as const)(
  "%s status keeps a later scan authenticated after the ambient login file disappears",
  async (surface) => {
    const { root, source, credentialHome, environment, checkStatus } =
      await ambientLogin(
        JSON.stringify({ auth_mode: "chatgpt", tokens: chatGptTokens }),
      );
    const repository = join(root, "repository");
    const scanDir = join(root, "scan");
    for (const directory of [repository, scanDir])
      await mkdir(directory, { mode: 0o700 });
    await checkStatus(surface);

    await rm(source);
    await using scanner = new TestClient(
      { pluginPath: await copyCredentialTestPlugin(root) },
      {
        environment,
        resolvePluginPython: async () => "/managed/python",
        prepareOutputDir: async () => scanDir,
        repositoryRevision: async () => "deadbeef",
        createCodex: (options) => {
          expect(options.env?.["CODEX_HOME"]).toBe(credentialHome);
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
