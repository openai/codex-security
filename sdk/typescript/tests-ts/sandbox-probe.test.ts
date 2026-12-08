import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, mock, test, spyOn } from "bun:test";
import { SandboxUnavailableError } from "../src/index.js";
import { probeCodexSandbox } from "../src/runtime.js";
import { withProtectedExecutableRoots } from "../src/trusted-executable.js";
import { TestClient } from "./support/api-client.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { throwing } from "./support/errors.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const SANDBOX_DENIAL =
  process.platform === "darwin"
    ? "sandbox-exec: sandbox_apply: Operation not permitted"
    : "bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "codex-security-sandbox-",
);

afterEach(cleanup);

async function syntheticCodex(root: string, exitCode: number): Promise<string> {
  const command = join(root, "codex");
  await writeFile(
    command,
    [
      "#!/bin/sh",
      'printf \'%s\\n\' "$@" >> "$0.args"',
      'printf \'%s\\n\' "$PATH" "$CODEX_HOME" "$PROBE_SETTING" > "$0.environment"',
      'if [ "$1" != sandbox ]; then exit 0; fi',
      `if [ ${exitCode} -ne 0 ]; then echo "${SANDBOX_DENIAL}" >&2; fi`,
      `exit ${exitCode}`,
      "",
    ].join("\n"),
    { mode: 0o700 },
  );
  return command;
}

describe.skipIf(process.platform === "win32")(
  "Unix Codex sandbox probe",
  () => {
    test("reports its timeout without sandbox-denial advice", async () => {
      using _timeout = spyOn(AbortSignal, "timeout").mockReturnValue(
        AbortSignal.abort(
          new DOMException("Synthetic timeout", "TimeoutError"),
        ),
      );
      const root = await temporaryDirectory();
      const command = await syntheticCodex(root, 0);
      const failure = await probeCodexSandbox({ command }, {}).then(
        () => null,
        (error: Error) => error,
      );
      expect(failure).toBeInstanceOf(SandboxUnavailableError);
      expect(failure?.cause).toBeDefined();
      expect(failure?.message).toContain("timed out");
      expect(failure?.message).not.toContain("user namespaces");
    });

    test("stops before starting a billed thread and explains the sandbox failure", async () => {
      const root = await temporaryDirectory();
      const command = await syntheticCodex(root, 1);
      const repository = await temporaryDirectory();
      const createCodex = mock(throwing("Unexpected Codex session"));
      await using client = new TestClient(
        { pluginPath: PLUGIN_ROOT },
        {
          environment: {
            OPENAI_API_KEY: "synthetic-key",
            CODEX_SECURITY_STATE_DIR: join(root, "state"),
          },
          resolveCodexCommand: () => ({ command }),
          probeCodexSandbox,
          createCodex,
        },
      );
      const failure = await client.run(repository).then(
        () => null,
        (error: Error) => error,
      );
      expect(createCodex).not.toHaveBeenCalled();
      expect(failure).toBeInstanceOf(SandboxUnavailableError);
      expect(failure?.message).toContain(SANDBOX_DENIAL);
      expect(failure?.message).toContain(
        `${command} sandbox -- ${command} --version`,
      );
      expect(failure?.message.indexOf(SANDBOX_DENIAL)).toBeLessThan(
        failure?.message.indexOf("reproduce") ?? -1,
      );
      expect(failure?.message.includes("AppArmor")).toBe(
        process.platform === "linux",
      );
      expect(failure?.message.includes("user namespaces")).toBe(
        process.platform === "linux",
      );
    });

    test("uses the resolved executable and preserves the scan environment", async () => {
      const root = await temporaryDirectory();
      const commandDirectory = join(root, "installed tools");
      await mkdir(commandDirectory);
      const command = await syntheticCodex(commandDirectory, 0);
      const environment = {
        PATH: join(root, "repository", "bin"),
        CODEX_HOME: join(root, "codex-home"),
        PROBE_SETTING: "scan-specific-setting",
      };
      await expect(
        probeCodexSandbox({ command }, environment),
      ).resolves.toBeUndefined();
      const args = ["sandbox", "--", command, "--version", ""].join("\n");
      expect(await readFile(`${command}.args`, "utf8")).toBe(args);
      expect(await readFile(`${command}.environment`, "utf8")).toBe(
        [
          environment.PATH,
          environment.CODEX_HOME,
          environment.PROBE_SETTING,
          "",
        ].join("\n"),
      );
      const source = join(root, "repository");
      await mkdir(source);
      const alias = join(source, "codex");
      await symlink(command, alias);
      await withProtectedExecutableRoots([source], () =>
        probeCodexSandbox({ command: alias }, environment),
      );
      expect(await readFile(`${command}.args`, "utf8")).toBe(args + args);
    });

    test.each(["before", "during"])(
      "cancellation %s tool selection prevents launch",
      async (when) => {
        const tools = await temporaryDirectory();
        const command = await syntheticCodex(tools, 0);
        const controller = new AbortController();
        const source = await temporaryDirectory();
        const reason = new Error("Canceled scan");
        if (when === "before") controller.abort(reason);
        await withProtectedExecutableRoots([source], async () => {
          const probe = probeCodexSandbox(
            { command },
            { PATH: tools },
            controller.signal,
          );
          if (when === "during") controller.abort(reason);
          await expect(probe).rejects.toBe(reason);
        });
        await expect(readFile(`${command}.args`)).rejects.toMatchObject({
          code: "ENOENT",
        });
      },
    );

    test("reports an executable that cannot be started", async () => {
      const root = await temporaryDirectory();
      await expect(
        probeCodexSandbox({ command: join(root, "missing-codex") }, {}),
      ).rejects.toMatchObject({
        name: SandboxUnavailableError.name,
        message: expect.stringContaining("ENOENT"),
      });
    });
  },
);

test.skipIf(process.platform !== "win32")(
  "does not probe on Windows",
  async () => {
    const root = await temporaryDirectory();
    await expect(
      probeCodexSandbox({ command: join(root, "missing-codex.exe") }, {}),
    ).resolves.toBeUndefined();
  },
);
