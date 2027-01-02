import { existsSync } from "node:fs";
import * as fs from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { parse } from "smol-toml";
import { initialCredentialsAvailable } from "../src/api.js";
import { main } from "../src/cli.js";
import {
  logoutCredentialHome,
  openCodexStdio,
  prepareCodexSecurityCredentialHome,
  resolveCodexCommand,
  writeCredentialHomeConfig,
} from "../src/runtime.js";
import { dependencies } from "./cli-fixtures.js";
import { copyCredentialTestPlugin } from "./plugin-root.js";
import { TestClient } from "./support/api-client.js";
import { nativeLogin, signIn } from "./support/native-login.js";
import { createCliTest } from "./support/cli-run.js";
import { nativeSkillEnvironment } from "./support/native-skill.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const { chmod, copyFile, lstat, mkdir, readFile, readdir, rm, writeFile } = fs;
const read = (path: string) => readFile(path, "utf8");
const temporaryDirectory = useTestDirectory(afterEach);
const apiKeyLogin = { auth_mode: "apikey", OPENAI_API_KEY: "synthetic-key" };
const testPosix = test.skipIf(process.platform === "win32");

/** Two homes, with a ChatGPT login in the one that Codex uses. */
async function homes() {
  const root = await temporaryDirectory();
  const environment = nativeSkillEnvironment(root);
  const codexHome = environment.CODEX_HOME;
  await mkdir(codexHome, { mode: 0o700 });
  const home = await prepareCodexSecurityCredentialHome(environment);
  const codexLogin = join(codexHome, "auth.json");
  const login = join(home, "auth.json");
  await signIn(codexLogin);
  return {
    root,
    codexHome,
    home,
    codexLogin,
    login,
    environment,
    ready: () => initialCredentialsAvailable(environment, codexHome, home),
  };
}

type Homes = Awaited<ReturnType<typeof homes>>;

async function tokenIn(path: string): Promise<string> {
  return JSON.parse(await read(path)).tokens.refresh_token;
}

async function isShared(login: string) {
  return (await lstat(login)).isSymbolicLink();
}

/** Windows and some filesystems refuse links. */
function refuseLinks(code = "EPERM") {
  return spyOn(fs, "symlink").mockRejectedValue(
    Object.assign(new Error("links unavailable"), { code }),
  );
}

testPosix.each(["fresh import", "copy from an earlier release", "hard link"])(
  "either client can renew first and leave the other able to renew (%s)",
  async (start) => {
    const { codexHome, home, codexLogin, login, ready } = await homes();
    if (start === "hard link") await fs.link(codexLogin, login);
    if (start === "copy from an earlier release")
      await copyFile(codexLogin, login);
    const { attempts, renew, close } = await nativeLogin(
      resolveCodexCommand({}).command,
      openCodexStdio,
    );
    try {
      expect(await ready()).toBe(true);
      for (const next of [home, codexHome, codexHome, home]) await renew(next);
      expect(attempts).toEqual(["token-1", "token-2", "token-3", "token-4"]);
      expect(await tokenIn(codexLogin)).toBe("token-5");
      expect(await tokenIn(login)).toBe("token-5");
    } finally {
      close();
    }
  },
  60_000,
);

testPosix.each(["standard", "deep"] as const)(
  "a login renewed during a %s scan survives the Codex file disappearing",
  async (mode) => {
    const { root, home, codexLogin, login, environment } = await homes();
    const repository = join(root, "repository");
    await mkdir(repository);
    const pluginPath = await copyCredentialTestPlugin(root);
    async function scan(token: string, renewed?: string) {
      await using client = new TestClient(
        { pluginPath },
        {
          environment,
          repositoryRevision: async () => "deadbeef",
          createCodex: async ({ config, env, configOverrides }) => {
            expect(env?.["CODEX_HOME"]).toBe(home);
            expect(await tokenIn(login)).toBe(token);
            if (renewed) {
              const mask = configOverrides?.find((v) =>
                v.startsWith("permissions.codex_security_scan.filesystem="),
              );
              const filesystem = {
                [home]: { ".": "deny" },
                [await fs.realpath(codexLogin)]: { ".": "deny" },
              };
              expect(parse(mask!)).toMatchObject({
                permissions: { codex_security_scan: { filesystem } },
              });
              // "auto" would save the renewed login to the keyring and remove the link.
              expect(config?.["cli_auth_credentials_store"]).toBe("file");
              const worker = env?.["CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH"];
              expect(worker !== undefined).toBe(mode === "deep");
              if (worker)
                expect(parse(await read(worker))).toMatchObject({
                  worker_runtime: { cli_auth_credentials_store: "file" },
                });
              await signIn(codexLogin, renewed, 2);
            }
            throw new Error("scan reached execution");
          },
        },
      );
      const outputDir = join(root, `scan-${token}`);
      await expect(
        client.run(repository, { auth: "chatgpt", mode, outputDir }),
      ).rejects.toThrow("scan reached execution");
    }

    await scan("token-1", "token-2");
    expect(await isShared(login)).toBe(true);
    await rm(codexLogin);
    await scan("token-2");
    expect(await isShared(login)).toBe(false);
    expect((await lstat(login)).mode & 0o777).toBe(0o600);
  },
  60_000,
);

describe.each(["linked", "copied"])("with a %s Codex login", (kind) => {
  async function imported() {
    const files = await homes();
    using _links = kind === "copied" ? refuseLinks() : undefined;
    expect(await files.ready()).toBe(true);
    if (process.platform !== "win32")
      expect(await isShared(files.login)).toBe(kind === "linked");
    return files;
  }

  test.each(["logout", "a separate CLI sign-in"])(
    "%s leaves Codex signed in",
    async (operation) => {
      const { environment, home, login, codexLogin, ready } = await imported();
      const logout = operation === "logout";
      const before = await read(codexLogin);
      const { runCli, stderr } = createCliTest(main);
      const deps = dependencies({
        environment,
        // Native login and logout both revoke the login that they find here.
        onCodex: async () => {
          expect(existsSync(login)).toBe(false);
          return 0;
        },
      });
      const code = await runCli([logout ? "logout" : "login"], deps);
      expect(code, stderr.text()).toBe(0);
      expect(await read(codexLogin)).toBe(before);
      for (const name of await readdir(home))
        if (name.endsWith(".json"))
          expect(await read(join(home, name))).not.toContain("token");
      // Only a cancelled sign-in can import the Codex login again.
      expect(await ready()).toBe(!logout);
      if (logout)
        expect(stderr.text()).toContain("Codex keeps its own sign-in");
      else expect(await tokenIn(login)).toBe("token-1");
    },
  );

  test("a separate SDK sign-in does not replace the Codex login", async () => {
    const { environment, codexLogin, login } = await imported();
    const before = await read(codexLogin);
    await using client = TestClient.withDependencies({ environment });
    await client.loginApiKey(apiKeyLogin.OPENAI_API_KEY);
    expect(JSON.parse(await read(login))).toMatchObject(apiKeyLogin);
    expect(await read(codexLogin)).toBe(before);
  });
});

describe("a login that cannot be shared stays separate", () => {
  test("matching refresh tokens keep distinct logins separate and prevent shared revocation", async () => {
    const { home, login, codexLogin, codexHome, ready } = await homes();
    const original = await read(codexLogin);
    const dedicated = JSON.parse(original);
    dedicated.tokens.access_token = "dedicated";
    await writeFile(login, JSON.stringify(dedicated), { mode: 0o600 });
    expect(await ready()).toBe(true);
    expect(await isShared(login)).toBe(false);
    expect(await read(login)).toBe(JSON.stringify(dedicated));
    await logoutCredentialHome(home, codexHome, async () => {
      expect(existsSync(login)).toBe(false);
    });
    expect(await read(codexLogin)).toBe(original);
  });

  testPosix("link I/O errors surface and preserve the login", async () => {
    const { codexLogin, login, ready } = await homes();
    using _links = refuseLinks("EIO");
    await expect(ready()).rejects.toThrow("links unavailable");
    expect(await read(login)).toBe(await read(codexLogin));
  });

  function claims(payload: string) {
    return async ({ codexLogin }: Homes) => {
      const login = JSON.parse(await read(codexLogin));
      login.tokens.id_token = `head.${Buffer.from(payload).toString("base64url")}.sig`;
      await writeFile(codexLogin, JSON.stringify(login));
    };
  }

  const auto = 'cli_auth_credentials_store = "auto"\n';
  const changes = {
    "Codex switches accounts": ({ codexLogin }) =>
      signIn(codexLogin, "token-2", 2, "two"),
    "another user signs in to the same workspace": claims('{"sub":"other"}'),
    "the new identity cannot be read": claims("invalid"),
    "an older Codex login is restored": ({ codexLogin }) =>
      signIn(codexLogin, "token-0", 0),
    "Codex changes to an API key": ({ codexLogin }) =>
      writeFile(codexLogin, JSON.stringify(apiKeyLogin)),
    "other users can read the Codex file": ({ codexLogin }) =>
      chmod(codexLogin, 0o644),
    "Codex can save to the keyring": ({ codexHome }) =>
      writeFile(join(codexHome, "config.toml"), auto),
    "Codex Security must save to the keyring": ({ home }) =>
      writeCredentialHomeConfig(home, {
        cli_auth_credentials_store: "keyring",
      }),
  } satisfies Record<string, (files: Homes) => Promise<void>>;

  testPosix.each(Object.entries(changes))("when %s", async (_name, change) => {
    const files = await homes();
    const { codexLogin, login } = files;
    await files.ready();
    expect(await isShared(login)).toBe(true);
    await change(files);
    const saved = await read(codexLogin);
    await files.ready();
    expect(await isShared(login)).toBe(false);
    expect(await tokenIn(login)).toBe("token-1");
    expect(await read(codexLogin)).toBe(saved);
  });

  testPosix("when Codex cannot replace its file", async () => {
    const { codexLogin, login, ready } = await homes();
    await chmod(codexLogin, 0o400);
    expect(await ready()).toBe(true);
    expect(await isShared(login)).toBe(false);
  });
});
