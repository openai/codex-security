import { readJsonLines } from "./support/json.js";
import {
  modelCatalog,
  nativeSkillEnvironment,
} from "./support/native-skill.js";
import { runProviderSkill } from "./support/cli-provider-authentication.js";
import { loopbackCodexEnvironment } from "./support/loopback-model.js";
import { TestClient } from "./support/api-client.js";
import { resolving } from "./support/promises.js";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import {
  chmod,
  link,
  mkdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, join } from "node:path";
import { afterEach, beforeEach, describe, expect, test, mock } from "bun:test";
import { parse as parseToml } from "smol-toml";
import {
  hasStoredChatGPTSignIn,
  main,
  runCodexSkillCommand,
} from "../src/cli.js";
import { CodexSecurityError, type ScanOptions } from "../src/index.js";
import {
  codexSecurityCredentialAllowsAmbientImport,
  setCodexSecurityCredentialLogout,
} from "../src/runtime.js";
import {
  type OnCodex,
  savedRecipe,
  capture,
  dependencies as cliDependencies,
  FakeSignals,
  fakeResult,
  fakeSecurity,
  failingSecurity,
} from "./cli-fixtures.js";
import { chatGptTokens } from "./support/chatgpt-credentials.js";
import { initGitFixture } from "./git-fixture.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { throwing } from "./support/errors.js";

import { expectCliExit } from "./support/cli-expect.js";
import {
  selectionPrompt,
  createCliTest,
  captureCli,
} from "./support/cli-run.js";

const STORED_KEY_JSON = JSON.stringify({
  auth_mode: "apikey",
  OPENAI_API_KEY: "SYNTHETIC_STORED_KEY",
});
const GATEWAY_TABLE = [
  "[model_providers.gateway]",
  'name="Synthetic gateway"',
  'base_url="https://gateway.example.test/v1"',
  'wire_api="responses"',
];
const GATEWAY_CONFIGURATION = [
  'model_provider="gateway"',
  ...GATEWAY_TABLE,
  'env_key="GATEWAY_API_KEY"',
  "requires_openai_auth=true",
].join("\n");

const temporaryDirectory = useTestDirectory(afterEach);

let stateDirectory: string;
let skillDirectory: string;

beforeEach(async () => {
  stateDirectory = await temporaryDirectory(
    "codex-security-cli-authentication-",
  );
  skillDirectory = join(stateDirectory, "selected-directory");
  await mkdir(skillDirectory, { mode: 0o700 });
});

function authEnvironment() {
  return {
    CODEX_HOME: join(stateDirectory, "ambient"),
    CODEX_SECURITY_STATE_DIR: stateDirectory,
  };
}

function dependencies(
  options: Parameters<typeof cliDependencies>[0] = {},
): ReturnType<typeof cliDependencies> {
  return cliDependencies({
    ...options,
    environment: {
      ...authEnvironment(),
      ...options.environment,
    },
  });
}

async function createCredentialHome() {
  const home = join(stateDirectory, "codex-home");
  await mkdir(home, { mode: 0o700 });
  return home;
}

describe("CLI authentication", () => {
  test("login status JSON uses an isolated home and returns the effective authentication source", async () => {
    const { stdout, stderr, runCli } = createCliTest(main, { stderr: true });
    const environment = {
      HOME: stateDirectory,
      USERPROFILE: stateDirectory,
      CODEX_API_KEY: "synthetic-fixture-key",
    };
    expect(
      await runCli(
        ["login", "status", "--json"],
        dependencies({ environment }),
      ),
    ).toBe(0);
    expect(stderr.text()).toStartWith(
      "API key configured via CODEX_API_KEY (offline check).\nStored sign-in status:\n",
    );
    expect(JSON.parse(stdout.text())).toEqual({
      authenticated: true,
      method: "api_key",
      source: "CODEX_API_KEY",
    });
  });

  test("structured login status ignores checkout-specific native configuration", async () => {
    const home = await createCredentialHome();
    expect(spawnSync("git", ["init", "--quiet", skillDirectory]).status).toBe(
      0,
    );
    await mkdir(join(skillDirectory, ".codex"));
    await writeFile(
      join(skillDirectory, ".codex", "config.toml"),
      "broken = [",
    );
    await writeFile(
      join(home, "config.toml"),
      `cli_auth_credentials_store = "file"\n[projects.${JSON.stringify(skillDirectory)}]\ntrust_level = "trusted"\n`,
      { mode: 0o600 },
    );
    await writeFile(
      join(home, "auth.json"),
      JSON.stringify({ OPENAI_API_KEY: "synthetic-key" }),
      { mode: 0o600 },
    );

    const status = spawnSync(
      process.execPath,
      [join(import.meta.dir, "../src/cli.ts"), "login", "status", "--json"],
      {
        cwd: skillDirectory,
        encoding: "utf8",
        env: {
          PATH: process.env["PATH"],
          HOME: stateDirectory,
          USERPROFILE: stateDirectory,
          CODEX_SECURITY_STATE_DIR: stateDirectory,
        },
      },
    );
    expect(status.status, status.stderr).toBe(0);
    expect(JSON.parse(status.stdout)).toEqual({
      authenticated: true,
      method: "stored_credentials",
    });
  });

  test("an unknown login action does not start a sign-in", async () => {
    const deps = dependencies();
    deps.runCodex = throwing("must not start a sign-in");
    const { stderr } = await expectCliExit(2, ["login", "stats"], deps, {
      stderr: true,
    });
    expect(stderr).toContain("login status");
  });

  function nativeLogin(
    script: string,
    expectedStatus: number,
    environment: NodeJS.ProcessEnv = {},
  ) {
    const moduleUrl = new URL("../src/cli.ts", import.meta.url).href;
    const wrapper = `import { runCodexSkillCommand } from ${JSON.stringify(moduleUrl)};
      const status = await runCodexSkillCommand(["-e", ${JSON.stringify(script)}], undefined,
        { command: process.execPath }, { PATH: process.env.PATH, ...${JSON.stringify(environment)} }
      ).catch(() => 1);
      process.exitCode = status === ${expectedStatus} ? 0 : 1;`;
    return spawn(process.execPath, ["-e", wrapper], {
      stdio: ["pipe", "ignore", "pipe"],
    });
  }

  test.each([
    [{}, "codex-security"],
    [{ npm_command: "exec" }, "npx @openai/codex-security"],
  ] as const)("points native sign-in hints at %p", async (environment, cli) => {
    const chunks = [
      "Open the URL. On a remote machine? Use `codex lo",
      "gin --device-auth` instead.\nRun `codex logout` or `codex login`.\n",
      "Try `printenv OPENAI_API_KEY | co",
      "dex login --with-api-key` or `printenv CODEX_ACCESS_TOKEN | codex log",
      "in --with-access-token`.\nUnquoted codex login, `codex login",
      "-helper`, and partial `codex lo",
    ];
    // Feed each fragment after receiving the previous prompt over the real pipe.
    const child = nativeLogin(
      `
      const chunks = ${JSON.stringify(chunks)};
      setTimeout(() => process.exit(77), 5000).unref();
      process.stderr.write(chunks.shift());
      process.stdin.on("data", () => {
        process.stderr.write(chunks.shift());
        if (!chunks.length) {
          process.stdin.destroy();
          process.exitCode = 3;
        }
      });
    `,
      3,
      environment,
    );
    let stderr = "";
    let acknowledged = 0;
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
      stderr += chunk;
      if (++acknowledged < chunks.length) child.stdin.write("\n");
    });
    const [status] = await once(child, "close");
    expect(status, stderr).toBe(0);
    expect(stderr).toBe(
      `Open the URL. On a remote machine? Use \`${cli} login --device-auth\` instead.\n` +
        `Run \`codex logout\` or \`${cli} login\`.\n` +
        `Try \`printenv OPENAI_API_KEY | ${cli} login --with-api-key\` or \`printenv CODEX_ACCESS_TOKEN | ${cli} login --with-access-token\`.\n` +
        "Unquoted codex login, `codex login-helper`, and partial `codex lo",
    );
  });

  test("reaps the native login and reports failure when the stderr reader closes", async () => {
    const pidFile = join(stateDirectory, "native.pid");
    const completed = join(stateDirectory, "login-completed");
    const native = `require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));
      process.stderr.write("Open the sign-in URL.\\n");
      setTimeout(() => require("node:fs").writeFileSync(${JSON.stringify(completed)}, "done"), 8000);`;
    const child = nativeLogin(native, 1);
    const closed = once(child, "close");
    child.stderr.destroy();
    const [exitCode] = await closed;
    const pid = Number(await readFile(pidFile, "utf8"));
    expect(pid).toBeGreaterThan(1);
    // If the wrapper leaked its child, this assertion also cleans it up.
    expect(() => process.kill(pid, "SIGKILL")).toThrow(
      expect.objectContaining({ code: "ESRCH" }),
    );
    expect(existsSync(completed)).toBe(false);
    expect(exitCode).toBe(0);
  });

  test("delegates login actions to the canonical credential home", async () => {
    const actual = join(stateDirectory, "actual-state");
    const linked = join(stateDirectory, "linked-state");
    await mkdir(actual, { mode: 0o700 });
    await symlink(
      actual,
      linked,
      process.platform === "win32" ? "junction" : "dir",
    );
    const home = join(actual, "codex-home");
    const deps = dependencies({
      environment: { CODEX_SECURITY_STATE_DIR: linked },
    });
    const run = mock<typeof deps.runCodex>(resolving(0));
    deps.createSecurity = throwing("must not initialize Codex Security");
    deps.runCodex = run;
    const { runCli, stderr } = createCliTest(main);
    for (const argv of [
      ["login", "status"],
      ["logout"],
      ["login", "--device-auth"],
    ]) {
      expect(await runCli(argv, deps), stderr.text()).toBe(0);
      const [args, , environment] = run.mock.lastCall!;
      expect(args).toEqual(argv);
      expect(environment?.["CODEX_HOME"]).toBe(home);
      expect(await codexSecurityCredentialAllowsAmbientImport(home)).toBe(
        argv[0] !== "logout",
      );
    }
  });

  test("login follows native settings while status and logout keep the active store", async () => {
    const home = await createCredentialHome();
    const ambient = join(stateDirectory, "ambient");
    await mkdir(ambient, { mode: 0o700 });
    const managed = join(home, "config.toml");
    const source = join(ambient, "config.toml");
    await writeFile(
      managed,
      'cli_auth_credentials_store = "file"\nmodel = "kept"\n',
    );
    await writeFile(
      source,
      [
        'cli_auth_credentials_store = "ephemeral"',
        'forced_login_method = "chatgpt"',
        "[ghost_snapshot]",
        "ignore_large_untracked_files = 9223372036854775807",
      ].join("\n"),
    );
    const deps = dependencies();
    const run = mock<typeof deps.runCodex>(resolving(0));
    deps.runCodex = run;
    const { runCli } = createCliTest(main);
    for (const args of [["login", "status"], ["logout"]]) {
      expect(await runCli(args, deps)).toBe(0);
      expect(run.mock.lastCall?.[0]).toEqual(args);
      expect(parseToml(await readFile(managed, "utf8"))).toEqual({
        cli_auth_credentials_store: "file",
        model: "kept",
      });
    }
    expect(await runCli(["login"], deps)).toBe(0);
    expect(run.mock.lastCall?.[0]).toEqual(["login"]);
    expect(parseToml(await readFile(managed, "utf8"))).toEqual({
      cli_auth_credentials_store: "ephemeral",
      forced_login_method: "chatgpt",
      model: "kept",
    });
    await rm(source);
    expect(await runCli(["login"], deps)).toBe(0);
    const saved = await readFile(managed, "utf8");
    expect(parseToml(saved)).toEqual({
      cli_auth_credentials_store: "ephemeral",
      model: "kept",
    });

    run.mockClear();
    for (const invalid of [
      'forced_login_method = "chatgpt"\ninvalid = [',
      'forced_chatgpt_workspace_id = "café"',
    ]) {
      await writeFile(source, invalid, "latin1");
      expect(await runCli(["login"], deps)).toBe(2);
      expect(run).not.toHaveBeenCalled();
      expect(await readFile(managed, "utf8")).toBe(saved);
    }
  });

  test("logout detaches only a separate ambient hard link before native failure", async () => {
    const home = await createCredentialHome();
    const auth = join(home, "auth.json");
    const ambient = join(stateDirectory, "ambient");
    await mkdir(ambient);
    const source = join(ambient, "auth.json");
    const backing = join(ambient, "backing.json");
    await writeFile(auth, "session", { mode: 0o600 });
    await link(auth, backing);

    const logout = async (sourceHome: string, expectDetached: boolean) => {
      const deps = dependencies({ environment: { CODEX_HOME: sourceHome } });
      deps.runCodex = async () => {
        expect(existsSync(auth)).toBe(!expectDetached);
        return 19;
      };
      await expectCliExit(19, ["logout"], deps);
      expect(await codexSecurityCredentialAllowsAmbientImport(home)).toBe(
        !expectDetached,
      );
    };

    // A backup link in another directory does not make an independent sign-in shared.
    await writeFile(source, "independent", { mode: 0o600 });
    await logout(ambient, false);
    expect(await readFile(source, "utf8")).toBe("independent");
    await rm(source);
    // ENOTDIR makes the ambient file uninspectable even when tests run as root.
    await logout(backing, false);

    const alias = join(ambient, "home-alias");
    await symlink(
      home,
      alias,
      process.platform === "win32" ? "junction" : "dir",
    );
    await logout(alias, false);

    if (process.platform !== "win32") {
      await symlink(backing, source);
      await logout(ambient, false);
      await rm(source);
    }
    await link(auth, source);
    await logout(ambient, true);
    expect(await readFile(source, "utf8")).toBe("session");
  });

  test("explains interactive choice and how to unset every shadowing key after ChatGPT login", async () => {
    for (const [argv, environment, source, removalGuidance] of [
      [
        ["login", "--device-auth"],
        { CODEX_API_KEY: "", Codex_Api_Key: "sk-proj-SYNTHETIC_SECRET_456" },
        "Codex_Api_Key",
        /remove Codex_Api_Key from the environment/,
      ],
      [
        ["login"],
        {
          OPENAI_API_KEY: "sk-proj-SYNTHETIC_SECRET_123",
          CODEX_API_KEY: "sk-proj-SYNTHETIC_SECRET_456",
          Codex_Api_Key: "sk-proj-SYNTHETIC_SECRET_789",
        },
        "OPENAI_API_KEY",
        /remove OPENAI_API_KEY\b.*CODEX_API_KEY\b.*Codex_Api_Key from the environment/,
      ],
    ] as const) {
      const { stdout, stderr } = await expectCliExit(
        0,
        argv,
        dependencies({ environment }),
      );
      expect(stdout).toBe("");
      expect(stderr).toContain(
        "ChatGPT login succeeded. Interactive scans will ask which account to use;",
      );
      expect(stderr).toContain(`noninteractive scans will use ${source}.`);
      expect(stderr).toContain("--auth chatgpt");
      expect(stderr).toMatch(removalGuidance);
      expect(stderr).not.toContain("unset ");
      expect(stderr).not.toContain("SYNTHETIC_SECRET");
    }
  });

  test("offers a stored access token when an environment key shadows it", async () => {
    const { stdout, stderr } = await expectCliExit(
      0,
      ["login", "--with-access-token"],
      dependencies({ environment: { OPENAI_API_KEY: "synthetic-key" } }),
    );
    expect(stdout).toBe("");
    expect(stderr).toContain(
      "Access-token login succeeded, but noninteractive scans will use OPENAI_API_KEY.",
    );
    expect(stderr).toContain(
      "To use your stored credentials, pass '--auth chatgpt' or remove OPENAI_API_KEY from the environment.",
    );
    expect(stderr).not.toContain("synthetic-key");
  });

  test.each([
    [["login"], 17, "synthetic-key"],
    [["login", "--with-api-key"], 0, "synthetic-key"],
    [["login", "--with-access-token"], 0, undefined],
    [["login", "--with-access-token"], 2, "synthetic-key"],
    [["login", "status"], 0, "   "],
  ] as const)(
    "returns the native outcome without shadowing warnings for %p (code %i)",
    async (argv, code, key) => {
      const deps = dependencies({ environment: { OPENAI_API_KEY: key } });
      const run = mock<typeof deps.runCodex>(resolving(code));
      deps.runCodex = run;
      const { stdout, stderr } = await expectCliExit(code, argv, deps);
      expect(run.mock.lastCall?.[0]).toEqual([...argv]);
      expect(stdout + stderr).toBe("");
    },
  );

  test.each([
    [
      "401 invalid credentials for org-private",
      "bearer",
      "unauthorized",
      "Check your Amazon Bedrock bearer token",
    ],
    [
      "403 ExpiredTokenException: security token has expired",
      "bearer",
      "unauthorized",
      "Refresh AWS_BEARER_TOKEN_BEDROCK",
    ],
    [
      "403 ExpiredTokenException: security token has expired",
      "profile",
      "unauthorized",
      "AWS_SESSION_TOKEN",
    ],
    [
      "UnrecognizedClientException: The security token included in the request is invalid.",
      "command",
      "unauthorized",
      "Check the configured provider auth command",
    ],
    [
      "403 model access denied for org-private",
      "bearer",
      "forbidden",
      "Check your AWS identity and Bedrock model permissions",
    ],
    [
      "401 NotAuthorized: You do not have permission to perform this action.",
      "command",
      "forbidden",
      "AWS identity and Bedrock model permissions, configured AWS region, and model ID",
    ],
    [
      "AccessDeniedException: Not authorized to invoke the selected model.",
      "command",
      "forbidden",
      "Check the configured provider auth command",
    ],
    [
      "400 ThrottlingException: Too many tokens, please wait before trying again.",
      "bearer",
      "rate_limited",
      "Check the model quota in the configured AWS region",
    ],
  ] as const)(
    "explains Bedrock error %s with %s credentials",
    async (detail, auth, classification, advice) => {
      const authentication =
        auth === "command"
          ? ({ method: "command", verified: false } as const)
          : ({
              method: "aws_credentials",
              source:
                auth === "bearer" ? "AWS_BEARER_TOKEN_BEDROCK" : "AWS_PROFILE",
              verified: false,
            } as const);
      const env =
        authentication.method === "aws_credentials"
          ? { [authentication.source]: "synthetic-credential" }
          : {};
      const deps = dependencies({ environment: env });
      deps.createSecurity = () =>
        fakeSecurity(async (_repository, options) => {
          options?.onAuthentication?.(authentication);
          throw new CodexSecurityError(detail);
        });

      const args = [
        "scan",
        "--provider",
        "amazon-bedrock",
        "--model",
        "bedrock-model",
        "--json",
        "--verbose",
        "--full-output",
      ];
      if (auth === "command") {
        args.push(
          "--codex",
          'model_providers.amazon-bedrock.auth={command="synthetic-auth"}',
        );
      }
      const { stdout, stderr } = await expectCliExit(2, args, deps, {
        stderr: false,
      });
      expect(stderr).toContain(
        authentication.method === "command"
          ? "Authentication: native Codex command"
          : `Authentication: AWS credentials from ${authentication.source}.`,
      );
      expect(stderr).toContain(
        "OpenAI sign-in is not required for model access or local results",
      );
      expect(stderr).toContain(`classification="${classification}"`);
      for (const output of [stderr, JSON.parse(stdout).error.message]) {
        expect(output).toContain(detail);
        expect(output).toContain(advice);
        expect(output).not.toMatch(
          /synthetic-credential|--auth chatgpt|codex-security login/u,
        );
        if (auth === "command")
          expect(output).not.toMatch(
            /AWS_BEARER_TOKEN_BEDROCK|AWS_SESSION_TOKEN/u,
          );
      }
    },
  );

  test("offers the existing interactive prompt when both sign-ins are available", async () => {
    for (const [argv, selection] of [
      [["scan"], "chatgpt"],
      [["scans", "rerun", "scan-original", "--verbose"], "api-key"],
    ] as const) {
      const onTurn = mock((_repository: string, { auth }: ScanOptions) => auth);
      let question = "";
      let choices: readonly { label: string; value: string }[] = [];
      const deps = dependencies({
        environment: { OPENAI_API_KEY: "sk-proj-SYNTHETIC_SECRET_123" },
        onTurn,
        onWorkbench: () => savedRecipe(),
      });
      deps.hasStoredChatGPTSignIn = async () => true;
      deps.scanAuthenticationPrompt = selectionPrompt(
        async (message, options) => {
          question = message;
          choices = options;
          return options.find((option) => option.value === selection)!.value;
        },
      );

      const { stderr } = await expectCliExit(0, argv, deps, { stderr: true });
      expect(onTurn.mock.results.at(-1)?.value).toBe(selection);
      expect(question).toBe("How would you like to authenticate this scan?");
      expect(choices).toEqual([
        { label: "ChatGPT subscription", value: "chatgpt" },
        { label: "API key from OPENAI_API_KEY", value: "api-key" },
      ]);
      expect(stderr).toContain(
        "Both a ChatGPT sign-in and an API key from OPENAI_API_KEY are available.",
      );
      expect(stderr).not.toContain("SYNTHETIC_SECRET");
    }
  });

  test.each([
    ["ambient ChatGPT", true],
    ["dedicated API key", false],
    ["truncated dedicated credential file", false],
    ["explicit logout", false],
    ["invalid logout marker", false],
  ] as const)(
    "offers an interactive ChatGPT choice with %s: %p",
    async (source, offered) => {
      const ambientHome = join(stateDirectory, "ambient");
      const dedicatedHome = await createCredentialHome();
      await mkdir(ambientHome, { mode: 0o700 });
      await writeFile(
        join(ambientHome, "auth.json"),
        JSON.stringify({ auth_mode: "chatgpt", tokens: chatGptTokens }),
        { mode: 0o600 },
      );
      if (source === "explicit logout") {
        await setCodexSecurityCredentialLogout(dedicatedHome, true);
      } else if (source === "invalid logout marker") {
        await mkdir(join(dedicatedHome, ".codex-security-logged-out"));
      } else if (source !== "ambient ChatGPT") {
        await writeFile(
          join(dedicatedHome, "auth.json"),
          source === "dedicated API key"
            ? '{"OPENAI_API_KEY":"chatgpt-synthetic-stored-key"}'
            : "{",
          { mode: 0o600 },
        );
      }
      const deps = dependencies({
        environment: { OPENAI_API_KEY: "synthetic-environment-key" },
      });
      if (source === "ambient ChatGPT") {
        const { CODEX_HOME, ...rest } = deps.environment;
        expect(
          await hasStoredChatGPTSignIn({ ...rest, Codex_Home: CODEX_HOME }),
        ).toBe(true);
      }
      deps.hasStoredChatGPTSignIn = (signal) =>
        hasStoredChatGPTSignIn(deps.environment, signal);
      deps.scanAuthenticationPrompt = selectionPrompt(
        async (_message, options) => options[0]!.value,
      );
      const { stderr } = await expectCliExit(0, ["scan"], deps, {
        stderr: true,
      });
      expect(stderr.includes("Both a ChatGPT sign-in")).toBe(offered);
    },
  );

  test("cancels sign-in discovery and authentication prompts before starting a scan", async () => {
    for (const stage of ["status", "prompt"] as const) {
      const signals = new FakeSignals();
      const signalName = stage === "status" ? "SIGTERM" : "SIGINT";
      const interrupt = mock((_signal?: AbortSignal) => {
        signals.emit(signalName);
        return new Promise<never>(() => {});
      });
      const createSecurity = mock(
        throwing("must not initialize a cancelled scan"),
      );
      const deps = dependencies({
        signals,
        environment: { OPENAI_API_KEY: "synthetic-private-key" },
      });
      deps.createSecurity = createSecurity;
      deps.hasStoredChatGPTSignIn = (signal) =>
        stage === "status" ? interrupt(signal) : Promise.resolve(true);
      deps.scanAuthenticationPrompt = selectionPrompt(
        (_message, _options, _presentation, signal) => interrupt(signal),
      );

      expect(
        await main(["scan"], capture().stream, capture(true).stream, deps),
      ).toBe(signalName === "SIGTERM" ? 143 : 130);
      expect(interrupt.mock.lastCall?.[0]?.aborted).toBe(true);
      expect(createSecurity).not.toHaveBeenCalled();
      expect(signals.listeners.get("SIGINT")?.size).toBe(0);
      expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
    }
  });

  test.each([
    ["scan --headless", "auto"],
    ["scan --json", "auto"],
    ["scan --format jsonl", "auto"],
    ["scan --dry-run", undefined],
    ["scan --auth chatgpt", "chatgpt"],
    ["scan --auth api-key", "api-key"],
    ["scans rerun scan-original --json", "auto"],
    ["scans rerun scan-original --format jsonl", "api-key"],
  ] as const)(
    "avoids sign-in discovery during %s",
    async (command, expectedAuth) => {
      const { stdout, stderr, runCli } = createCliTest(main, { stderr: true });
      const turns: ScanOptions["auth"][] = [];
      const recipe = savedRecipe();
      const deps = dependencies({
        environment: { OPENAI_API_KEY: "synthetic-key" },
        onTurn: (_, { auth }) => turns.push(auth),
        onWorkbench: () => ({
          ...recipe,
          recipe: { ...recipe.recipe, auth: expectedAuth ?? "auto" },
        }),
      });
      const hasStored = mock(resolving(true));
      deps.hasStoredChatGPTSignIn = hasStored;
      deps.scanAuthenticationPrompt = selectionPrompt(
        throwing("unexpected sign-in prompt"),
      );
      expect(await runCli(command.split(" "), deps), stderr.text()).toBe(0);
      expect(hasStored).not.toHaveBeenCalled();
      expect(turns).toEqual(expectedAuth === undefined ? [] : [expectedAuth]);
      if (command.includes("json")) {
        expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
        expect(stderr.text()).not.toMatch(/\x1b\[/u);
      }
    },
  );

  test.each([
    ["piped input", false, true, true],
    ["piped diagnostics", true, false, true],
    ["no environment key", true, true, false],
  ] as const)(
    "skips the sign-in prompt with %s",
    async (_reason, input, terminal, hasKey) => {
      const deps = dependencies({
        environment: hasKey ? { OPENAI_API_KEY: "synthetic-key" } : {},
      });
      deps.hasStoredChatGPTSignIn = resolving(true);
      const prompt = mock(throwing("unexpected sign-in prompt"));
      deps.scanAuthenticationPrompt = selectionPrompt(prompt, () => input);
      await expectCliExit(0, ["scan"], deps, { stderr: terminal });
      expect(prompt).not.toHaveBeenCalled();
    },
  );

  test("rejects explicit API-key authentication before initializing a scan when no key is set", async () => {
    const deps = dependencies();
    deps.createSecurity = throwing("must not initialize Codex Security");

    const { stderr } = await expectCliExit(
      2,
      ["scan", "--auth", "api-key"],
      deps,
    );
    expect(stderr).toContain(
      "API-key authentication requires OPENAI_API_KEY or CODEX_API_KEY.",
    );
    expect(stderr).toContain("--auth chatgpt");
    expect(stderr).not.toContain("must not initialize");
  });

  test.each([
    [0, { Codex_Api_Key: "synthetic-key" }, 0, "Codex_Api_Key"],
    [
      1,
      { OPENAI_API_KEY: "synthetic-primary", CODEX_API_KEY: "synthetic-other" },
      0,
      "OPENAI_API_KEY",
    ],
    [1, {}, 1, undefined],
    [17, { OPENAI_API_KEY: "synthetic-key" }, 17, undefined],
  ] as const)(
    "reports effective login status for native status %i and %p",
    async (nativeStatus, environment, expectedStatus, source) => {
      const deps = dependencies({ environment, onCodex: () => nativeStatus });
      const { stderr } = await expectCliExit(
        expectedStatus,
        ["login", "status"],
        deps,
      );
      if (source)
        expect(stderr).toContain(
          `API key configured via ${source} (offline check).`,
        );
      if (nativeStatus === 0) {
        expect(stderr).toContain(
          "To use a ChatGPT sign-in, remove Codex_Api_Key from the environment.",
        );
      }
      expect(stderr).not.toContain("synthetic-");
    },
  );

  test(
    "keeps delegated credentials in the configured Codex home",
    async () => {
      const mounted = join(stateDirectory, "mounted");
      for (const [configured, home] of [
        ["./relative", join(skillDirectory, "relative")],
        ["~/relative", join(stateDirectory, "relative")],
        [mounted, mounted],
        ...(process.platform === "win32"
          ? []
          : ([["   ", join(stateDirectory, ".codex")]] as const)),
      ] as const) {
        const userHome =
          home === mounted
            ? join(stateDirectory, "unavailable")
            : stateDirectory;
        const credentialHome = join(
          home,
          "state",
          "plugins",
          "codex-security",
          "codex-home",
        );
        await mkdir(credentialHome, { recursive: true, mode: 0o700 });
        await writeFile(
          join(credentialHome, "config.toml"),
          'cli_auth_credentials_store = "file"\n',
        );
        const run = (args: string[], input?: string) => {
          const result = spawnSync(
            process.execPath,
            [join(import.meta.dir, "../src/cli.ts"), ...args],
            {
              cwd: skillDirectory,
              env: {
                PATH: process.env["PATH"],
                HOME: userHome,
                USERPROFILE: userHome,
                CODEX_HOME: configured,
              },
              input,
              encoding: "utf8",
            },
          );
          expect(result.status, result.stderr).toBe(0);
        };
        run(["login", "--with-api-key"], "synthetic-key\n");
        const authFile = join(credentialHome, "auth.json");
        expect(
          JSON.parse(await readFile(authFile, "utf8")).OPENAI_API_KEY,
        ).toBe("synthetic-key");
        expect(existsSync(join(skillDirectory, "auth.json"))).toBe(false);
        if (home === mounted || configured === "./relative") {
          run(["login", "status"]);
          run(["logout"]);
          expect(existsSync(authFile)).toBe(false);
        }
      }
    },
    process.platform === "win32" ? 120_000 : 60_000,
  );

  test("reports the SDK-selected API key on stderr even when another key is present", async () => {
    const deps = dependencies({
      environment: { OPENAI_API_KEY: "synthetic-key" },
    });
    deps.createSecurity = () =>
      fakeSecurity(async (_repository, options) => {
        options?.onAuthentication?.({
          method: "api_key",
          source: "CODEX_API_KEY",
          verified: false,
        });
        throw new CodexSecurityError("401 invalid API key for org-private");
      });

    const { stdout, stderr } = await expectCliExit(2, ["scan"], deps, {
      stderr: false,
    });
    expect(stdout).toBe("");
    expect(stderr).toContain("Authentication: API key from CODEX_API_KEY.");
    expect(stderr).toContain("Authentication failed using CODEX_API_KEY");
    expect(stderr).toContain("401 invalid API key for org-private");
    expect(stderr).toContain("--auth chatgpt");
    expect(stderr).not.toContain("synthetic-key");
  });

  test("preserves permanent stored sign-in refresh details with recovery steps", async () => {
    for (const [auth, detail] of [
      ["chatgpt", "Your access token could not be refreshed."],
      [
        "api-key",
        "Your access token could not be refreshed because your refresh token has expired.",
      ],
      [
        "api-key",
        "Your access token could not be refreshed because your refresh token was already used.",
      ],
      [
        "chatgpt",
        "Your access token could not be refreshed because your refresh token was revoked.",
      ],
    ] as const) {
      const deps = dependencies({
        environment: { OPENAI_API_KEY: "sk-proj-SYNTHETIC_SECRET_123" },
        onRun: () => {
          throw new CodexSecurityError(
            `Codex Exec exited with code 1: Error: ${detail} Please log out and sign in again. SYNTHETIC_UPSTREAM_DETAIL`,
          );
        },
      });

      const { stdout, stderr } = await expectCliExit(
        2,
        ["scan", ".", "--auth", auth, "--json"],
        deps,
        {
          stderr: false,
        },
      );
      expect(JSON.parse(stdout)).toMatchObject({
        status: "failed",
        code: "SCAN_FAILED",
      });
      expect(stderr).toContain("workspace-managed policies");
      expect(stderr).toContain("API key is selected for model authentication");
      if (detail.includes("was already used")) {
        expect(stderr).toContain("refresh token was already used");
        expect(stderr).not.toContain("login status");
      } else {
        expect(stderr).toContain("npx @openai/codex-security login status");
      }
      expect(stderr).toContain(
        "npx @openai/codex-security logout', then 'npx @openai/codex-security login",
      );
      expect(stderr).not.toContain("provide a valid API key");
      expect(stderr).toContain(detail);
      expect(stderr).toContain("SYNTHETIC_UPSTREAM_DETAIL");
      expect(JSON.parse(stdout).message).toContain("SYNTHETIC_UPSTREAM_DETAIL");
    }
  });

  test("leaves other sign-in recovery messages unchanged", async () => {
    for (const message of [
      "Your access token could not be refreshed because you have since logged out or signed in to another account. Please sign in again.",
      "Your authentication session could not be refreshed automatically. Please log out and sign in again.",
    ]) {
      const deps = dependencies({
        onRun: () => {
          throw new CodexSecurityError(
            `Codex Exec exited with code 1: ${message} PRIVATE_UPSTREAM_DETAIL`,
          );
        },
      });

      const { stdout, stderr } = await expectCliExit(
        2,
        ["scan", "--json"],
        deps,
        { stderr: false },
      );
      expect(JSON.parse(stdout)).toMatchObject({
        status: "failed",
        code: "SCAN_FAILED",
        message,
      });
      expect(stderr).toContain(`${message}\n`);
      expect(stderr).not.toContain("PRIVATE_UPSTREAM_DETAIL");
      expect(stderr).not.toContain("npx @openai/codex-security logout");
    }
  });

  test("identifies the rejected API-key source without exposing its value", async () => {
    for (const [environment, source, message] of [
      [
        { OPENAI_API_KEY: "sk-proj-SYNTHETIC_SECRET_123" },
        "OPENAI_API_KEY",
        "401 invalid API key for org-private",
      ],
      [
        { Codex_Api_Key: "sk-proj-SYNTHETIC_SECRET_456" },
        "Codex_Api_Key",
        "403 model access denied for org-private",
      ],
    ] as const) {
      const deps = dependencies({ environment });
      deps.createSecurity = () => failingSecurity(message);

      const { stderr } = await expectCliExit(2, ["scan"], deps, {
        stderr: false,
      });
      expect(stderr).toContain(source);
      expect(stderr).toContain("--auth chatgpt");
      expect(stderr).not.toContain("SYNTHETIC_SECRET");
      expect(stderr).toContain(message);
    }
  });

  test.each([
    [
      { method: "stored_credentials", verified: false },
      "stored Codex credentials",
      true,
    ],
    [
      { method: "api_key", source: "OPENAI_API_KEY", verified: false },
      "API key from OPENAI_API_KEY",
      false,
    ],
  ] as const)(
    "reports %p on stderr during JSON scans",
    async (authentication, message, terminal) => {
      const deps = dependencies();
      deps.createSecurity = () =>
        fakeSecurity(async (_repository, options) => {
          options?.onAuthentication?.(authentication);
          options?.onScanStarted?.();
          return fakeResult();
        });
      const { stdout, stderr } = await expectCliExit(
        0,
        ["scan", "--json"],
        deps,
        {
          stderr: terminal,
        },
      );
      expect(stderr).toContain(`Authentication: ${message}.`);
      expect(stderr.includes("retry with --auth chatgpt")).toBe(
        authentication.method === "api_key",
      );
      expect(JSON.parse(stdout)).toEqual(fakeResult().toJSON());
    },
  );

  test.each([
    ["openrouter", "401 invalid API key"],
    ["fireworks", "403 model access denied"],
  ])("scan avoids ChatGPT retry advice for %s", async (provider, failure) => {
    const deps = dependencies({ environment: { OPENAI_API_KEY: "synthetic" } });
    deps.createSecurity = () =>
      fakeSecurity(async (_, options) => {
        options?.onAuthentication?.({
          method: "api_key",
          source: "OPENAI_API_KEY",
          verified: false,
        });
        throw new CodexSecurityError(failure);
      });
    const args = [
      "scan",
      "--auth",
      "chatgpt",
      "--model",
      "synthetic",
      "--codex",
      `model_provider="${provider}"`,
      "--codex",
      `model_providers.${provider}.env_key="OPENAI_API_KEY"`,
    ];
    const { stderr } = await expectCliExit(2, args, deps, { stderr: false });
    expect(stderr).toContain("OPENAI_API_KEY");
    expect(stderr).toContain(failure);
    expect(stderr).not.toContain("--auth chatgpt");
  });

  test("scan rejects an explicit ChatGPT login with a required native provider key", async () => {
    const home = await createCredentialHome();
    await writeFile(join(home, "review.config.toml"), GATEWAY_CONFIGURATION);
    const environment = {
      CODEX_HOME: home,
      GATEWAY_API_KEY: "synthetic-provider-secret",
      OPENAI_API_KEY: "synthetic-unrelated-secret",
    };
    const deps = dependencies({
      environment,
      currentDirectory: stateDirectory,
    });
    deps.createSecurity = (config) => new TestClient(config, { environment });
    const { stdout, stderr } = await expectCliExit(
      2,
      [
        "scan",
        ".",
        "--dry-run",
        "--auth",
        "chatgpt",
        "--codex",
        'profile="review"',
      ],
      deps,
    );
    expect(stderr).toContain(
      "ChatGPT authentication cannot use the gateway provider's required GATEWAY_API_KEY",
    );
    expect(stdout + stderr).not.toContain("synthetic-provider-secret");
    expect(stdout + stderr).not.toContain("synthetic-unrelated-secret");
  });

  test.skipIf(process.platform === "win32" || process.geteuid?.() === 0)(
    "reports unreadable ambient credentials during login status",
    async () => {
      const ambientHome = join(stateDirectory, "ambient-codex");
      const authPath = join(ambientHome, "auth.json");
      await mkdir(ambientHome);
      await writeFile(authPath, '{"auth_mode":"chatgpt"}\n', { mode: 0o000 });
      const deps = dependencies({ environment: { CODEX_HOME: ambientHome } });
      deps.runCodex = async () => {
        throw new Error("Must not query Codex after an import failure");
      };
      const stderr = capture();
      try {
        expect(
          await main(
            ["login", "status"],
            capture().stream,
            stderr.stream,
            deps,
          ),
        ).toBe(2);
        expect(stderr.text()).toContain(
          "Unable to copy ambient Codex authentication.",
        );
      } finally {
        await chmod(authPath, 0o600);
      }
      deps.runCodex = async () => 0;
      expect(
        await main(["login", "status"], capture().stream, stderr.stream, deps),
      ).toBe(0);
    },
  );

  test("status imports a home-relative ambient login until explicit logout", async () => {
    const source = join(stateDirectory, "ambient");
    await mkdir(source, { mode: 0o700 });
    await writeFile(join(source, "auth.json"), STORED_KEY_JSON);
    const home = join(stateDirectory, "codex-home");
    const imported = join(home, "auth.json");
    const deps = dependencies({
      environment: {
        HOME: stateDirectory,
        USERPROFILE: stateDirectory,
        CODEX_HOME: "~/ambient",
      },
    });
    deps.runCodex = async (_args, _output, environment) => {
      expect(environment?.["CODEX_HOME"]).toBe(home);
      return existsSync(imported) ? 0 : 1;
    };
    const { runCli } = createCliTest(main);
    expect(await runCli(["login", "status"], deps)).toBe(0);
    expect(await readFile(imported, "utf8")).toBe(STORED_KEY_JSON);
    await rm(imported);
    await setCodexSecurityCredentialLogout(home, true);
    expect(await runCli(["login", "status"], deps)).toBe(1);
    expect(existsSync(imported)).toBe(false);
  });
});

describe("skill authentication", () => {
  const refreshFailure =
    "Your access token could not be refreshed because your refresh token was already used. Please log out and sign in again.";
  const routingFailure = "Workspace routing discovery unauthorized (401)";
  test("patch checks routing before requesting a stored account", async () => {
    const result = await runProviderSkill(stateDirectory, {
      auth: "chatgpt",
      overrides: [],
      storedCredentials: true,
      environment: {
        SYNTHETIC_CONFIG_RESPONSE: JSON.stringify({
          config: { chatgpt_base_url: "https://workspace.example.test" },
          origins: {
            chatgpt_base_url: { name: { type: "project" }, version: "fixture" },
          },
        }),
      },
    });
    expect(result.requests.map(({ method }) => method)).toEqual([
      "initialize",
      "initialized",
      "config/read",
    ]);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("trusted patch catalog route");
  });

  test.each([
    [refreshFailure, false, false],
    [null, false, false],
    [routingFailure, true, false],
    [routingFailure, true, true],
  ] as const)(
    "patch reads the stored account before remediation (%p, starts=%p, rate-limited=%p)",
    async (detail, starts, limited) => {
      const result = await runProviderSkill(stateDirectory, {
        auth: "auto",
        overrides: [],
        storedCredentials: true,
        environment: {
          SYNTHETIC_AUTH_ERRORS: JSON.stringify({
            "account/read": detail,
            "thread/start": limited ? "Rate limit exceeded" : undefined,
          }),
        },
      });
      const methods = result.requests.map(({ method }) => method);
      expect(methods.slice(0, 4)).toEqual([
        "initialize",
        "initialized",
        "config/read",
        "account/read",
      ]);
      expect(result.requests[3]?.params).toEqual({ refreshToken: false });
      expect(methods.includes("thread/start")).toBe(starts);
      expect(result.status, result.stderr).toBe(starts && !limited ? 0 : 1);
      if (!starts) expect(result.stderr).toContain("codex-security login");
      if (limited)
        expect(result.stderr).toContain("The request was rate limited.");
      if (detail)
        expect(result.stderr.split(detail)).toHaveLength(result.status ? 2 : 1);
    },
  );

  test("a multi-pass solver stops before remediation when the stored account is missing", async () => {
    const result = await runProviderSkill(stateDirectory, {
      auth: "chatgpt",
      overrides: [],
      multiPass: true,
      storedCredentials: true,
      environment: {
        PATH: process.env["PATH"],
        SYNTHETIC_AUTH_ERRORS: JSON.stringify({ "account/read": null }),
      },
    });
    const methods = result.requests.map(({ method }) => method);
    expect(methods, result.stderr).toContain("account/read");
    expect(methods).not.toContain("thread/start");
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("codex-security login");
  });

  test.each([0, 1])(
    "retains the account diagnostic without treating it as the cause of an unexplained worker exit (%i)",
    async (exitCode) => {
      const result = await runProviderSkill(stateDirectory, {
        auth: "chatgpt",
        overrides: [],
        storedCredentials: true,
        environment: {
          SYNTHETIC_AUTH_ERRORS: JSON.stringify({
            "account/read": routingFailure,
          }),
          SYNTHETIC_EXIT_AT_THREAD: String(exitCode),
        },
      });
      expect(result.status).toBe(exitCode || 2);
      expect(result.stderr).toContain(routingFailure);
      expect(result.stderr).not.toContain("codex-security login");
    },
  );

  test.each([
    ["patch", undefined, "elevated"],
    ["verify-fix", undefined, "elevated"],
    ["patch", 'windows.sandbox = "unelevated"', "unelevated"],
    ["verify-fix", "features.elevated_windows_sandbox = false", "unelevated"],
  ] as const)(
    "%s selects the Windows sandbox for private profiles with %p",
    async (command, ambientConfig, backend) => {
      const result = await runProviderSkill(stateDirectory, {
        command,
        ambientConfig,
        overrides: [],
        environment: { OPENAI_API_KEY: "SYNTHETIC_KEY" },
      });
      expect(result.status, result.stderr).toBe(0);
      expect(result.launch.args).toContain(`windows={"sandbox"="${backend}"}`);
    },
  );

  test("patch preserves a Windows backend configured only in the stored login home", async () => {
    const home = await createCredentialHome();
    await writeFile(
      join(home, "config.toml"),
      'windows.sandbox = "unelevated"',
    );
    const result = await runProviderSkill(stateDirectory, {
      auth: "chatgpt",
      storedCredentials: true,
      overrides: [],
    });
    expect(result.status, result.stderr).toBe(0);
    expect(result.launch.args).toContain('windows={"sandbox"="unelevated"}');
  });

  test("verify-fix inherits ambient command authentication through a null override", async () => {
    const result = await runProviderSkill(stateDirectory, {
      command: "verify-fix",
      overrides: { model_providers: { gateway: { auth: null } } },
      ambientConfig: [
        'model_provider="gateway"',
        ...GATEWAY_TABLE,
        "[model_providers.gateway.auth]",
        'command="synthetic-auth"',
      ].join("\n"),
    });
    expect(result.status, result.stderr).toBe(0);
    expect(result.launch).toBeDefined();
    expect(result.requests.map((request) => request.method)).not.toContain(
      "account/login/start",
    );
  });

  test("validation rejects provider settings from an enclosing checkout before launch", async () => {
    expect(spawnSync("git", ["init", "--quiet", stateDirectory]).status).toBe(
      0,
    );
    const result = await runProviderSkill(stateDirectory, {
      command: "validate",
      overrides: [],
      ambientConfig: GATEWAY_CONFIGURATION,
      environment: { GATEWAY_API_KEY: "synthetic-key" },
    });
    expect(result.status).toBe(2);
    expect(result.stderr).toContain("CODEX_HOME");
    expect(result.launch).toBeUndefined();
  });

  test.each([
    ["validate", [], "daybreak_blue"],
    ["validate", ["--json"], "daybreak_blue"],
    ["verify-fix", [], "daybreak_blue"],
    ["validate", ["--codex", "daybreak=false"], "standard"],
    ["verify-fix", ["--codex", "daybreak=false"], "standard"],
  ] as const)("%s with %p requests %s", async (command, flags, program) => {
    // Inspect the native inference request from both exec and app-server.
    const programs: unknown[] = [];
    using server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        if (request.method === "POST" && request.url.endsWith("/responses")) {
          const body = (await request.json()) as {
            access_programs?: { cyber?: string };
          };
          programs.push(body.access_programs?.cyber);
        }
        return new Response(null, {
          status: request.method === "POST" ? 400 : 426,
        });
      },
    });
    const environment = nativeSkillEnvironment(stateDirectory);
    const config = [
      `openai_base_url="${server.url.origin}/v1"`,
      `chatgpt_base_url="${server.url.origin}/backend-api"`,
    ];
    await mkdir(environment.CODEX_HOME);
    await writeFile(
      join(environment.CODEX_HOME, "catalog.json"),
      await readFile(modelCatalog),
    );
    await writeFile(
      join(environment.CODEX_HOME, "config.toml"),
      'model_catalog_json="catalog.json"',
    );
    if (flags[0] === "--json")
      initGitFixture(skillDirectory, {
        "example.ts": "export const value = 1;\n",
      });
    const { runCli, stderr } = createCliTest(main);
    await runCli(
      [command, "Synthetic issue", "--model", "gpt-test", ...flags],
      dependencies({
        currentDirectory: skillDirectory,
        environment: { ...environment, OPENAI_API_KEY: "SYNTHETIC_KEY" },
        onCodex: (args, output, env, input) =>
          runCodexSkillCommand(
            [...args, ...config.flatMap((value) => ["--config", value])],
            output,
            undefined,
            env,
            input,
          ),
      }),
    );
    expect(programs, stderr.text()).toEqual([program]);
  });

  test.each([false, true])(
    "native validation keeps the selected provider in a trusted checkout (stored credentials %p)",
    async (stored) => {
      const requests: Array<[string, string | null, string | null]> = [];
      using server = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch({ method, url, headers }) {
          if (method === "POST")
            requests.push([
              new URL(url).pathname,
              headers.get("authorization"),
              headers.get("x-selected"),
            ]);
          return new Response(null, { status: method === "POST" ? 400 : 426 });
        },
      });
      const environment = {
        ...loopbackCodexEnvironment(join(stateDirectory, "ambient")),
        CODEX_SECURITY_STATE_DIR: join(stateDirectory, "state"),
      };
      await mkdir(environment.CODEX_HOME);
      expect(spawnSync("git", ["init", "--quiet", skillDirectory]).status).toBe(
        0,
      );
      await mkdir(join(skillDirectory, ".codex"));
      await writeFile(
        join(skillDirectory, ".codex", "config.toml"),
        `[mcp_servers.example]\nurl="${server.url.origin}/example"`,
      );
      if (stored)
        await writeFile(
          join(environment.CODEX_HOME, "auth.json"),
          STORED_KEY_JSON,
          { mode: 0o600 },
        );
      await writeFile(
        join(environment.CODEX_HOME, "config.toml"),
        [
          'model_provider="gateway"',
          "[model_providers.gateway]",
          'name="Synthetic gateway"',
          `base_url="${server.url.origin}/gateway/v1"`,
          'wire_api="responses"',
          ...(stored
            ? ["requires_openai_auth=true"]
            : [
                'env_key="GATEWAY_API_KEY"',
                "requires_openai_auth=false",
                'env_http_headers={X-Selected="CODEX_API_KEY"}',
              ]),
          `[projects.${JSON.stringify(skillDirectory)}]`,
          'trust_level="trusted"',
        ].join("\n"),
      );
      const { runCli } = createCliTest(main);
      await runCli(
        ["validate", "Synthetic issue", "--model", "gpt-test"],
        dependencies({
          currentDirectory: skillDirectory,
          environment: stored
            ? environment
            : {
                ...environment,
                GATEWAY_API_KEY: "synthetic-key",
                CODEX_API_KEY: "synthetic-header",
                OPENAI_API_KEY: "synthetic-unselected",
              },
          onCodex: (args, output, env, input) =>
            runCodexSkillCommand(
              [
                ...args,
                "--config",
                `model_catalog_json=${JSON.stringify(modelCatalog)}`,
                "--config",
                `openai_base_url="${server.url.origin}/default/v1"`,
                "--config",
                `chatgpt_base_url="${server.url.origin}/backend-api"`,
              ],
              output,
              undefined,
              env,
              input,
            ),
        }),
      );
      const paths = requests.map(([path]) => path);
      expect(
        paths.filter(
          (path) => path !== "/gateway/v1/analytics/codex/turn-costs",
        ),
      ).toEqual(["/gateway/v1/responses"]);
      for (const [, authorization, header] of requests) {
        expect(authorization).toBe(
          stored ? "Bearer SYNTHETIC_STORED_KEY" : "Bearer synthetic-key",
        );
        expect(header).toBe(stored ? null : "synthetic-header");
      }
    },
  );

  test.each(["bare", "absolute", "relative", "explicit", "missing"] as const)(
    "validation selects an auth helper outside the checkout (%s)",
    async (lookup) => {
      const repository = join(stateDirectory, "repository");
      const filename = process.platform === "win32" ? "helper.exe" : "helper";
      await mkdir(repository);
      // The launch fixture records the provider settings without running the helper.
      await writeFile(join(repository, filename), "", { mode: 0o700 });
      const host = join(stateDirectory, filename);
      if (lookup !== "missing") await writeFile(host, "", { mode: 0o700 });
      const command = {
        relative: `./${filename}`,
        absolute: host,
        bare: "helper",
        explicit: "helper",
        missing: "helper",
      }[lookup];
      const config = [
        'model_provider="gateway"',
        ...GATEWAY_TABLE,
        "[model_providers.gateway.auth]",
        `command=${JSON.stringify(command)}`,
        'cwd=".."',
      ].join("\n");
      const result = await runProviderSkill(stateDirectory, {
        command: "validate",
        auth: "auto",
        overrides:
          lookup === "explicit"
            ? [
                'model_provider="gateway"',
                'model_providers.gateway.name="Gateway"',
                'model_providers.gateway.auth.command="helper"',
              ]
            : [],
        ambientConfig: lookup === "explicit" ? undefined : config,
        environment: { PATH: [repository, stateDirectory].join(delimiter) },
      });
      if (lookup === "missing") {
        expect(result.status).toBe(2);
        expect(result.launch).toBeUndefined();
        expect(result.stderr).toContain("trusted PATH");
        return;
      }
      expect(result.status, result.stderr).toBe(0);
      expect(result.launch.searchPath).toBe(stateDirectory);
      expect(parseToml(result.launch.config)).toMatchObject({
        model_providers: { gateway: { auth: { command: host } } },
      });
    },
  );

  test.each(["auto", "api-key"] as const)(
    "validate uses the ambient provider's key with %s authentication",
    async (auth) => {
      const result = await runProviderSkill(stateDirectory, {
        command: "validate",
        auth,
        overrides: [],
        ambientConfig: [
          'model_provider="gateway"',
          ...GATEWAY_TABLE,
          'env_key="GATEWAY_API_KEY"',
          "requires_openai_auth=false",
          "[model_providers.gateway.http_headers]",
          'X-Selected="SYNTHETIC_HEADER"',
          "[model_providers.other]",
          'env_http_headers={X-Other="OPENAI_API_KEY"}',
          'experimental_bearer_token="SYNTHETIC_UNRELATED"',
        ].join("\n"),
        environment: {
          GATEWAY_API_KEY: "synthetic-key",
          CODEX_API_KEY: "synthetic-codex",
          OPENAI_API_KEY: "synthetic-openai",
          OPENROUTER_API_KEY: "synthetic-openrouter",
          FIREWORKS_API_KEY: "synthetic-fireworks",
        },
      });
      expect(result.status, result.stderr).toBe(0);
      expect(result.launch.environment).toEqual({
        GATEWAY_API_KEY: "synthetic-key",
      });
      expect(result.launch.home).not.toBe(join(stateDirectory, "ambient"));
      expect(existsSync(result.launch.home)).toBe(false);
      expect(result.launch.args).not.toContain("--ignore-user-config");
      expect(result.launch.args.join(" ")).not.toMatch(
        /synthetic-key|SYNTHETIC_HEADER|SYNTHETIC_UNRELATED/u,
      );
      expect(parseToml(result.launch.config)).toEqual({
        model_provider: "gateway",
        model_providers: {
          gateway: expect.objectContaining({
            env_key: "GATEWAY_API_KEY",
            http_headers: { "X-Selected": "SYNTHETIC_HEADER" },
          }),
        },
      });
    },
  );

  test.each([
    ["validate", "auto"],
    ["verify-fix", "auto"],
    ["verify-fix", "api-key"],
  ] as const)(
    "%s isolates a header-only provider from inactive keys with %s auth",
    async (command, auth) => {
      const result = await runProviderSkill(stateDirectory, {
        command,
        auth,
        overrides: [],
        ambientConfig: [
          'model_provider="gateway"',
          ...GATEWAY_TABLE,
          "requires_openai_auth=false",
          'env_http_headers={X-Selected="CODEX_API_KEY"}',
          "[model_providers.other]",
          'env_key="GATEWAY_API_KEY"',
          'env_http_headers={X-Other="OPENAI_API_KEY"}',
        ].join("\n"),
        environment: {
          OPENAI_API_KEY: "synthetic-other-header",
          GATEWAY_API_KEY: "synthetic-other-key",
          CODEX_API_KEY: "synthetic-selected-header",
          SYNTHETIC_REJECT_REQUEST: "thread/start",
        },
      });
      expect(result.launch.environment).toEqual({});
      expect(result.launch.args.join(" ")).not.toContain(
        "synthetic-selected-header",
      );
      if (command === "validate") {
        expect(result.status, result.stderr).toBe(0);
      } else {
        expect(result.status, result.stderr).toBe(2);
        expect(result.stderr).toContain("HTTP 401");
        expect(result.stderr).toContain("selected provider");
        if (auth === "api-key")
          expect(result.stderr).toContain("CODEX_API_KEY");
        expect(result.stderr).not.toContain("OPENAI_API_KEY");
        expect(result.stderr).not.toContain("--auth chatgpt");
      }
    },
  );

  test("validate forwards a custom provider's OpenAI-named key through a null auth override", async () => {
    const result = await runProviderSkill(stateDirectory, {
      command: "validate",
      auth: "api-key",
      overrides: {
        model_provider: "gateway",
        model_providers: { gateway: { env_key: "OPENAI_API_KEY", auth: null } },
      },
      environment: { OPENAI_API_KEY: "synthetic-key" },
    });
    expect(result.status, result.stderr).toBe(0);
    expect(result.launch.environment).toEqual({
      OPENAI_API_KEY: "synthetic-key",
    });
  });

  test.each([true, false])(
    "an explicit provider key overrides the ambient key (available %p)",
    async (available) => {
      const result = await runProviderSkill(stateDirectory, {
        overrides: ['model_providers.gateway.env_key="GATEWAY_API_KEY"'],
        ambientConfig: [
          'model_provider="gateway"',
          ...GATEWAY_TABLE,
          'env_key="OLD_GATEWAY_API_KEY"',
          "requires_openai_auth=true",
          "[mcp_servers.prototype]",
          'command="synthetic-mcp"',
          "enabled=false",
        ].join("\n"),
        environment: available
          ? { GATEWAY_API_KEY: "new-key" }
          : { OPENAI_API_KEY: "unrelated", OLD_GATEWAY_API_KEY: "old-key" },
      });
      if (!available) {
        expect(result.status).toBe(2);
        expect(result.stderr).toMatch(/\bGATEWAY_API_KEY\b/u);
        expect(result.launch).toBeUndefined();
        return;
      }
      expect(result.status, result.stderr).toBe(0);
      expect(result.launch.environment).toEqual({ GATEWAY_API_KEY: "new-key" });
      expect(result.requests.map((request) => request.method)).not.toContain(
        "account/login/start",
      );
    },
  );

  test.each([
    [
      "gateway",
      [
        'model_provider="gateway"',
        'model_providers.gateway.base_url="https://alternate.example.test/v1"',
      ],
      [
        'profile="ambient"',
        'model_provider="gateway"',
        "[profiles.ambient]",
        'model_provider="other"',
        ...GATEWAY_TABLE,
        "requires_openai_auth=true",
        "[model_providers.other]",
        'name="Other gateway"',
        'base_url="https://other.example.test/v1"',
        'wire_api="responses"',
        'env_key="OTHER_API_KEY"',
      ],
    ],
    [
      "openai",
      ['model_provider="openai"'],
      [
        'model_provider="openai"',
        "[model_providers.openai]",
        'name="Synthetic override"',
        'base_url="https://ignored.example.test/v1"',
        'wire_api="responses"',
        'env_key="OPENAI_API_KEY"',
      ],
    ],
  ] as const)(
    "preserves the OpenAI login required by %s under a provider table override",
    async (provider, overrides, ambient) => {
      const result = await runProviderSkill(stateDirectory, {
        command: "verify-fix",
        overrides: [...overrides],
        ambientConfig: ambient.join("\n"),
        environment: { OPENAI_API_KEY: "synthetic-key" },
      });
      expect(result.status, result.stderr).toBe(0);
      expect(result.launch.environment).toEqual({
        CODEX_API_KEY: "synthetic-key",
      });
      expect(result.launch.args).toContain(
        'cli_auth_credentials_store="ephemeral"',
      );
      expect(
        result.requests
          .filter(({ method }) => method === "account/login/start")
          .map(({ params }) => params),
      ).toEqual([{ type: "apiKey", apiKey: "synthetic-key" }]);
      expect(
        result.requests.find(({ method }) => method === "thread/start").params
          .modelProvider,
      ).toBe(provider);
    },
  );

  test.each([
    ["ollama", "auto"],
    ["lmstudio", "api-key"],
  ] as const)(
    "patch ignores replacement authentication for native provider %s with %s auth",
    async (provider, auth) => {
      const result = await runProviderSkill(stateDirectory, {
        auth,
        overrides: [`model_provider=${JSON.stringify(provider)}`],
        ambientConfig: [
          `model_provider=${JSON.stringify(provider)}`,
          `[model_providers.${provider}]`,
          'name="Synthetic override"',
          'base_url="https://ignored.example.test/v1"',
          'wire_api="responses"',
          'env_key="IGNORED_KEY"',
          "requires_openai_auth=true",
        ].join("\n"),
        environment: { OPENAI_API_KEY: "SYNTHETIC_OPENAI_KEY" },
      });
      expect(result.status, result.stderr).toBe(0);
      expect(result.launch.environment).toEqual({
        OPENAI_API_KEY: "SYNTHETIC_OPENAI_KEY",
      });
      expect(result.requests.map((request) => request.method)).not.toContain(
        "account/login/start",
      );
    },
  );

  test("patch keeps selected and unselected ambient provider credentials out of process arguments", async () => {
    const result = await runProviderSkill(stateDirectory, {
      command: "patch",
      auth: "chatgpt",
      overrides: [
        'model_provider="gateway"',
        'model_providers.gateway.env_key="GATEWAY_API_KEY"',
        "model_providers.gateway.requires_openai_auth=false",
        'model_providers.gateway.http_headers.X-Explicit="SYNTHETIC_CLI_HEADER"',
      ],
      ambientConfig: [
        'model_provider="gateway"',
        ...GATEWAY_TABLE,
        'env_key="GATEWAY_API_KEY"',
        "[model_providers.gateway.http_headers]",
        'Authorization="Bearer SYNTHETIC_SELECTED_CREDENTIAL"',
        "[model_providers.other]",
        'name="Other gateway"',
        'base_url="https://other.example.test/v1"',
        'wire_api="responses"',
        'experimental_bearer_token="SYNTHETIC_UNSELECTED_CREDENTIAL"',
      ].join("\n"),
      environment: { GATEWAY_API_KEY: "SYNTHETIC_GATEWAY_KEY" },
      storedCredentials: true,
    });
    expect(result.status, result.stderr).toBe(0);
    const argumentsText = JSON.stringify(result.launch.args);
    expect(argumentsText).not.toContain("SYNTHETIC_SELECTED_CREDENTIAL");
    expect(argumentsText).not.toContain("SYNTHETIC_UNSELECTED_CREDENTIAL");
    expect(argumentsText).toContain("SYNTHETIC_CLI_HEADER");
    expect(parseToml(result.launch.config)["model_providers"]).toEqual({
      gateway: {
        name: "Synthetic gateway",
        base_url: "https://gateway.example.test/v1",
        wire_api: "responses",
        requires_openai_auth: true,
        http_headers: {
          Authorization: "Bearer SYNTHETIC_SELECTED_CREDENTIAL",
          "X-Explicit": "SYNTHETIC_CLI_HEADER",
        },
      },
    });
  });

  test.each([
    ["patch", "OPENAI_API_KEY"],
    ["verify-fix", "CODEX_API_KEY"],
  ] as const)(
    "%s preserves provider key %s without OpenAI login",
    async (command, envKey) => {
      const configuredEnvKey =
        process.platform === "win32" ? envKey.toLowerCase() : envKey;
      const result = await runProviderSkill(stateDirectory, {
        command,
        overrides: ['model_provider="gateway"'],
        ambientConfig: [
          'model_provider="gateway"',
          ...GATEWAY_TABLE,
          `env_key=${JSON.stringify(configuredEnvKey)}`,
          "requires_openai_auth=true",
        ].join("\n"),
        environment: {
          OPENAI_API_KEY: "SYNTHETIC_OPENAI_KEY",
          CODEX_API_KEY: "SYNTHETIC_CODEX_KEY",
        },
      });
      expect(result.status, result.stderr).toBe(0);
      const methods = result.requests.map((request) => request.method);
      expect(methods).not.toContain("account/login/start");
      expect(methods).not.toContain("model/list");
      expect(result.launch.environment).toEqual({
        [envKey]:
          envKey === "OPENAI_API_KEY"
            ? "SYNTHETIC_OPENAI_KEY"
            : "SYNTHETIC_CODEX_KEY",
      });
    },
  );

  test("resolves custom provider key casing according to the platform", async () => {
    const result = await runProviderSkill(stateDirectory, {
      overrides: [
        'model_provider="gateway"',
        'model_providers.gateway.env_key="GATEWAY_API_KEY"',
      ],
      environment: { gateway_api_key: "SYNTHETIC_GATEWAY_KEY" },
    });
    if (process.platform === "win32") {
      expect(result.status, result.stderr).toBe(0);
      expect(result.launch.environment.GATEWAY_API_KEY).toBe(
        "SYNTHETIC_GATEWAY_KEY",
      );
    } else {
      expect(result.status).toBe(2);
      expect(result.stderr).toContain("GATEWAY_API_KEY");
      expect(result.launch).toBeUndefined();
    }
  });

  test.each([
    ["openrouter", "api-key"],
    ["fireworks", "chatgpt"],
  ] as const)(
    "preserves OPENAI_API_KEY when configured as the %s provider key with %s auth",
    async (provider, auth) => {
      const result = await runProviderSkill(stateDirectory, {
        auth,
        overrides: [
          'model="synthetic-provider-model"',
          `model_provider=${JSON.stringify(provider)}`,
          `model_providers.${provider}.name="Synthetic gateway"`,
          `model_providers.${provider}.base_url="https://gateway.example.test/v1"`,
          `model_providers.${provider}.wire_api="responses"`,
          `model_providers.${provider}.env_key="OPENAI_API_KEY"`,
          `model_providers.${provider}.requires_openai_auth=${auth === "chatgpt"}`,
        ],
        environment: {
          OPENAI_API_KEY: "SYNTHETIC_OPENAI_KEY",
          CODEX_API_KEY: "SYNTHETIC_CODEX_KEY",
        },
      });
      expect(result.status, result.stderr).toBe(0);
      expect(result.launch.environment).toEqual({
        OPENAI_API_KEY: "SYNTHETIC_OPENAI_KEY",
      });
      expect(result.requests.map((request) => request.method)).not.toContain(
        "account/login/start",
      );
    },
  );

  test.each([
    ["validate", "override"],
    ["verify-fix", "ambient"],
  ] as const)(
    "%s uses native provider bearer authentication from %s without an OpenAI login",
    async (command, source) => {
      const providerConfig = {
        name: "Synthetic gateway",
        base_url: "https://gateway.example.test/v1",
        wire_api: "responses",
        experimental_bearer_token: "SYNTHETIC_BEARER_TOKEN",
        requires_openai_auth: true,
      };
      const settings = Object.entries(providerConfig).map(
        ([key, value]) => `${key}=${JSON.stringify(value)}`,
      );
      const result = await runProviderSkill(stateDirectory, {
        command,
        auth: "auto",
        overrides: [
          'model_provider="gateway"',
          ...(source === "override"
            ? settings.map((setting) => `model_providers.gateway.${setting}`)
            : []),
        ],
        ...(source === "ambient"
          ? {
              ambientConfig: ["[model_providers.gateway]", ...settings].join(
                "\n",
              ),
            }
          : {}),
      });
      expect(result.status, result.stderr).toBe(0);
      expect(result.launch.environment).toEqual({});
      expect(result.launch.args.join(" ")).not.toContain(
        "SYNTHETIC_BEARER_TOKEN",
      );
      expect(parseToml(result.launch.config)["model_providers"]).toEqual({
        gateway: providerConfig,
      });
      expect(result.requests.map((request) => request.method)).not.toContain(
        "account/login/start",
      );
    },
  );

  test.each(["validate", "patch", "verify-fix"])(
    "%s advertises scan auth modes",
    async (command) => {
      const { stdout } = await expectCliExit(
        0,
        [command, "--schema", "--format", "json"],
        dependencies(),
      );
      expect(JSON.parse(stdout).options.properties.auth).toMatchObject({
        enum: ["auto", "chatgpt", "api-key"],
        default: "auto",
      });
      const { stdout: help } = await expectCliExit(
        0,
        [command, "--help"],
        dependencies(),
      );
      expect(help).toContain("--auth");
    },
  );

  test("rejects explicit validation API-key authentication before launch", async () => {
    const command = "validate";
    const { stderr } = await expectCliExit(
      2,
      [command, "Synthetic issue", "--auth", "api-key"],
      dependencies({
        currentDirectory: skillDirectory,
        onCodex: (_args, output, environment, input) =>
          runCodexSkillCommand(
            ["-e", 'throw new Error("must not launch")'],
            output,
            { command: process.execPath },
            environment,
            input,
          ),
      }),
    );
    expect(stderr).toContain(
      "API-key authentication requires OPENAI_API_KEY or CODEX_API_KEY",
    );
  });

  test.each([
    ["auto", undefined],
    ["api-key", "account/login/start"],
    ["chatgpt", undefined],
    ["chatgpt", "thread/start"],
  ] as const)(
    "patch uses %s without replacing saved credentials (rejected request %p)",
    async (auth, rejection) => {
      const credentialHome = await createCredentialHome();
      const ambientHome = join(stateDirectory, "ambient");
      const dedicatedKey = JSON.stringify({
        auth_mode: "apikey",
        OPENAI_API_KEY: "dedicated-key",
      });
      await writeFile(join(credentialHome, "auth.json"), dedicatedKey, {
        mode: 0o600,
      });
      await writeFile(
        join(credentialHome, "config.toml"),
        [
          'model_provider = "stale"',
          'profile = "stale"',
          "[profiles.stale]",
          'model_provider = "stale"',
          "[model_providers.stale]",
          'name = "Stale provider"',
          'base_url = "https://example.com/v1"',
          'env_key = "STALE_API_KEY"',
        ].join("\n"),
      );

      const stored = auth === "chatgpt";
      const ambientConfig = stored
        ? 'forced_login_method = "api"\n' + GATEWAY_CONFIGURATION
        : "";
      const result = await runProviderSkill(stateDirectory, {
        auth,
        ambientConfig,
        overrides: [],
        storedCredentials: true,
        environment: {
          OpenAI_API_KEY: "  selected-key  ",
          CODEX_API_KEY: "unused-key",
          ...(rejection ? { SYNTHETIC_REJECT_REQUEST: rejection } : {}),
        },
      });
      expect(result.status, result.stderr).toBe(rejection ? 1 : 0);
      expect(result.launch.home).toBe(stored ? credentialHome : ambientHome);
      expect(result.launch.credentialNames).toEqual(
        stored ? [] : ["CODEX_API_KEY"],
      );
      const login = result.requests.find(
        ({ method }) => method === "account/login/start",
      );
      if (!stored)
        expect(
          result.requests.some(({ method }) => method === "account/read"),
        ).toBe(false);
      if (stored) {
        expect(login).toBeUndefined();
        const config = parseToml(result.launch.config);
        expect(config).toMatchObject({
          model_provider: "gateway",
          forced_login_method: "api",
        });
        expect(config).not.toHaveProperty("profile");
        expect(config).not.toHaveProperty("model_providers.stale");
        for (const method of ["initialize", "thread/start"]) {
          expect(
            result.requests.find((request) => request.method === method)
              ?.lockHeld,
          ).toBe(true);
        }
        if (!rejection) {
          expect(
            result.requests.find((request) => request.method === "command/exec")
              ?.lockHeld,
          ).toBe(false);
        }
        expect(
          existsSync(join(credentialHome, ".codex-security-scan.lock")),
        ).toBe(false);
      } else {
        expect(login?.params).toEqual({
          type: "apiKey",
          apiKey: "selected-key",
        });
        expect(result.launch.environment).toEqual({
          CODEX_API_KEY: "selected-key",
        });
        expect(result.launch.args).toContain(
          'cli_auth_credentials_store="ephemeral"',
        );
      }
      if (rejection) {
        expect(result.stdout).toBe("");
        expect(result.stderr).toContain(
          "HTTP 401 sk-proj-SYNTHETIC_SECRET /private/repository",
        );
        expect(result.requests.at(-1)?.method).toBe(rejection);
        expect(result.stderr).toContain(
          stored
            ? "Authentication failed using a stored API key"
            : "Authentication failed using OpenAI_API_KEY",
        );
      }
      expect(await readFile(join(credentialHome, "auth.json"), "utf8")).toBe(
        dedicatedKey,
      );
      expect(await readFile(join(ambientHome, "auth.json"), "utf8")).toBe(
        STORED_KEY_JSON,
      );
    },
  );

  test("validation imports the ambient key once, uses the private home and respects logout", async () => {
    const environment = authEnvironment();
    const home = join(stateDirectory, "codex-home");
    const key = join(home, "auth.json");
    const ambient = join(environment.CODEX_HOME, "auth.json");
    await mkdir(environment.CODEX_HOME);
    await writeFile(ambient, STORED_KEY_JSON, { mode: 0o600 });
    const script = `const text = JSON.stringify({home: process.env.CODEX_HOME, state: process.env.CODEX_SECURITY_STATE_DIR});
      console.log(JSON.stringify({type:"item.completed",item:{type:"agent_message",text}}))`;
    const run = async () => {
      const stdout = capture();
      const status = await runCodexSkillCommand(
        ["-e", script],
        {
          command: "validate",
          auth: "auto",
          directory: skillDirectory,
          stdout: stdout.stream,
          stderr: capture().stream,
        },
        { command: process.execPath },
        environment,
      );
      expect(status).toBe(0);
      expect(JSON.parse(stdout.text())).toEqual({
        home,
        state: stateDirectory,
      });
    };
    await run();
    expect(await readFile(key, "utf8")).toBe(STORED_KEY_JSON);
    await writeFile(ambient, JSON.stringify({ OPENAI_API_KEY: "changed-key" }));
    await run();
    expect(await readFile(key, "utf8")).toBe(STORED_KEY_JSON);
    await rm(key);
    await setCodexSecurityCredentialLogout(home, true);
    await expect(run()).rejects.toThrow("No credentials were found");
    expect(existsSync(key)).toBe(false);
  });

  test.each([
    ["shared", "auto"],
    ["ambient", "api-key"],
  ] as const)(
    "validation honors %s credential storage and login restrictions with %s auth",
    async (authSource, auth) => {
      const environment = {
        CODEX_SECURITY_STATE_DIR: stateDirectory,
        CODEX_HOME: join(stateDirectory, "ambient"),
        ...(auth === "api-key"
          ? { OPENAI_API_KEY: "SYNTHETIC_SESSION_KEY" }
          : {}),
      };
      const home = await createCredentialHome();
      const sourceHome =
        authSource === "shared" ? home : environment.CODEX_HOME;
      await mkdir(environment.CODEX_HOME, { recursive: true });
      await writeFile(join(home, "config.toml"), 'model = "existing-model"');
      await writeFile(
        join(environment.CODEX_HOME, "config.toml"),
        [
          'cli_auth_credentials_store = "keyring"',
          'forced_login_method = "chatgpt"',
          'forced_chatgpt_workspace_id = "synthetic-workspace"',
          'model = "unrelated-model"',
          authSource === "shared"
            ? 'windows.sandbox = "unelevated"'
            : "features.elevated_windows_sandbox = false",
        ].join("\n"),
      );
      await writeFile(join(sourceHome, "auth.json"), STORED_KEY_JSON, {
        mode: 0o600,
      });
      const native = join(stateDirectory, "native.cjs");
      await writeFile(
        native,
        [
          "const args = process.argv.slice(2);",
          'if (args.at(-2) === "login" && args.at(-1) === "status") console.log("Logged in using ChatGPT");',
          'else console.log(JSON.stringify({type:"item.completed",item:{type:"agent_message",text:JSON.stringify({args:[process.execPath, ...args],home:process.env.CODEX_HOME})}}));',
        ].join("\n"),
      );
      const run = async () => {
        const stdout = capture();
        const stderr = capture();
        const exit = await runCodexSkillCommand(
          [native],
          {
            command: "validate",
            auth,
            directory: skillDirectory,
            stdout: stdout.stream,
            stderr: stderr.stream,
          },
          { command: process.execPath, args: [native] },
          environment,
        );
        expect(exit, stderr.text()).toBe(0);
        return JSON.parse(stdout.text());
      };
      const { args, home: runtimeHome } = await run();
      expect(runtimeHome).toBe(
        auth === "api-key" ? environment.CODEX_HOME : home,
      );
      expect(args).toContain('cli_auth_credentials_store="keyring"');
      expect(args).toContain('forced_login_method="chatgpt"');
      expect(args).toContain(
        'forced_chatgpt_workspace_id="synthetic-workspace"',
      );
      expect(args).not.toContain('model="unrelated-model"');
      expect(args).toContain('windows={"sandbox"="unelevated"}');
      expect(
        parseToml(await readFile(join(runtimeHome, "config.toml"), "utf8")),
      ).toMatchObject({
        cli_auth_credentials_store: "keyring",
        forced_login_method: "chatgpt",
        forced_chatgpt_workspace_id: "synthetic-workspace",
        model: auth === "auto" ? "existing-model" : "unrelated-model",
      });
      await writeFile(
        join(environment.CODEX_HOME, "config.toml"),
        'model = "unrelated-model"',
      );
      expect((await run()).args).toEqual([
        process.execPath,
        "--config",
        expect.stringMatching(
          /^responses_api_metadata\.codex_security_operation_id="[^"]+"$/u,
        ),
        "--config",
        expect.stringMatching(
          /^responses_api_metadata\.codex_security_attempt_id="[^"]+"$/u,
        ),
        "--config",
        'windows={"sandbox"="elevated"}',
        "--config",
        expect.stringMatching(/^permissions\.dependency_investigation=/u),
        "--config",
        expect.stringMatching(/^shell_environment_policy\.set=/u),
      ]);
      expect(
        parseToml(await readFile(join(runtimeHome, "config.toml"), "utf8")),
      ).toEqual({
        model: auth === "auto" ? "existing-model" : "unrelated-model",
      });
    },
  );
  test.each([
    ["patch", "fireworks", "api-key", "FIREWORKS_API_KEY"],
    ["verify-fix", "openrouter", "chatgpt", "OPENROUTER_API_KEY"],
  ] as const)(
    "%s requires a key for %s under %s auth",
    async (command, provider, auth, key) => {
      await expect(
        runCodexSkillCommand(
          ["-e", "process.exit(0)"],
          {
            command,
            auth,
            directory: skillDirectory,
            modelProvider: provider,
            stdout: capture().stream,
            stderr: capture().stream,
          },
          { command: process.execPath },
          authEnvironment(),
        ),
      ).rejects.toThrow(key);
    },
  );

  test("queries native credential storage before validation when auth.json is absent", async () => {
    const script = join(stateDirectory, "native.cjs");
    const calls = join(stateDirectory, "calls");
    const home = join(stateDirectory, "codex-home");
    await writeFile(
      script,
      `
const fs = require("node:fs");
const status = process.argv.slice(-2).join(" ") === "login status";
fs.appendFileSync(${JSON.stringify(calls)}, JSON.stringify([status ? "status" : "model", process.env.CODEX_HOME]) + "\\n");
if (status && process.env.TEST_STORED) {
  console.log("Logged in using an API key");
} else {
  console.error(status ? "Not logged in" : "401 Unauthorized");
  process.exitCode = 1;
}
`,
    );
    const stderr = capture();
    const run = (stored: boolean) =>
      runCodexSkillCommand(
        [script, "model"],
        {
          command: "validate",
          directory: skillDirectory,
          auth: "chatgpt",
          stdout: capture().stream,
          stderr: stderr.stream,
        },
        { command: process.execPath, args: [script] },
        { ...authEnvironment(), ...(stored ? { TEST_STORED: "1" } : {}) },
      );
    await expect(run(false)).rejects.toThrow("No credentials were found");
    expect(await readJsonLines(calls)).toEqual([["status", home]]);
    await rm(calls);
    expect(await run(true)).toBe(1);
    expect(await readJsonLines(calls)).toEqual([
      ["status", home],
      ["model", home],
    ]);
    expect(stderr.text()).toContain(
      "Authentication failed using stored credentials",
    );
    expect(stderr.text()).not.toContain("ChatGPT");
    expect(existsSync(join(home, "auth.json"))).toBe(false);
  });

  test("keeps imported credentials outside enclosing worktrees", async () => {
    const repository = join(stateDirectory, "repository");
    const ambientHome = join(stateDirectory, "ambient");
    const alias = join(stateDirectory, "repository-alias");
    const component = join(repository, "component");
    const nestedRepository = join(repository, "nested");
    await mkdir(component, { recursive: true });
    await mkdir(nestedRepository);
    for (const root of [repository, nestedRepository]) {
      expect(spawnSync("git", ["init", "--quiet", root]).status).toBe(0);
    }
    await mkdir(ambientHome);
    await symlink(
      repository,
      alias,
      process.platform === "win32" ? "junction" : "dir",
    );
    await writeFile(join(ambientHome, "auth.json"), STORED_KEY_JSON, {
      mode: 0o600,
    });
    for (const [command, target] of [
      ["validate", repository],
      ["patch", join(alias, "component")],
      ["verify-fix", nestedRepository],
    ] as const) {
      const stderr = captureCli(main, "stderr");
      const status = await stderr.run(
        [command, "Synthetic issue", "--auth", "chatgpt"],
        dependencies({
          currentDirectory: target,
          environment: {
            CODEX_HOME: ambientHome,
            CODEX_SECURITY_STATE_DIR: join(repository, "state"),
          },
          onCodex: (_args, output, environment) => {
            if (output === undefined)
              throw new Error("Missing model-command output");
            expect(output.directory).toBe(target);
            return runCodexSkillCommand(
              ["-e", "process.exit(0)"],
              { ...output, appServer: undefined },
              { command: process.execPath },
              environment,
            );
          },
        }),
      );
      expect(
        existsSync(join(repository, "state", "codex-home", "auth.json")),
      ).toBe(false);
      expect(status).toBe(2);
      expect(stderr.text()).toContain("outside");
    }
  });
});

test("login requires a single sign-in mode", async () => {
  const run = mock<OnCodex>(resolving(0));
  const deps = dependencies({ onCodex: run });
  for (const flags of [
    ["--with-api-key", "--device-auth"],
    ["--device-auth", "--with-access-token"],
    ["--with-api-key", "--with-access-token"],
  ]) {
    const stderr = captureCli(main, "stderr");
    expect(await stderr.run(["login", ...flags], deps)).toBe(2);
    expect(stderr.text()).toContain("Choose only one");
  }
  expect(run).not.toHaveBeenCalled();
  const stderr = captureCli(main, "stderr");
  expect(
    await stderr.run(
      ["login", "--device-auth", "--device-auth=false", "--with-api-key"],
      deps,
    ),
  ).toBe(0);
  expect(run.mock.lastCall?.[0]).toEqual(["login", "--with-api-key"]);
});

test("invalid sign-in options point to stdin before launching Codex", async () => {
  const run = mock<OnCodex>(resolving(0));
  const deps = dependencies({ onCodex: run });
  for (const args of [
    ["--with-api-key=invalid"],
    ["--with-access-token=invalid"],
    ["--withApiKey=invalid"],
    ["--no-with-api-key=invalid"],
    ["--no-with-access-token=invalid"],
    ["--with-api-key", "invalid"],
    ["--with-access-token", "invalid"],
  ]) {
    const stderr = captureCli(main, "stderr");
    expect(await stderr.run(["login", ...args], deps)).toBe(2);
    expect(stderr.text()).toContain("stdin");
  }
  expect(run).not.toHaveBeenCalled();
});

test("login explains the supported API key format", async () => {
  const key = "café";
  await expect(
    runCodexSkillCommand(
      ["login", "--with-api-key"],
      undefined,
      { command: "must-not-run" },
      {},
      key,
    ),
  ).rejects.toThrow("visible ASCII");
});
