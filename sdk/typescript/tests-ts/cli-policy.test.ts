import { lstat, mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { afterEach, expect, test, mock } from "bun:test";
import { main } from "../src/cli.js";
import { capture, dependencies, FakeSignals } from "./cli-fixtures.js";
import { createPolicyClient, policyEvents } from "./support/policy-client.js";
import {
  POLICY,
  createPolicyTestFixtures,
  stageResult,
} from "./support/security-policy.js";
import { rejecting, throwing } from "./support/errors.js";
import { expectCliExit } from "./support/cli-expect.js";
import {
  createCliTest,
  selectionPrompt,
  failingOutput,
} from "./support/cli-run.js";

const { fixture, cleanup } = createPolicyTestFixtures();
afterEach(cleanup);
type Client = ReturnType<typeof createPolicyClient>;
const envelope = ["--json", "--full-output"];

async function policy(
  options: Parameters<typeof createPolicyClient>[1] = {},
  configure?: (client: Client) => void,
) {
  const f = await fixture();
  const signals = new FakeSignals();
  const deps = dependencies({
    currentDirectory: f.repository,
    signals,
    environment: { CODEX_HOME: join(f.root, "ambient") },
  });
  let client: Client | undefined;
  deps.createPolicySecurity = (config) => {
    client = createPolicyClient(f, {
      ...options,
      config,
      surface: "cli",
      environment: deps.environment,
    });
    configure?.(client);
    return client.security;
  };
  return { ...f, signals, deps, client: () => client };
}

function credentials(deps: ReturnType<typeof dependencies>) {
  deps.policyPrompt = { isInteractive: () => true, input: async () => "" };
  deps.environment = {
    ...deps.environment,
    CODEX_API_KEY: "synthetic-private-key",
  };
  deps.hasStoredChatGPTSignIn = async () => true;
  const select = mock(throwing("unexpected credential chooser"));
  deps.scanAuthenticationPrompt = selectionPrompt(select);
  return select;
}

test("documents how to generate an unapplied policy draft", async () => {
  const { stdout } = await expectCliExit(
    0,
    ["policy", "--help"],
    dependencies(),
  );
  expect(stdout).toContain("SECURITY.md");
  expect(stdout).not.toMatch(/--(?:apply|write|outputDir)/u);
  expect(stdout).toContain("--headless");
  expect(stdout).toContain(
    "codex-security policy . --output-dir ../policy-draft --json",
  );
});

test("preflights and generates a component policy with the selected model and effort", async () => {
  const f = await policy();
  const component = join(f.repository, "component");
  await mkdir(component);
  await writeFile(join(f.root, "knowledge.md"), "System context");
  const select = credentials(f.deps);
  const args = [
    "policy",
    "--path",
    "component",
    "--output-dir",
    "../policy",
    "--model",
    "gpt-5.6-terra",
    "--effort",
    "high",
    "--knowledge-base",
    "../knowledge.md",
  ];
  const { stdout } = await expectCliExit(
    0,
    [...args, "--dry-run", "--json"],
    f.deps,
  );
  expect(JSON.parse(stdout)).toMatchObject({
    dryRun: true,
    model: "gpt-5.6-terra",
    reasoningEffort: "high",
    targetPath: join(component, "SECURITY.md"),
    outputDir: f.outputDir,
  });
  expect(f.client()!.prepare).not.toHaveBeenCalled();
  expect(await readdir(f.outputDir)).toEqual([]);

  const cli = await expectCliExit(0, [...args, ...envelope], f.deps);
  const result = JSON.parse(cli.stdout);
  expect(result).toMatchObject({
    ok: true,
    data: {
      status: "draft",
      targetPath: join(component, "SECURITY.md"),
      draftPath: join(f.outputDir, "SECURITY.md"),
      threatModelPath: join(f.outputDir, "threatmodel.md"),
      cost: { model: "gpt-5.6-terra", inputTokens: 300, outputTokens: 30 },
    },
  });
  expect(await readFile(result.data.draftPath, "utf8")).toBe(POLICY);
  expect(await readFile(result.data.threatModelPath, "utf8")).toContain(
    "threat_model",
  );
  expect(await readdir(component)).toEqual([]);
  expect(cli.stderr).toContain("[1/3]");
  expect(cli.stderr).toContain("$0.00096–$0.00174 (standard, context unknown)");
  expect(cli.stderr).not.toContain("Requests must be authorized");
  expect(select).not.toHaveBeenCalled();
  const client = f.client()!;
  expect(client.configuration().apiKey).toBe("synthetic-private-key");
  expect(client.configuration().config).toMatchObject({
    model: "gpt-5.6-terra",
    model_reasoning_effort: "high",
  });
  const extracted =
    client.configuration().env!["CODEX_SECURITY_KNOWLEDGE_BASE"]!;
  expect(dirname(extracted)).toBe(f.outputDir);
  expect(client.threads[0]!.additionalDirectories).toContain(extracted);
  expect(client.prompts).toHaveLength(3);
  for (const prompt of client.prompts) {
    expect(prompt).toContain("Read the user-supplied knowledge base");
    expect(prompt).toContain(JSON.stringify(extracted));
  }
  await expect(lstat(extracted)).rejects.toMatchObject({ code: "ENOENT" });
  expect(await readdir(f.repository)).toEqual(["component"]);
  const threads = client.threads.length;
  await expect(
    client.security.preflightPolicy(join(f.root, "missing-repository")),
  ).rejects.toThrow("CodexSecurity is closed");
  expect(client.threads).toHaveLength(threads);
});

test("file profiles with command authentication and automated calls skip the credential chooser", async () => {
  const f = await policy({}, ({ security }) => {
    security.generatePolicy = async () => draft;
  });
  const draft = await f.generate();
  const select = credentials(f.deps);
  const home = f.deps.environment["CODEX_HOME"]!;
  await mkdir(home, { mode: 0o700 });
  await writeFile(
    join(home, "review.config.toml"),
    [
      'model_provider = "gateway"',
      "[model_providers.gateway]",
      'name = "Gateway"',
      'wire_api = "responses"',
      "[model_providers.gateway.auth]",
      'command = "synthetic-auth"',
    ].join("\n"),
  );
  const { stderr, runCli } = createCliTest(main, { stderr: true });
  for (const flags of [
    ["--codex", 'profile="review"'],
    ["--headless"],
    ["--dry-run"],
    ["--auth", "api-key"],
  ]) {
    expect(await runCli(["policy", ...flags], f.deps), stderr.text()).toBe(0);
  }
  f.deps.environment = { ...f.deps.environment, CI: "1" };
  expect(await runCli(["policy"], f.deps)).toBe(0);
  expect(select).not.toHaveBeenCalled();
});

test("SIGTERM cancels credential selection before creating a policy client", async () => {
  const f = await policy();
  credentials(f.deps);
  let signal: AbortSignal | undefined;
  f.deps.scanAuthenticationPrompt = selectionPrompt(
    async (_message, _options, _presentation, selected) => {
      signal = selected;
      queueMicrotask(() => f.signals.emit("SIGTERM"));
      return new Promise<never>(() => {});
    },
  );
  await expectCliExit(143, ["policy"], f.deps, { stderr: true });
  expect(signal?.aborted).toBe(true);
  expect(f.client()).toBeUndefined();
  expect(f.signals.listeners.get("SIGTERM")?.size).toBe(0);
});

test("a missing final usage measurement keeps the estimate incomplete", async () => {
  const f = await policy({
    stream: async function* (stage) {
      for await (const event of policyEvents(stage)) {
        if (stage === "policy" && event.type === "turn.completed")
          throw new TypeError(
            "Cannot read properties of null (reading 'cache_write_input_tokens')",
          );
        yield event;
      }
    },
  });
  const { stdout, stderr } = await expectCliExit(
    0,
    ["policy", "--json"],
    f.deps,
  );
  expect(JSON.parse(stdout).cost).toBeNull();
  expect(stderr).not.toContain("estimated cost:");
});

test.each(["sync", "async"] as const)(
  "preserves a draft across %s diagnostic failures",
  async (kind) => {
    const f = await policy();
    const stdout = capture();
    const stderr = failingOutput(kind);
    const flags = kind === "sync" ? [] : ["--json"];
    expect(
      await main(
        ["policy", "--output-dir", "../policy", ...flags],
        stdout.stream,
        stderr.stream,
        f.deps,
      ),
    ).toBe(0);
    await stderr.check();
    if (kind === "async")
      expect(JSON.parse(stdout.text()).status).toBe("draft");
    expect(await readFile(join(f.outputDir, "SECURITY.md"), "utf8")).toBe(
      POLICY,
    );
  },
);

test("reports preview and cleanup failures while keeping the completed draft", async () => {
  const f = await policy({}, ({ security }) => {
    security.previewPolicy = rejecting("Python preview failed");
    const close = security.close.bind(security);
    security.close = async () => {
      await close();
      throw new Error("synthetic cleanup failure");
    };
  });
  const { stderr } = await expectCliExit(
    0,
    ["policy", "--output-dir", "../policy"],
    f.deps,
  );
  expect(stderr).toContain("Python preview failed");
  expect(stderr).toContain("Could not clean up the policy runtime");
  const path = join(f.outputDir, "SECURITY.md");
  expect(stderr).toContain(path);
  expect(await readFile(path, "utf8")).toBe(POLICY);
});

test("uses the selected credential and owner answer in the policy workflow", async () => {
  const f = await policy();
  credentials(f.deps);
  f.deps.scanAuthenticationPrompt = selectionPrompt(
    async (message, choices) => {
      expect(message).toContain("policy generation");
      expect<string[]>(choices.map(({ value }) => value)).toEqual([
        "chatgpt",
        "api-key",
      ]);
      return choices[0]!.value;
    },
  );
  f.deps.policyPrompt!.input = async (question) => {
    expect(question).toContain("internet-facing");
    return "Private service";
  };
  const { stderr } = await expectCliExit(0, ["policy"], f.deps, {
    stderr: true,
  });
  expect(f.client()!.configuration().apiKey).toBeUndefined();
  expect(f.client()!.configuration().env?.["CODEX_API_KEY"]).toBeUndefined();
  expect(f.client()!.prompts[1]).toContain("Private service");
  expect(stderr).toContain("CODEX_API_KEY");
  expect(stderr).not.toContain("synthetic-private-key");
  expect(stderr).toContain("--- /dev/null");
  expect(stderr).toContain("+Requests must be authorized");
  expect(stderr).toContain("Review notes:");
  expect(stderr).toContain("No repository files changed");
  expect(await readdir(f.repository)).toEqual([]);
});

test("cancels a dry run even if preflight returns after SIGTERM", async () => {
  let signal: AbortSignal | undefined;
  const f = await policy({}, ({ security }) => {
    const preflight = security.preflightPolicy.bind(security);
    security.preflightPolicy = async (repository, options) => {
      signal = options?.signal;
      const result = await preflight(repository, options);
      f.signals.emit("SIGTERM");
      return result;
    };
  });
  const { stdout } = await expectCliExit(
    143,
    ["policy", "--dry-run", "--json"],
    f.deps,
  );
  expect(signal?.aborted).toBe(true);
  expect(stdout).toBe("");
  expect(f.signals.listeners.get("SIGTERM")?.size).toBe(0);
  await expect(f.client()!.preflight()).rejects.toThrow("closed");
});

test("terminal displays escape controls while machine formats preserve policy bytes", async () => {
  const controls =
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069";
  const scope = `component${controls}name`;
  const note = "Review\u202ethis\u001b[2J";
  const content = `${POLICY}\n${note}\nTrailing spaces  `;
  const f = await policy({}, ({ security }) => {
    security.generatePolicy = async (_repo, options) => {
      expect(options?.answerQuestions).toBeUndefined();
      return draft;
    };
  });
  await mkdir(join(f.repository, scope));
  const draft = await f.generate({
    path: scope,
    run: async (stage) => stageResult(stage, content, note),
  });
  const args = ["policy", "--path", scope];
  const { stderr: preview } = await expectCliExit(0, args, f.deps);
  expect(preview).not.toMatch(/[\u001b\p{Bidi_Control}]/u);
  expect(preview).toContain("\\u001b[2J");
  expect(preview).toContain("+Trailing spaces  ");
  for (const char of controls)
    expect(preview).toContain(
      `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`,
    );
  credentials(f.deps);
  const run = async (...flags: string[]) => {
    const { stdout, stderr } = await expectCliExit(
      0,
      [...args, ...flags],
      f.deps,
      {
        stdout: true,
        stderr: true,
      },
    );
    expect(stderr).not.toContain("Policy target:");
    return stdout;
  };
  for (const output of [await run("--dry-run"), await run("--format=toon")]) {
    expect(output).not.toMatch(/[\u001b\p{Bidi_Control}]/u);
    expect(output).toContain("\\u202e");
  }
  expect(JSON.parse(await run("--json"))).toMatchObject({
    scope,
    reviewNotes: expect.arrayContaining([note]),
  });
  expect(await run("--format", "md")).toBe(content);
  expect(await run("--format", "md", "--filter-output", "status")).toContain(
    "draft",
  );
  expect(Number(await run("--token-count"))).toBeGreaterThan(0);
  const slice = await run(
    "--format",
    "md",
    "--token-offset",
    "1",
    "--token-limit",
    "4",
  );
  expect(slice).toContain("[truncated: showing tokens ");
  expect(slice).not.toContain(POLICY);
  const full = await run("--format", "md", "--full-output");
  expect(full).toContain("## data");
  expect(full).toContain(POLICY.trim());
});

test.each([false, true])(
  "reports a failed policy turn with its saved artifacts (interrupted %s)",
  async (interrupted) => {
    let signal: AbortSignal | undefined;
    const f = await policy({
      stream: async function* (stage, selected) {
        if (stage === "policy") {
          signal = selected;
          if (interrupted) f.signals.emit("SIGINT");
          yield {
            type: "turn.failed",
            error: { message: "Synthetic generation failure" },
          };
          return;
        }
        yield* policyEvents(stage);
      },
    });
    const { stdout, stderr } = await expectCliExit(
      interrupted ? 130 : 2,
      ["policy", "--output-dir", "../policy", ...envelope],
      f.deps,
    );
    if (interrupted) expect(signal?.aborted).toBe(true);
    const result = JSON.parse(stdout);
    expect(result).toMatchObject({
      ok: false,
      error: { code: "POLICY_FAILED" },
    });
    expect(result.error.message).toContain(
      interrupted ? "Ctrl-C" : "Synthetic generation failure",
    );
    expect(result).not.toHaveProperty("data");
    expect(stderr).toContain(result.error.message);
    expect(stderr).toContain(`Saved artifacts: ${f.outputDir}`);
    expect(await readdir(f.outputDir)).toContain("threatmodel.md");
    expect(await readdir(f.repository)).toEqual([]);
    await expect(f.client()!.preflight()).rejects.toThrow("closed");
    expect(f.signals.listeners.get("SIGINT")?.size).toBe(0);
  },
);

test("argument and setup errors reach full-output stdout before policy initialization", async () => {
  const deps = dependencies();
  deps.createPolicySecurity = mock(
    throwing("unexpected policy initialization"),
  );
  deps.currentDirectory = throwing("Working directory is unavailable");
  for (const [args, message] of [
    [["policy", "--write", ...envelope], "Unknown flag"],
    [[...envelope, "policy", "--path"], "Missing value"],
    [["policy", "--path", "--headless", ...envelope], "Missing value"],
    [[...envelope, "policy", ".", "extra"], "Unexpected positional argument"],
    [["policy", "--max-cost", "0", ...envelope], "Too small"],
  ] as const) {
    const { stdout, stderr } = await expectCliExit(2, args, deps);
    expect(stderr).not.toContain('"ok": false');
    expect(JSON.parse(stdout)).toMatchObject({
      ok: false,
      error: { message: expect.stringContaining(message) },
    });
  }
  const stdout = capture();
  expect(
    await main(
      ["policy", ...envelope],
      stdout.stream,
      { write: throwing("Diagnostic output failed") },
      deps,
    ),
  ).toBe(2);
  expect(JSON.parse(stdout.text())).toMatchObject({
    ok: false,
    error: {
      code: "POLICY_FAILED",
      message: "Working directory is unavailable",
    },
  });
  expect(deps.createPolicySecurity).not.toHaveBeenCalled();
});

test("Ctrl-C at an owner question cancels policy generation without a process signal", async () => {
  const f = await policy();
  f.deps.policyPrompt = {
    isInteractive: () => true,
    input: async () => {
      throw Object.assign(new Error("Prompt closed"), {
        name: "ExitPromptError",
      });
    },
  };
  const { stderr } = await expectCliExit(130, ["policy"], f.deps, {
    stderr: true,
  });
  expect(stderr).toContain("canceled by Ctrl-C");
  expect(f.client()!.prompts).toHaveLength(1);
  expect(await readdir(f.repository)).toEqual([]);
});
