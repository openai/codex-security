import { chmod, mkdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { readCodexHomeConfig } from "../src/auth.js";
import { main } from "../src/cli.js";
import { ContractValidationError, IncompleteScanError } from "../src/errors.js";
import { completedEvents, runEvents } from "./support/api-events.js";
import { runWorkbench } from "../src/runtime.js";
import { PLUGIN_ROOT, copyCompletedScan } from "./plugin-root.js";
import { dependencies } from "./cli-fixtures.js";
import { throwing } from "./support/errors.js";
import { createCliTest } from "./support/cli-run.js";
import { temporaryDirectory } from "./support/temporary-directories.js";

const controls = "\u001b]52;c;U1lOVEhFVElD\u0007\u009b2J";
const detail = `Synthetic sk-proj-SYNTHETIC_KEY_123 ${controls}\nsecond diagnostic line`;
const escapedDetail =
  "Synthetic sk-proj-SYNTHETIC_KEY_123  ]52;c;U1lOVEhFVElD  2J\nsecond diagnostic line";
const escapedSingleLineDetail =
  "Synthetic sk-proj-SYNTHETIC_KEY_123  ]52;c;U1lOVEhFVElD  2J second diagnostic line";

test("scans list retains actual SQLite diagnostics and recovery advice", async () => {
  const root = await temporaryDirectory("history-database-diagnostic-", true);
  const stateDirectory = join(root, "state");
  const database = join(stateDirectory, "workbench.sqlite3");
  try {
    await mkdir(database, { recursive: true });
    const environment = {
      ...process.env,
      CODEX_SECURITY_STATE_DIR: stateDirectory,
    };
    const { stdout, stderr, runCli } = createCliTest(main);
    expect(
      await runCli(
        ["scans", "list"],
        dependencies({
          currentDirectory: root,
          environment,
          onWorkbench: (args, input, signal) =>
            runWorkbench(
              { pluginRoot: PLUGIN_ROOT, environment, signal },
              args,
              input,
            ),
        }),
      ),
    ).toBe(2);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain("Traceback");
    expect(stderr.text()).toContain(
      "sqlite3.OperationalError: unable to open database file",
    );
    expect(stderr.text()).toContain(database);
    expect(stderr.text()).toContain("SQLite journal files are writable");
    expect(stderr.text().match(/CODEX_SECURITY_STATE_DIR/gu)).toHaveLength(1);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("feedback escapes real config diagnostics only at the text output boundary", async () => {
  const root = await temporaryDirectory("feedback-config-diagnostic-", true);
  const environment = { CODEX_HOME: root };
  try {
    await writeFile(join(root, "config.toml"), `broken = "${controls}"\n`, {
      mode: 0o600,
    });
    const failure = await readCodexHomeConfig(environment).catch(
      (error: unknown) => error,
    );
    expect(failure).toBeInstanceOf(Error);
    expect((failure as Error).message).toContain(controls);
    expect(((failure as Error).cause as Error).message).toContain(controls);
    const { stdout, stderr, runCli } = createCliTest(main);
    expect(
      await runCli(
        ["feedback", "--reason", "Synthetic problem"],
        dependencies({ environment }),
      ),
    ).toBe(2);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain(
      "Could not read the configured Codex provider",
    );
    expect(stderr.text()).toContain("]52;c;U1lOVEhFVElD");
    expect(stderr.text()).not.toMatch(
      /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/u,
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test.each(
  [
    ["feedback", "scan-known", "--reason", "Synthetic problem"],
    ["export", "scan", "--export-format", "json", "--output", "-"],
  ].map((args) => ({ args })),
)("escapes multiline failures in $args", async ({ args }) => {
  const { stdout, stderr, runCli } = createCliTest(main);
  const deps = dependencies({ onWorkbench: throwing(detail) });
  deps.exportFindings = throwing(detail);
  expect(await runCli(args, deps)).toBe(2);
  expect(stdout.text()).toBe("");
  expect(stderr.text()).toContain(escapedDetail);
  expect(stderr.text()).not.toContain(controls);
});

async function scanFailureMessage(
  failure: Error,
  storedApiKey = false,
): Promise<string> {
  const deps = dependencies({
    onTurn: (_repository, options) => {
      if (storedApiKey)
        options.onAuthentication?.({
          method: "stored_credentials",
          credentialType: "api_key",
          verified: false,
        });
    },
    onRun: () => {
      throw failure;
    },
  });
  const { stdout, stderr, runCli } = createCliTest(main);
  expect(await runCli(["scan", ".", "--json"], deps)).toBe(2);
  const output = JSON.parse(stdout.text());
  expect(output).toMatchObject({ status: "failed", code: "SCAN_FAILED" });
  expect(stderr.text()).toContain(output.message);
  expect(stderr.text()).not.toContain(controls);
  return output.message;
}

test("retains the full incomplete worker diagnostic around native refresh advice", async () => {
  const recovery =
    "Your access token could not be refreshed because you have since logged out or signed in to another account. Please sign in again.";
  const failure = new IncompleteScanError(`Worker: ${recovery} ${detail}`);
  expect(await scanFailureMessage(failure)).toBe(
    `Worker: ${recovery} ${escapedSingleLineDetail}`,
  );
  expect(failure.message).toContain(detail);
});

test.each([
  ["EACCES", IncompleteScanError],
  ["EISDIR", Error],
] as const)(
  "recognizes %s through nested scan failures",
  async (code, Failure) => {
    const cause = Object.assign(new Error("Filesystem failure"), { code });
    const failure = new Failure("Artifact: permission denied", {
      cause: new Error("Read failed", { cause }),
    });
    expect(await scanFailureMessage(failure)).toBe(
      "Artifact: permission denied",
    );
  },
);

test("gives stored API-key advice on a forbidden worker request", async () => {
  const message = await scanFailureMessage(
    new IncompleteScanError("403 access denied"),
    true,
  );
  expect(message).toContain("403 access denied");
  expect(message).toContain(
    "The stored API key cannot access the configured model",
  );
  expect(message).not.toContain("stored ChatGPT credentials");
});

test.each([
  ["401", IncompleteScanError, "provide a valid API key"],
  ["403", IncompleteScanError, "cannot access the configured model"],
  ["429", IncompleteScanError, "reached its rate limit"],
  ["invalid.api.key", Error, "Authentication failed"],
  ["token.expired", Error, "Authentication failed"],
  ["model.access", Error, "cannot access the configured model"],
  [
    "Your access token could not be refreshed because your refresh token has expired. Please log out and sign in again.",
    IncompleteScanError,
    "stored ChatGPT sign-in could not be refreshed",
  ],
] as const)(
  "keeps the scan diagnostic when adding %s advice",
  async (diagnostic, Failure, advice) => {
    const message = await scanFailureMessage(
      new Failure(`${diagnostic}: ${detail}`),
    );
    expect(message).toContain(`${diagnostic}: ${escapedSingleLineDetail}`);
    expect(message.split(advice)).toHaveLength(2);
  },
);

test.each([
  "https://example.test/v1?error=invalid.api.key",
  "https://example.test/v1#model.not.found",
])("preserves URL diagnostic %s without credential advice", async (url) => {
  const diagnostic = `error sending request for url (${url})`;
  expect(await scanFailureMessage(new Error(diagnostic))).toBe(diagnostic);
});

test("successful raw exports preserve terminal controls as artifact bytes", async () => {
  const deps = dependencies();
  deps.exportFindings = async () => Buffer.from(detail);
  const { stdout, stderr, runCli } = createCliTest(main);
  expect(
    await runCli(
      ["export", "scan", "--export-format", "json", "--output", "-"],
      deps,
    ),
  ).toBe(0);
  expect(stdout.text()).toBe(detail);
  expect(stderr.text()).toBe("");
});

for (const command of ["import", "owners"] as const) {
  test(`${command} escapes actual malformed JSON diagnostics`, async () => {
    const root = await temporaryDirectory("malformed-json-diagnostic-", true);
    try {
      const source = "\u009b2J";
      const input = join(root, "findings.json");
      await writeFile(input, source);
      const { stdout, stderr, runCli } = createCliTest(main);
      expect(
        await runCli(
          command === "import"
            ? [
                "scan",
                "import",
                "--json",
                input,
                "--dry-run",
                "--format",
                "json",
              ]
            : ["suggest-owners", input],
          dependencies({ currentDirectory: root }),
        ),
      ).toBe(2);
      expect(stderr.text()).toContain("Findings JSON");
      expect(stderr.text()).not.toMatch(
        /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/u,
      );
      expect(stdout.text()).toBe("");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
}

test.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
  "preserves artifact permission failures through the SDK and CLI",
  async () => {
    const root = await temporaryDirectory(
      "artifact-permission-diagnostic-",
      true,
    );
    const scanDir = await copyCompletedScan(root);
    try {
      await chmod(scanDir, 0o600);
      const failure = await runEvents(scanDir, completedEvents()).catch(
        (error: unknown) => error,
      );
      expect(failure).toBeInstanceOf(ContractValidationError);
      const cause = (failure as Error).cause as NodeJS.ErrnoException;
      expect(cause.code).toBe("EACCES");
      expect(cause.path).toBe(join(scanDir, "scan-manifest.json"));
      expect((failure as Error).message).toContain(cause.message);

      const { stdout, stderr, runCli } = createCliTest(main);
      expect(
        await runCli(
          ["scan", ".", "--json"],
          dependencies({
            onRun: () => {
              throw failure;
            },
          }),
        ),
      ).toBe(2);
      expect(stderr.text()).toContain(cause.message);
      expect(JSON.parse(stdout.text()).message).toContain(cause.message);
      expect((failure as Error).cause).toBe(cause);
    } finally {
      await chmod(scanDir, 0o700);
      await rm(root, { recursive: true, force: true });
    }
  },
);
