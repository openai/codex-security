import { Writable } from "node:stream";
import { expect, mock, test } from "bun:test";
import { main } from "../src/cli.js";
import { capture, dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";

test("Semgrep import advertises its saved report format and native finding JSON strings", async () => {
  const cli = createCliTest(main);
  const code = await cli.runCli(
    ["import", "semgrep", "--schema", "--json"],
    dependencies(),
  );
  expect(code).toBe(0);
  expect(JSON.parse(cli.stdout.text()).output).toMatchObject({
    properties: {
      format: { const: "semgrep-platform-findings/v2" },
      project: { properties: { id: { type: "string" } } },
      product: { enum: ["sast", "sca", "ai_sast"] },
      findings: { type: "array", items: { type: "string" } },
    },
  });
});

test("publish validation names the missing CLI options and preserves machine error fields", async () => {
  const args = [
    "publish",
    "findings",
    "report.json",
    "--provider",
    "wiz",
    "--repository",
    ".",
    "--dry-run",
  ];
  for (const flags of [["--json"], ["--format=jsonl", "--full-output"]]) {
    const cli = createCliTest(main);
    expect(await cli.runCli([...args, ...flags], dependencies())).toBe(2);
    expect(cli.stderr.text()).toContain(
      "Missing required option --source-key.",
    );
    const parsed = JSON.parse(cli.stdout.text());
    const error = flags.includes("--full-output") ? parsed.error : parsed;
    expect(error.code).toBe("VALIDATION_ERROR");
    expect(error.message).toContain("Missing required option --to.");
    expect(error.message).toContain("Missing required option --source-key.");
    expect(
      error.fieldErrors.map((field: { path: string }) => field.path),
    ).toEqual(["to", "sourceKey"]);
  }
});

test("a closed diagnostic pipe preserves the Sonar error envelope", async () => {
  const stdout = capture();
  const stderr = new Writable({
    write(_chunk, _encoding, done) {
      setImmediate(() =>
        done(Object.assign(new Error("closed"), { code: "EPIPE" })),
      );
    },
  });
  const closed = new Promise<void>((resolve) => stderr.once("close", resolve));
  const code = await main(
    [
      "import",
      "sonar",
      "capture.json",
      "--sonar-project",
      "synthetic",
      "--full-output",
      "--format=json",
    ],
    stdout.stream,
    stderr,
    dependencies(),
  );
  await closed;
  expect(code).toBe(2);
  expect(JSON.parse(stdout.text()).error.code).toBe("SONAR_IMPORT_FAILED");
});

test("rejects unsupported Sonar full-output formats before collecting findings", async () => {
  const collectSonarIssues = mock(async (): Promise<never> => {
    throw new Error("Unexpected collection");
  });
  const cli = createCliTest(main);
  const deps = {
    ...dependencies(),
    collectSonarIssues,
  };
  expect(
    await cli.runCli(
      ["import", "sonar", "--yes", "--full-output", "--format", "yaml"],
      deps,
    ),
  ).toBe(2);
  expect(cli.stdout.text()).toContain("INVALID_ARGUMENTS");
  expect(collectSonarIssues).not.toHaveBeenCalled();
});
