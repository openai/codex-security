import { Writable } from "node:stream";
import { expect, mock, test } from "bun:test";
import { main } from "../src/cli.js";
import { capture, dependencies } from "./cli-fixtures.js";
import { expectCliExit } from "./support/cli-expect.js";

test("Semgrep import advertises its saved report format and native finding JSON strings", async () => {
  const cli = await expectCliExit(
    0,
    ["import", "semgrep", "--schema", "--json"],
    dependencies(),
  );
  expect(JSON.parse(cli.stdout).output).toMatchObject({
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
    const cli = await expectCliExit(2, [...args, ...flags], dependencies());
    expect(cli.stderr).toContain("Missing required option --source-key.");
    const parsed = JSON.parse(cli.stdout);
    const error = flags.includes("--full-output") ? parsed.error : parsed;
    expect(error.code).toBe("VALIDATION_ERROR");
    expect(error.message).toContain("Missing required option --to.");
    expect(error.message).toContain("Missing required option --source-key.");
    expect(
      error.fieldErrors.map((field: { path: string }) => field.path),
    ).toEqual(["to", "sourceKey"]);
  }
});

test("a missing report is diagnosed before checking the local repository", async () => {
  const cli = await expectCliExit(
    2,
    [
      "publish",
      "findings",
      "--to",
      "local",
      "--repository",
      import.meta.path,
      "--source-key",
      "example/project",
    ],
    dependencies(),
  );
  expect(cli.stderr).toContain("Provide a report file with --source-key");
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
  const deps = {
    ...dependencies(),
    collectSonarIssues,
  };
  const cli = await expectCliExit(
    2,
    ["import", "sonar", "--yes", "--full-output", "--format", "yaml"],
    deps,
  );
  expect(cli.stdout).toContain("INVALID_ARGUMENTS");
  expect(collectSonarIssues).not.toHaveBeenCalled();
});
