import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Writable } from "node:stream";
import { expect, mock, test } from "bun:test";
import { main } from "../src/cli.js";
import {
  removeTemporaryDirectory,
  temporaryDirectory,
} from "./support/temporary-directories.js";
import { capture, dependencies } from "./cli-fixtures.js";
import { expectCliExit } from "./support/cli-expect.js";

import { importedAdvisory } from "./support/github-import-fixtures.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

test.each(
  Object.entries({
    publish: ["findings"],
    findings: ["imported"],
    import: ["github-advisories", "semgrep", "snyk", "sonar"],
  }),
)("%s commands are discoverable by default", async (group, commands) => {
  const deps = dependencies();
  const help = await expectCliExit(0, [group, "--help"], deps);
  const helpText = help.stdout;
  for (const command of commands) {
    expect(helpText).toMatch(new RegExp(`^\\s+${command}\\s`, "m"));

    const schema = await expectCliExit(
      0,
      [group, command, "--schema", "--json"],
      deps,
    );
    expect(JSON.parse(schema.stdout).output).toBeDefined();
  }
});

test("a legacy disabled setting still allows reading imported findings", async () => {
  const readLocalExternalFindings = mock(
    async ({ repository }: { repository: string }) => ({
      repository,
      findings: [],
    }),
  );
  const cli = await expectCliExit(0, ["findings", "imported", ".", "--json"], {
    ...dependencies({
      environment: { CODEX_SECURITY_ENABLE_EXTERNAL_IMPORTS: "0" },
    }),
    readLocalExternalFindings,
  });
  expect(readLocalExternalFindings).toHaveBeenCalledTimes(1);
  expect(JSON.parse(cli.stdout).findings).toEqual([]);
});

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
  for (const flags of [[], ["--json"], ["--format=jsonl", "--full-output"]]) {
    const cli = await expectCliExit(2, [...args, ...flags], dependencies());
    expect(cli.stderr).toContain("Missing required option --source-key.");
    if (flags.length === 0) continue;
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

const installedSkills =
  "stale installed skills preserve raw result objects and arrays";
test(installedSkills, async () => {
  if (runTestInSubprocess(import.meta.path, installedSkills)) return;
  const root = await temporaryDirectory("import-skills-");
  try {
    process.env["XDG_DATA_HOME"] = root;
    const skill = join(root, "codex-security-import");
    await mkdir(skill);
    await writeFile(join(skill, "SKILL.md"), "Previously installed skill.");
    await mkdir(join(root, "incur"));
    await writeFile(
      join(root, "incur", "codex-security.json"),
      JSON.stringify({
        hash: "previous-command-hash",
        skills: ["codex-security-import"],
        paths: [skill],
      }),
    );

    const advisories = [importedAdvisory()];
    const deps = dependencies({
      importGitHubAdvisories: async () => advisories,
    });
    const args = ["import", "github-advisories", "example/project", "--json"];
    const full = await expectCliExit(0, [...args, "--full-output"], deps);
    expect(JSON.parse(full.stdout)).toMatchObject({
      data: advisories,
      meta: { cta: { description: "Skills are out of date:" } },
    });
    const plain = await expectCliExit(0, args, deps);
    expect(JSON.parse(plain.stdout)).toEqual(advisories);
    const yaml = await expectCliExit(0, [...args, "--format=yaml"], deps);
    expect(Bun.YAML.parse(yaml.stdout)).toEqual(advisories);
    const scan = await expectCliExit(
      0,
      ["scan", ".", "--dry-run", "--json"],
      deps,
    );
    const preflight = JSON.parse(scan.stdout);
    expect(preflight.dryRun).toBe(true);
    expect(preflight).not.toHaveProperty("cta");
  } finally {
    await removeTemporaryDirectory(root);
  }
});
