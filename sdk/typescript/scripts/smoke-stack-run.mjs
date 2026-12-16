import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

/** Exercise the packaged CLI with a frozen advisory and one captured caller. */
export async function smokeStackRun({
  installedRoot,
  launcher,
  consumer,
  run,
}) {
  const require = createRequire(join(consumer, "package.json"));
  assert.deepEqual(
    require("@openai/codex-security/schemas/validation-report.schema.json"),
    require("@openai/codex-security/schemas/exploitability-report.schema.json"),
  );
  const root = join(consumer, "investigation");
  const repository = join(root, "target");
  await mkdir(repository, { recursive: true });
  const git = (...args) =>
    run(
      "git",
      [
        "-c",
        "user.name=Example",
        "-c",
        "user.email=example@example.invalid",
        "-c",
        "commit.gpgSign=false",
        ...args,
      ],
      { cwd: repository, capture: true },
    ).trim();
  git("init", "--quiet");
  await writeFile(
    join(repository, "app.js"),
    'import {decode} from "sample-codec";\nexport const handler = req => decode(req.body);\n',
  );
  const decoy = join(repository, "docs", "validation-session");
  await mkdir(decoy, { recursive: true });
  await writeFile(join(decoy, "SKILL.md"), "UNTRUSTED_TARGET_SKILL");
  git("add", "app.js", "docs");
  git("commit", "--quiet", "-m", "Add application");
  const cve = "CVE-2099-0001";
  const sha = git("rev-parse", "HEAD");
  const frames = [
    { name: "decode" },
    { name: "handler", location: "app.js", line: 2, sourceRevision: sha },
  ];
  const inputsDir = join(root, "captures");
  await mkdir(inputsDir);
  const stacksPath = join(inputsDir, "stacks.json");
  await writeFile(
    stacksPath,
    JSON.stringify({
      format: "codex-security.stacks/v2",
      captures: [{ stacks: [{ frames }] }],
    }),
  );
  const { lookupDependencyAdvisory } = await import(
    pathToFileURL(join(installedRoot, "dist/exploitability/advisory.js")).href
  );
  const advisory = {
    id: cve,
    details: "Caller-controlled bytes may overflow decode.",
    affected: [
      {
        package: { ecosystem: "npm", name: "sample-codec" },
        versions: ["1.0.0"],
      },
    ],
  };
  const { advisories } = await lookupDependencyAdvisory(
    cve,
    undefined,
    async () => Response.json(advisory),
  );
  await writeFile(
    join(inputsDir, "sinks.json"),
    JSON.stringify({
      format: "codex-security.sinks/v2",
      cve,
      advisoryDetails: advisories,
    }),
  );
  const state = join(root, "attempt.sqlite");
  const env = {
    ...process.env,
    CODEX_SECURITY_ENABLE_VALIDATION_SESSION: "1",
  };
  const hosted = [launcher, "validate", "session"];
  const skill = run(process.execPath, [...hosted, "skill"], {
    cwd: repository,
    env,
    capture: true,
  });
  assert.match(skill, /record-observations/u);
  assert.doesNotMatch(skill, /UNTRUSTED_TARGET_SKILL/u);
  function invoke(verb, args, input) {
    return run(
      process.execPath,
      [
        ...hosted,
        verb,
        "--state",
        state,
        ...args,
        ...(input === undefined ? [] : ["--json-stdin"]),
      ],
      { cwd: root, env, capture: true, input: JSON.stringify(input) },
    );
  }
  const command = (verb, input, args = []) =>
    JSON.parse(invoke(verb, args, input));
  assert.equal(
    command("init", undefined, [
      cve,
      "--analyzer-input",
      `stacks=${inputsDir}`,
      "--repo",
      repository,
    ]).target.sha,
    sha,
  );
  assert.ok(
    command("tools").commands.some((tool) => tool.name === "query-graph"),
  );
  const { observations, scopes, advisoryDetails } = command("next");
  assert.equal(advisoryDetails[0].body, advisory.details);
  const { id: observationId, receiptId } = observations[0];
  command("query-graph", { sourceWork: {} });
  const reason = "The handler passes request bytes to decode.";
  const source = { path: "app.js", startLine: 1, endLine: 2 };
  const { claims } = command("record-claims", {
    claims: [
      {
        id: "handler",
        expectedRevision: 0,
        scope: "app",
        statement: reason,
        sources: [source],
        receiptIds: [],
        dependencies: [],
      },
    ],
  });
  const verdict = "potentially_exploitable";
  command("record-assessments", {
    items: [
      {
        id: "request",
        observationId,
        use: {
          scope: scopes[0].id,
          verdict,
          reason,
          version: null,
          location: "handler",
          premises: claims,
          evidence: [{ ...source, supports: ["affected_use"] }],
          receiptSelections: [
            { receiptId, textBlock: null, record: ["stack", "frames", 0] },
          ],
          observations: [],
          proof: {
            sink: { function: "decode", callSite: { path: "app.js", line: 2 } },
            conditions: [],
          },
          remainingQuestions: ["Which version ran?"],
        },
      },
    ],
  });
  assert.deepEqual(command("next").coverage.remainingObservations, []);
  assert.match(invoke("next", ["--format", "yaml"]), /remainingObservations:/u);
  const draft = command("draft", undefined, ["--json"]);
  assert.equal(command("next").stage, "investigation");
  const { report } = command("finalize", undefined, ["--json"]);
  assert.deepEqual(draft, { report });
  const [issue] = report.vulnerabilities;
  assert.equal(issue.result.review.status, "not_reviewed");
  assert.equal(issue.findings[0].verdict, verdict);
  assert.equal(issue.findings[0].observationId, observationId);
  assert.deepEqual(issue.analyses[0].coverage.observations.ids, [
    observationId,
  ]);
}
