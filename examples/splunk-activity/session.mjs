import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(
  new URL("../../sdk/typescript/bin/codex-security.mjs", import.meta.url),
);
const catalog = fileURLToPath(
  new URL(
    "../../plugins/codex-security/skills/check-for-activity/catalog",
    import.meta.url,
  ),
);
const cve = "CVE-2019-10744";
export const sessionCommand = ["validate", "session"];

// Replay one scripted investigation using the local CLI's citation and reporting rules.
export async function validateCase({ dir, repo, revision, evidence, reply }) {
  assert.equal(evidence.synthetic, true);
  assert.equal(evidence.cve, cve);
  assert.equal(evidence.target.revision, revision);
  assert.equal(evidence.target.version, "4.17.11");
  function run(args, input) {
    const output = execFileSync(
      process.execPath,
      [
        cli,
        ...sessionCommand,
        ...args,
        "--state",
        join(dir, "run.sqlite"),
        ...(input ? ["--json-stdin"] : []),
      ],
      {
        cwd: dir,
        input: JSON.stringify(input),
        encoding: "utf8",
      },
    );
    return args.includes("--report-file") ? output : JSON.parse(output);
  }

  // The frozen GHSA excerpt covers only npm:lodash. The empty capture explicitly
  // records that this exercise supplies no stack evidence.
  const init = run([
    "init",
    cve,
    "--repo",
    repo,
    "--analyzer-input",
    "stacks=" + catalog,
  ]);
  assert.equal(init.target.sha, revision);
  const scope = init.scopes[0].id;
  const observation = init.observations[0];
  const { receiptId } = run(["record-evidence"], {
    server: "splunk-fixture",
    tool: reply ? "check_activity" : "replay_export",
    arguments: { cve },
    result: reply ?? { structuredContent: { hunt: evidence } },
  });
  const { target, search, counts } = evidence;
  const summary = [
    "The fixture pins affected lodash and passes request data to defaultsDeep.",
    `Synthetic activity on the service: ${counts.reached} reached the affected handler, ${counts.blocked} blocked at the edge, ${counts.excluded} on another build, ${counts.unresolved} unresolved.`,
    ...(search.missing.length
      ? [`Missing sources: ${search.missing.join(", ")}.`]
      : []),
    "Exploitation outcome unknown. Scripted assessment without independent review.",
  ].join(" ");
  const place = {
    kind: "service",
    workload: target.service,
    environment: target.environment,
    artifact: target.digest,
    revision,
    observationWindow: `Synthetic historical hunt [${search.scope.earliest}, ${search.scope.latestExclusive})`,
    deploymentBasis: "configured",
    deploymentDetail: `Synthetic inventory assigns this build to ${target.asset} during [${target.from}, ${target.until}). The hunt receipt shows which requests have build attribution.`,
    dependencySelection: `Fixture inventory and package.json pin lodash ${target.version}.`,
  };
  run(["record-assessments"], {
    items: [
      {
        id: "settings",
        use: {
          scope,
          place,
          location: "settings",
          version: evidence.target.version,
          verdict: "potentially_exploitable",
          reason: summary,
          evidence: [
            {
              path: "package.json",
              startLine: 1,
              endLine: 1,
              supports: ["affected_copy"],
            },
            {
              path: "app.cjs",
              startLine: 1,
              endLine: 5,
              supports: ["affected_use"],
            },
          ],
          receiptSelections: [{ receiptId, textBlock: null, record: ["hunt"] }],
          observations: [],
          proof: {
            sink: {
              function: "defaultsDeep",
              callSite: { path: "app.cjs", line: 4 },
            },
            conditions: [],
          },
          remainingQuestions: [
            "Does the deployed route let callers supply the trigger fields to defaultsDeep?",
          ],
        },
      },
      {
        id: "no-stacks",
        observationId: observation.id,
        disposition: {
          scope,
          kind: "unresolved",
          reason: "The fixture supplies no runtime stacks.",
          locations: [],
          evidence: [],
          observations: [],
          receiptSelections: [
            {
              receiptId: observation.receiptId,
              textBlock: null,
              record: ["status"],
            },
          ],
        },
      },
    ],
  });
  const { report } = run(["finalize", "--json"]);
  const reportedPlace = report.vulnerabilities[0].findings[0].place;
  for (const [key, value] of Object.entries(place)) {
    assert.equal(reportedPlace[key], value);
  }
  const cited = Object.values(
    report.vulnerabilities[0].analyses[0].evidence.sources,
  );
  const manifest = JSON.parse(
    cited.find((s) => s.path === "package.json").excerpt,
  );
  assert.equal(manifest.name, evidence.target.service);
  assert.equal(manifest.dependencies.lodash, evidence.target.version);
  const handler = cited.find((s) => s.path === "app.cjs").excerpt;
  assert.match(handler.split("\n")[3], /return defaultsDeep\(\{\}, req\.body,/);
  run([
    "finalize",
    "--format",
    "html",
    "--report-file",
    join(dir, "report.html"),
  ]);
  return report;
}
