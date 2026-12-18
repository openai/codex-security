import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";
import { parseArgs } from "node:util";
import { next, saveCase, summary } from "./case.mjs";
import { fixtureInputs, investigate, plan } from "./evidence.mjs";
import { sessionCommand, validateCase } from "./session.mjs";

const app = `const { defaultsDeep } = require('lodash');

exports.settings = function settings(req) {
  return defaultsDeep({}, req.body, { theme: 'light' });
};
`;
const manifest = (version) =>
  JSON.stringify({
    name: "orders-api",
    private: true,
    dependencies: { lodash: version },
  });
const regression = `const assert = require('node:assert/strict');
const { settings } = require('./app.cjs');

assert.equal(settings({ body: {} }).theme, 'light');
assert.equal(settings({ body: { theme: 'dark' } }).theme, 'dark');
settings({ body: { constructor: { prototype: { settingsMarker: true } } } });
assert.equal(Object.hasOwn(Object.prototype, 'settingsMarker'), false);`;

function git(repo, ...args) {
  return execFileSync("git", args, {
    cwd: repo,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_AUTHOR_DATE: "2026-09-30T12:00:00Z",
      GIT_COMMITTER_DATE: "2026-09-30T12:00:00Z",
    },
  }).trim();
}

function createCheckout(repo) {
  mkdirSync(repo);
  writeFileSync(join(repo, "app.cjs"), app);
  writeFileSync(join(repo, "package.json"), manifest("4.17.11") + "\n");
  git(repo, "init", "-q", "--template=", "--object-format=sha1");
  git(repo, "add", "app.cjs", "package.json");
  git(
    repo,
    "-c",
    "user.name=Example",
    "-c",
    "user.email=example@example.invalid",
    "commit",
    "-qm",
    "Synthetic settings handler",
  );
  return git(repo, "rev-parse", "HEAD");
}

function propose(dir, repo, e) {
  const lines = regression.split("\n");
  const patch = `diff --git a/package.json b/package.json
--- a/package.json
+++ b/package.json
@@ -1 +1 @@
-${manifest(e.target.version)}
+${manifest("4.18.1")}
diff --git a/settings.test.cjs b/settings.test.cjs
new file mode 100644
--- /dev/null
+++ b/settings.test.cjs
@@ -0,0 +1,${lines.length} @@
${lines.map((l) => "+" + l).join("\n")}
`;
  const path = join(dir, "proposal.diff");
  writeFileSync(path, patch);
  git(repo, "apply", "--check", path);
  writeFileSync(
    join(dir, "finding.md"),
    `# ${e.cve} in orders-api

At commit ${e.target.revision}, package.json pins lodash 4.17.11.
The settings handler passes req.body into defaultsDeep (app.cjs:4).
Whether the deployed route passes the trigger fields intact is unresolved.
Preserve default and explicit themes and prevent changes to Object.prototype.
Check for an existing fixed release before changing the shipping branch.
Use the canary version 4.18.1 for this example and add a regression test.

${next[e.activity]} Exploitation success is unknown.
`,
  );
  return patch;
}

async function queryFixture(revision, scenario, server) {
  const require = createRequire(
    new URL(
      "../../plugins/codex-security/mcp-app/package.json",
      import.meta.url,
    ),
  );
  const { Client } = require("@modelcontextprotocol/sdk/client/index.js");
  const {
    StdioClientTransport,
  } = require("@modelcontextprotocol/sdk/client/stdio.js");
  const client = new Client({ name: "splunk-demo", version: "1.0.0" });
  try {
    await client.connect(
      new StdioClientTransport({
        command: process.execPath,
        args: server.args,
      }),
    );
    const preview = await client.callTool({ name: "preview_hunt" });
    assert.deepEqual(JSON.parse(preview.content[0].text), {
      synthetic: true,
      revision,
      job: "fixture-" + scenario,
      ...plan,
    });
    const reply = await client.callTool({
      name: "check_activity",
      arguments: { cve: plan.case },
    });
    assert.ok(
      !reply.isError && reply.structuredContent?.hunt,
      "Synthetic search failed",
    );
    return reply;
  } finally {
    await client.close();
  }
}

const usage =
  "node examples/splunk-activity/demo.mjs [CVE-2019-10744] [--scenario reached|blocked|gap|quiet] [--interactive] [--mcp]";
const { values, positionals } = parseArgs({
  options: {
    scenario: { type: "string" },
    interactive: { type: "boolean" },
    mcp: { type: "boolean" },
    help: { type: "boolean" },
  },
  allowPositionals: true,
});
async function main(rl) {
  const cve = positionals[0] ?? plan.case;
  if (positionals.length > 1 || cve !== plan.case)
    throw new Error(
      "Unsupported advisory. This example covers only " + plan.case,
    );
  const { service, environment, route, earliest, latestExclusive } = plan.scope;
  console.log(`\n${cve}  |  ${service} / ${environment}  |  ${route}
Synthetic replay only. No Splunk credentials, model calls or dependency installs.

${plan.hypothesis}
Source      ${values.mcp ? "Local MCP (preview_hunt → check_activity)" : "JSON export"}
Detector    ${plan.detector}
Window      ${earliest} to ${latestExclusive} (exclusive)
Fields      ${plan.fields.join(", ")}`);
  const choice =
    values.scenario ??
    (rl &&
      (await rl.question("Scenario [reached] / blocked / gap / quiet > ")));
  const scenario = choice || "reached";
  if (!["reached", "blocked", "gap", "quiet"].includes(scenario))
    throw new Error(usage);
  if (
    rl &&
    !/^y(es)?$/i.test(
      await rl.question("Run this offline investigation? [y/N] "),
    )
  )
    return;

  const dir = mkdtempSync(join(tmpdir(), "splunk-case-"));
  const repo = join(dir, "orders-api");
  const revision = createCheckout(repo);
  const evidence = investigate({ revision, scenario });
  const server = saveCase(dir, evidence);
  const reply = values.mcp
    ? await queryFixture(revision, scenario, server)
    : undefined;
  const save = (name, obj) =>
    writeFileSync(join(dir, name), JSON.stringify(obj, null, 2) + "\n");
  const { inventory, response } = fixtureInputs({ revision, scenario });
  save("inventory.json", { ...inventory, synthetic: true });
  save("export.json", {
    ...response,
    synthetic: true,
    detector: plan.detector,
    scope: inventory.scope,
  });
  console.log(
    `\nCase directory    ${dir}\nRunning cs ${sessionCommand.join(" ")} with a scripted assessment…`,
  );
  const report = await validateCase({ dir, repo, revision, evidence, reply });
  save("report.json", report);
  const v = report.vulnerabilities[0];
  const receipt = Object.values(v.analyses[0].evidence.receipts).find(
    (x) => x.server === "splunk-fixture",
  );
  assert.deepEqual(receipt.result, evidence);
  assert.equal(v.result.verdict, "potentially_exploitable");
  let patch = "Not requested";
  console.log(`
Code        ${v.result.verdict} (${v.result.review.status}) at app.cjs:4
Build       ${evidence.target.asset} / lodash ${evidence.target.version}
Image       ${evidence.target.digest}
Commit      ${revision}
Activity    ${evidence.activity}    |    Exploit outcome unknown
Coverage    ${evidence.search.sources.join(", ")}. No payload or effect telemetry.
Receipt     ${receipt.receiptId}`);
  for (const m of evidence.matches) {
    const build = m.build
      ? `${m.build.asset} / ${m.build.version}`
      : "no build assigned";
    console.log(
      `  ${m.time}  ${m.request}  ${m.refs.join(" + ")}  ${m.status}  (${build})`,
    );
  }
  console.log("\n" + next[evidence.activity]);
  if (
    rl &&
    /^y(es)?$/i.test(await rl.question("Inspect full hunt record? [y/N] "))
  )
    console.log(JSON.stringify(evidence, null, 2));
  if (
    !rl ||
    /^y(es)?$/i.test(
      await rl.question("Preview a patch against this older commit? [y/N] "),
    )
  ) {
    console.log("\n" + propose(dir, repo, evidence));
    patch =
      "Preview ready. Scripted upgrade and regression test. Applicability checked.";
    console.log(
      "Saved proposal.diff and finding.md. Scripted patch passed git apply --check. No edits applied.",
    );
  }
  summary(dir, evidence, {
    verdict: v.result.verdict,
    review: "Scripted, not independently reviewed",
    patch,
    report: true,
  });
  console.log(`\nOpen index.html for the decision, report.html for the cited assessment or evidence.json for the timeline.
To ask Codex about the fixture, run from the generated orders-api checkout:
  codex -c "$(cat ../codex-override.txt)"
Case directory    ${dir}`);
}

if (values.help) console.log(usage);
else {
  // Keep inherited Git selectors from redirecting the fixture's commit.
  for (const key of Object.keys(process.env))
    if (/^(GIT_|SPLUNK_)/.test(key)) delete process.env[key];
  const rl = values.interactive
    ? createInterface({ input: process.stdin, output: process.stdout })
    : undefined;
  try {
    await main(rl);
  } finally {
    rl?.close();
  }
}
