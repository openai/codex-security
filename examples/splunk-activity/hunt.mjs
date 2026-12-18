import { execFileSync, spawnSync } from "node:child_process";
import {
  mkdtempSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual, parseArgs } from "node:util";
import { dependencyRecordHash } from "../../sdk/typescript/dist/validation/attempt-store.js";
import { modelEvidence, saveCase, sha256, summary } from "./case.mjs";
import { correlate, plan, validateInventory } from "./evidence.mjs";
import { proposePatch } from "./propose.mjs";
import { prepareSearch, runSearch } from "./search.mjs";

const cli = fileURLToPath(
  new URL("../../sdk/typescript/bin/codex-security.mjs", import.meta.url),
);
const usage = `node examples/splunk-activity/hunt.mjs CVE-2019-10744 --repo DIR --inventory FILE
    (--export FILE | --profile FILE) [--review] [--propose]

A live search requires interactive approval. --review sends code and case evidence
to the configured model. --propose also runs cs patch in a separate checkout.`;
const read = (path) => JSON.parse(readFileSync(path, "utf8"));
const git = (cwd, ...args) =>
  execFileSync("git", args, { cwd, encoding: "utf8" }).trim();

function requirePinned(repo, revision) {
  if (
    git(repo, "rev-parse", "HEAD") !== revision ||
    git(repo, "status", "--porcelain")
  )
    throw new Error("Use a clean checkout at the exact deployment revision.");
}

function outsideGit(dir) {
  if (spawnSync("git", ["rev-parse", "--git-dir"], { cwd: dir }).status === 0)
    throw new Error(
      "Keep the Splunk profile and case directory outside Git worktrees.",
    );
}

export function combine(inventory, response) {
  if (
    !isDeepStrictEqual(inventory.scope, response.scope) ||
    response.detector !== plan.detector
  )
    throw new Error(
      "The export window, service, route or detector does not match this inventory.",
    );
  const evidence = correlate(inventory, response);
  return {
    ...evidence,
    synthetic: response.synthetic === true || inventory.synthetic === true,
  };
}

async function collect(options, inventory, token) {
  if (options.export) return combine(inventory, read(options.export));
  const path = realpathSync(options.profile);
  outsideGit(dirname(path));
  const profile = read(path);
  const query = prepareSearch(profile, inventory.scope);
  console.log("Search plan", JSON.stringify(query, null, 2));
  if (!process.stdin.isTTY)
    throw new Error(
      "Open a terminal to approve the Splunk endpoint and search.",
    );
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    if (
      (await rl.question(
        `Send the REST token and run this search? Type ${query.origin} to confirm > `,
      )) !== query.origin
    )
      throw new Error("Search cancelled.");
  } finally {
    rl.close();
  }
  const response = await runSearch(profile, inventory.scope, token);
  const e = correlate(inventory, response);
  e.search.queryHash = sha256(JSON.stringify(query));
  e.search.warnings.push(...response.warnings);
  return { ...e, synthetic: inventory.synthetic === true };
}

const actionable = (verdict) =>
  ["exploitable", "potentially_exploitable"].includes(verdict);

// The overall verdict can describe another copy. Only hand off a finding
// for this deployment that the reviewer selected and tied to case evidence.
export function patchFinding(report, e) {
  const { target, cve } = e;
  const v = report.vulnerabilities.find((v) => v.id === cve);
  if (
    report.status !== "complete" ||
    report.subject.id !== cve ||
    report.target.sha !== target.revision ||
    v?.status !== "complete" ||
    v.result?.review.status !== "approved" ||
    !actionable(v.result.verdict)
  )
    return;
  const receipts = v.analyses.find((a) => a.analyzer === "repository")?.evidence
    ?.receipts;
  function citesCase(c) {
    if (c.kind !== "receipt" || !receipts?.[c.receiptId]) return false;
    const { sha256: id, ...r } = receipts[c.receiptId];
    if (
      r.server !== "splunk_case" ||
      r.tool !== "check_activity" ||
      r.hostStatus ||
      r.result.isError ||
      r.arguments?.cve !== cve ||
      id !== c.receiptId ||
      dependencyRecordHash(r) !== id ||
      dependencyRecordHash(r.result) !== c.originalPayloadSha256
    )
      return false;
    const hunt = (r.result.structuredContent ?? r.result.structured_content)
      ?.hunt;
    return isDeepStrictEqual(hunt, modelEvidence(e));
  }
  for (const index of v.result.findingRefs) {
    const f = v.findings[index];
    const p = f.place;
    if (
      f.analyzer !== "repository" ||
      f.component !== "lodash" ||
      !actionable(f.verdict) ||
      f.version !== target.version ||
      p?.artifact !== target.digest ||
      p.revision !== target.revision ||
      p.workload !== target.service ||
      p.environment !== target.environment
    )
      continue;
    const site = f.proof?.sink?.callSite;
    if (
      !site ||
      !/(^|\.)defaultsDeep$/.test(f.proof.sink.function) ||
      (site.commit && site.commit !== target.revision) ||
      !f.decidingEvidence.some(
        (c) =>
          c.kind === "source" &&
          c.commit === target.revision &&
          c.path === site.path &&
          c.startLine <= site.line &&
          site.line <= c.endLine,
      )
    )
      continue;
    if (!f.decidingEvidence.some(citesCase)) continue;
    return `# ${cve} in lodash ${target.version}

Check the defaultsDeep call at ${JSON.stringify(site.path)}, line ${site.line}, commit ${target.revision}.
Resolve the affected dependency copy. Prevent prototype pollution and preserve
expected behavior. Add a regression test. Check for an existing fix first.
`;
  }
}

async function main() {
  const { values: o, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      repo: { type: "string" },
      inventory: { type: "string" },
      export: { type: "string" },
      profile: { type: "string" },
      review: { type: "boolean" },
      propose: { type: "boolean" },
      help: { type: "boolean" },
    },
  });
  if (o.help) return console.log(usage);
  if (
    positionals.length !== 1 ||
    positionals[0] !== plan.case ||
    !o.repo ||
    !o.inventory ||
    Boolean(o.export) === Boolean(o.profile) ||
    (o.propose && !o.review)
  )
    throw new Error(usage);

  const token = process.env.SPLUNK_TOKEN;
  for (const name of Object.keys(process.env))
    if (/^(SPLUNK_|GIT_)/.test(name)) delete process.env[name];

  const input = read(o.inventory);
  const inventory = {
    ...validateInventory(input),
    synthetic: input.synthetic === true,
  };
  const target = inventory.deployments.find(
    (d) => d.digest === inventory.targetDigest,
  );
  const repo = realpathSync(o.repo);
  if (git(repo, "rev-parse", "--show-prefix"))
    throw new Error("Select the checkout root.");
  requirePinned(repo, target.revision);
  outsideGit(tmpdir());
  console.log(`${inventory.cve} | ${inventory.scope.service} / ${inventory.scope.environment} | ${inventory.scope.route}
${inventory.scope.earliest} to ${inventory.scope.latestExclusive} (exclusive)
${target.asset} | ${target.revision} | ${target.digest}`);
  const evidence = await collect(o, inventory, token);
  const dir = mkdtempSync(join(tmpdir(), "splunk-case-"));
  saveCase(dir, evidence);
  const state = {
    verdict: "Unassessed",
    review: "Not requested",
    patch: "Not requested",
    report: false,
  };
  console.log(`Activity: ${evidence.activity}. Exploit outcome unknown.
Coverage: ${evidence.search.complete ? "complete for scope" : "incomplete"}.
${summary(dir, evidence, state)}
Case directory    ${dir}
Open index.html to inspect requests and build attribution.`);
  for (const warning of evidence.search.warnings) console.warn(warning);
  if (o.profile && !evidence.search.job)
    throw new Error(
      "No verified search job. Inspect the connection and retry.",
    );
  if (!o.review) return;
  try {
    requirePinned(repo, target.revision);
    state.review = "Blocked. No independent result.";
    if (o.propose)
      state.patch = "Withheld pending a reviewed finding for this build.";
    console.log(
      "Running cs validate with the pinned case as a read-only MCP source…",
    );
    const path = join(dir, "report.json");
    execFileSync(
      process.execPath,
      [
        cli,
        "validate",
        plan.case,
        "--config",
        join(dir, "project.json"),
        "--report-file",
        path,
      ],
      { cwd: repo, stdio: "inherit" },
    );
    const report = read(path);
    requirePinned(repo, target.revision);
    const result = report.vulnerabilities.find(
      (v) => v.id === plan.case,
    )?.result;
    if (!result || report.target.sha !== target.revision)
      throw new Error("Incomplete or mismatched validation report.");
    state.report = true;
    state.review = result.review.status;
    state.verdict = result.verdict + " (repository assessment)";
    const finding = patchFinding(report, evidence);
    if (!finding) {
      state.review +=
        ". No actionable finding with citations for this exact build.";
      if (o.propose) throw new Error(state.review);
      return;
    }
    state.review +=
      ". The selected finding cites the hunt and call site on this build.";
    writeFileSync(join(dir, "finding.md"), finding);
    if (!o.propose) return;
    state.patch = "No proposal produced. Check cs patch diagnostics.";
    const { path: diff } = await proposePatch({
      dir,
      repo,
      revision: target.revision,
      finding,
    });
    state.patch =
      "Preview ready. Static checks only. Run regression tests before applying.";
    console.log("Proposed patch", diff);
  } finally {
    summary(dir, evidence, state);
  }
}

if (import.meta.main) {
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
