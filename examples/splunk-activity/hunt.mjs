import { execFileSync } from "node:child_process";
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  check,
  requirePinned,
} from "../../plugins/codex-security/skills/check-for-activity/scripts/check.mjs";
export { combine } from "../../plugins/codex-security/skills/check-for-activity/scripts/check.mjs";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual, parseArgs } from "node:util";
import { dependencyRecordHash } from "../../sdk/typescript/dist/validation/attempt-store.js";
import { modelEvidence, configureCase, summary } from "./case.mjs";
import { plan } from "./evidence.mjs";
import { proposePatch } from "./propose.mjs";

const cli = fileURLToPath(
  new URL("../../sdk/typescript/bin/codex-security.mjs", import.meta.url),
);
const usage = `node examples/splunk-activity/hunt.mjs CVE-ID --repo DIR --inventory FILE
    (--export FILE | --profile FILE) [--review] [--propose]

A live search requires interactive approval. --review sends code and case evidence
to the configured model. --propose also runs cs patch in a separate checkout.`;
const read = (path) => JSON.parse(readFileSync(path, "utf8"));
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
      f.component !== target.package ||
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
      (cve === plan.case &&
        target.package === "lodash" &&
        !/(^|\.)defaultsDeep$/.test(f.proof.sink.function)) ||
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
    return `# ${cve} in ${target.package} ${target.version}

Check the affected call at ${JSON.stringify(site.path)}, line ${site.line}, commit ${target.revision}.
Resolve the affected dependency copy. Prevent the advisory trigger and preserve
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
    !o.repo ||
    !o.inventory ||
    Boolean(o.export) === Boolean(o.profile) ||
    (o.propose && !o.review)
  )
    throw new Error(usage);

  const cve = positionals[0];
  const repo = realpathSync(o.repo);
  const { dir, evidence, action, state } = await check(cve, o);
  const target = evidence.target;
  configureCase(dir, evidence);
  console.log(`Activity: ${evidence.activity}. Exploit outcome unknown.
Coverage: ${evidence.search.coverage}.
${action}
Case directory    ${dir}
Open index.html to inspect requests and build attribution.`);
  for (const warning of evidence.search.warnings) console.warn(warning);
  if (evidence.search.coverage === "not_checked")
    throw new Error("Not checked. Inspect the connection and retry.");
  if (!o.review) return;
  try {
    requirePinned(repo, target.revision);
    state.review =
      "No independent result. Check advisory access and CLI sign-in. You can use cs validate session to investigate the saved receipt in Codex.";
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
        cve,
        "--config",
        join(dir, "project.json"),
        "--report-file",
        path,
      ],
      { cwd: repo, stdio: "inherit" },
    );
    const report = read(path);
    requirePinned(repo, target.revision);
    const result = report.vulnerabilities.find((v) => v.id === cve)?.result;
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
