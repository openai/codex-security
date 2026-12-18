import { spawnSync } from "node:child_process";
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  check,
  matchesFinding,
  checkPreview,
  sha256,
  requirePinned,
} from "../../plugins/codex-security/skills/check-for-activity/scripts/check.mjs";
export { combine } from "../../plugins/codex-security/skills/check-for-activity/scripts/check.mjs";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual, parseArgs } from "node:util";
import { dependencyRecordHash } from "../../sdk/typescript/dist/validation/attempt-store.js";
import { selectedReceiptValue } from "../../sdk/typescript/dist/validation/evidence.js";
import { modelEvidence, configureCase, summary } from "./case.mjs";
import { checkExecutable, proposePatch } from "./propose.mjs";

const cli = fileURLToPath(
  new URL("../../sdk/typescript/bin/codex-security.mjs", import.meta.url),
);
const usage = `node examples/splunk-activity/hunt.mjs CVE-ID --repo DIR --inventory FILE
    (--export FILE | --profile FILE) [--review] [--propose]

A live search requires interactive approval. --review sends code and case evidence
to the configured model. --propose runs cs patch and cs verify-fix in separate
checkouts with runtime checks enabled. Only use with a trusted repository.`;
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
    report.target?.sha !== target.revision ||
    v?.status !== "complete" ||
    v.result?.review.status !== "approved" ||
    !actionable(v.result.verdict)
  )
    return;
  const receipts = v.analyses.find((a) => a.analyzer === "repository")?.evidence
    ?.receipts;
  const snapshot = modelEvidence(e);
  function citesCase(c) {
    if (c.kind !== "receipt" || !receipts?.[c.receiptId]) return false;
    const { sha256: id, ...r } = receipts[c.receiptId];
    if (
      r.server !== "splunk_case" ||
      r.tool !== "check_activity" ||
      r.hostStatus ||
      !r.result ||
      r.result.isError ||
      r.result.is_error ||
      r.arguments?.cve !== cve ||
      id !== c.receiptId ||
      dependencyRecordHash(r) !== id ||
      dependencyRecordHash(r.result) !== c.originalPayloadSha256
    )
      return false;
    const hunt = (r.result.structuredContent ?? r.result.structured_content)
      ?.hunt;
    if (!isDeepStrictEqual(hunt, snapshot)) return false;
    // The repository analyzer retains the original even if the reviewer
    // selected just one field. Only credit the evidence they selected.
    if (c.selection === undefined) return true;
    try {
      const selected = selectedReceiptValue(r, c.selection);
      return isDeepStrictEqual(selected?.hunt ?? selected, snapshot);
    } catch {
      return false;
    }
  }
  for (const index of v.result.findingRefs) {
    const f = v.findings[index];
    if (f?.analyzer !== "repository" || !matchesFinding(f, e)) continue;
    const site = f.proof.sink.callSite;
    if (!f.decidingEvidence.some(citesCase)) continue;
    const regression =
      cve === "CVE-2019-10744" && target.package === "lodash"
        ? "Test that merging untrusted constructor.prototype keys leaves unrelated objects unchanged. Check that ordinary settings still work. Confirm which dependency version actually loaded.\n"
        : "";
    return `# ${cve} in ${target.package} ${target.version}

Check the affected call at ${JSON.stringify(site.path)}, line ${site.line}, commit ${target.revision}.
Resolve the affected dependency copy. Prevent the advisory trigger and preserve
expected behavior. Check for an existing fix first. Add and run a regression test.
Report what ran and any limits. Keep installed dependencies and scratch files out of the diff.
${regression}`;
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
  if (o.review) checkExecutable();
  const { dir, evidence, action, state } = await check(cve, o);
  const target = evidence.target;
  configureCase(dir, evidence);
  const evidenceSha256 = sha256(JSON.stringify(evidence, null, 2) + "\n");
  const { search, counts, matches } = evidence;
  const rows = ({ observed, expected }) =>
    `${observed ?? "unread"}/${expected ?? "unknown"}`;
  console.log(`\n${cve}   ${target.service} / ${target.asset}   ${target.package} ${target.version}   ${target.revision.slice(0, 12)}
Job: ${search.job ?? "none"}   ${search.status}${evidence.synthetic ? "   (synthetic events)" : ""}
Coverage: ${search.coverage}. WAF ${rows(search.rows.waf)}, handler ${rows(search.rows.handler)} returned/expected.
Activity: ${evidence.activity}. Exploit outcome unknown.
Requests: ${counts.reached} reached target, ${counts.blocked} blocked, ${counts.excluded} other build, ${counts.unresolved} unresolved.`);
  const hit = matches.find((m) => m.status === "reached");
  if (hit)
    console.log(
      `Example: ${hit.request}  ${hit.refs.join(" + ")}  ${hit.handlerTime}`,
    );
  console.log(`\n${action}
Case directory    ${dir}
Open index.html to inspect requests and build attribution.`);
  for (const warning of evidence.search.warnings) console.warn(warning);
  if (evidence.search.coverage === "not_checked")
    throw new Error("Not checked. Inspect the connection and retry.");
  if (!o.review) return;
  try {
    requirePinned(repo, target.revision);
    state.review =
      "No independent result. Check advisory access and cs login status. If the login expired on a headless host, run cs login --device-auth in the same environment. Retry with the saved export or open the receipt in cs validate session.";
    if (o.propose)
      state.patch = "Withheld pending a reviewed finding for this build.";
    console.log(
      "Running cs validate with the pinned case as a read-only MCP source…",
    );
    const path = join(dir, "report.json");
    const validation = spawnSync(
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
    if (validation.error) throw validation.error;
    if (validation.status !== 0)
      throw new Error(
        `cs validate stopped (${validation.signal ?? validation.status}). ${state.review}`,
      );
    const reportBytes = readFileSync(path);
    const report = JSON.parse(reportBytes);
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
    const { path: diff, verification } = await proposePatch({
      dir,
      repo,
      revision: target.revision,
      finding,
    });
    state.patch =
      "Preview withheld. Check the verification record and file digests.";
    const binding = {
      ...verification,
      evidenceSha256,
      reportSha256: sha256(reportBytes),
    };
    const digest = checkPreview(dir, repo, binding);
    writeFileSync(
      join(dir, "verification.json"),
      JSON.stringify(binding, null, 2) + "\n",
      { flag: "wx" },
    );
    state.diffSha256 = digest;
    state.patch =
      "cs verify-fix reported fixed. This verdict alone does not establish that tests ran. Review verification.json and rerun the regression before applying. No change deployed.";
    console.log(state.patch);
    console.log("Patch SHA-256", digest);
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
