import { createHash, randomUUID } from "node:crypto";
import { caseHeading, render } from "./render.mjs";
import { execFileSync, spawnSync } from "node:child_process";
import {
  mkdtempSync,
  existsSync,
  lstatSync,
  renameSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { devNull, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline/promises";
import { isDeepStrictEqual, parseArgs } from "node:util";
import { correlate, plan, validateInventory } from "./evidence.mjs";
import { prepareSearch, runSearch } from "./search.mjs";

export const sha256 = (data) => createHash("sha256").update(data).digest("hex");

export const next = {
  reached:
    "Expedite review. Check for an existing fixed rollout. Ask the SOC to investigate impact and rule out authorized testing.",
  blocked:
    "Keep baseline priority. A block applies to the edge, with no backend build assignment.",
  unknown:
    "Keep baseline priority. Resolve missing coverage or conflicting records before drawing a conclusion.",
  no_match:
    "Keep baseline priority. No matching attempt on this build was observed in the covered window.",
};

// Give the investigator examples of each outcome without sending every ID.
export function modelEvidence(evidence) {
  if (evidence.matches.length <= 12) return evidence;
  const used = new Map();
  const matches = evidence.matches.filter(({ status }) => {
    const seen = used.get(status) ?? 0;
    used.set(status, seen + 1);
    return seen < 3;
  });
  return {
    ...evidence,
    matches,
    sample: {
      description:
        "First three records per outcome. Counts refer to the full returned set.",
      omitted: evidence.matches.length - matches.length,
      fullCaseSha256: sha256(JSON.stringify(evidence, null, 2) + "\n"),
    },
  };
}

function publish(dir, page) {
  const path = join(dir, randomUUID() + ".html");
  writeFileSync(path, page, { flag: "wx", mode: 0o600 });
  renameSync(path, join(dir, "index.html"));
}

export function summary(dir, evidence, state) {
  const action =
    (evidence.search.coverage === "not_checked"
      ? "Keep baseline priority. Ask the SOC to check access and rerun the scoped search."
      : next[evidence.activity]) +
    (evidence.search.coverage === "partial" && evidence.search.missing.length
      ? " Ask the source owner to verify access and record counts for " +
        evidence.search.missing.join(", ") +
        "."
      : "") +
    (evidence.matches.some((m) => m.status === "excluded" && m.affectedVersion)
      ? " Review the other affected build separately."
      : "");
  publish(dir, render({ evidence, action, ...state }));
  return action;
}
// JSON parser diagnostics can echo raw event payloads into a Codex session.
function parseJson(input) {
  try {
    return JSON.parse(input);
  } catch {
    throw new Error("Invalid JSON. Check the input file locally.");
  }
}
const read = (path) => parseJson(readFileSync(path, "utf8"));
const gitOptions = (cwd) => ({
  cwd,
  env: {
    PATH: process.env.PATH,
    SYSTEMROOT: process.env.SYSTEMROOT,
    LC_ALL: "C",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: devNull,
    GIT_OPTIONAL_LOCKS: "0",
    GIT_NO_REPLACE_OBJECTS: "1",
  },
});
const git = (cwd, ...args) =>
  execFileSync("git", args, { ...gitOptions(cwd), encoding: "utf8" }).trim();

export function requirePinned(repo, revision) {
  if (git(repo, "rev-parse", "--show-prefix"))
    throw new Error("Select the checkout root.");
  if (
    git(repo, "rev-parse", "HEAD") !== revision ||
    git(
      repo,
      "status",
      "--porcelain",
      "--untracked-files=all",
      "--ignore-submodules=none",
    )
  )
    throw new Error("Use a clean checkout at the exact deployment revision.");
  requireVisibleIndex(repo);
}

// Git status and diff skip tracked paths with these index flags.
export function requireVisibleIndex(repo) {
  const files = execFileSync("git", ["ls-files", "-v", "-z"], {
    ...gitOptions(repo),
    encoding: "utf8",
    maxBuffer: Infinity,
  });
  if (/(?:^|\x00)[Shs] /.test(files))
    throw new Error(
      "Use a full checkout without skip-worktree or assume-unchanged entries.",
    );
}

export function outsideGit(dir) {
  const result = spawnSync("git", ["rev-parse", "--git-dir"], gitOptions(dir));
  if (result.status === 0)
    throw new Error(
      "Keep the Splunk profile and case directory outside Git worktrees.",
    );
  if (
    result.status !== 128 ||
    !result.stderr.toString().startsWith("fatal: not a git repository (")
  )
    throw new Error(
      "Git could not confirm the directory is outside a worktree.",
    );
}

export function combine(inventory, response) {
  if (
    !isDeepStrictEqual(inventory.scope, response.scope) ||
    response.detector !== inventory.rule.detector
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
  if (query.detector !== inventory.rule.detector)
    throw new Error(
      "Search profile does not match the approved inventory rule.",
    );
  if (options.plan) return query;
  const { scope, expectedRows } = inventory;
  console.error(`Search plan   ${inventory.cve}   ${scope.service} / ${scope.environment}
Window        [${scope.earliest}, ${scope.latestExclusive})
Target        ${inventory.targetDigest}
Expected      WAF ${expectedRows.waf ?? "unknown"}, handler ${expectedRows.handler ?? "unknown"}
Limits        ${query.max_count} records, ${query.max_time} seconds
SPL           ${query.spl}
`);
  if (!process.stdin.isTTY)
    throw new Error(
      "Open a terminal to approve the Splunk endpoint and search.",
    );
  const rl = createInterface({ input: process.stdin, output: process.stderr });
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

export async function check(cve, options) {
  if (
    !options.inventory ||
    Boolean(options.export) === Boolean(options.profile) ||
    (options.plan && !options.profile)
  )
    throw new Error(usage);
  const token = process.env.SPLUNK_TOKEN;
  for (const name of Object.keys(process.env)) {
    if (/^(SPLUNK_|GIT_)/i.test(name)) delete process.env[name];
  }
  const input = read(options.inventory);
  if (input.cve !== cve) throw new Error("CVE differs from inventory.");
  const inventory = {
    ...validateInventory(input),
    synthetic: input.synthetic === true,
  };
  const target = inventory.deployments.find(
    (d) => d.digest === inventory.targetDigest,
  );
  if (options.repo) {
    const repo = realpathSync(options.repo);
    requirePinned(repo, target.revision);
  }
  if (!options.plan) outsideGit(tmpdir());
  const evidence = await collect(options, inventory, token);
  if (options.plan)
    return {
      scope: inventory.scope,
      target,
      cve,
      query: evidence,
      expectedRows: inventory.expectedRows,
      coverage: "not_checked",
    };
  const dir = mkdtempSync(join(tmpdir(), "splunk-case-"));
  const state = {
    verdict: "Unassessed",
    review: "Not requested",
    patch: "Not requested",
    report: false,
  };
  const save = (file, data) =>
    writeFileSync(join(dir, file), JSON.stringify(data, null, 2) + "\n", {
      flag: "wx",
    });
  save("evidence.json", evidence);
  save("receipt.json", {
    server: "splunk_case",
    tool: options.profile ? "search_job" : "read_export",
    arguments: { cve },
    result: { structuredContent: { hunt: modelEvidence(evidence) } },
  });
  const action = summary(dir, evidence, state);
  return { dir, evidence, action, state };
}

const interval = ({ search: { scope } }) =>
  `[${scope.earliest}, ${scope.latestExclusive})`;
export const observationWindow = (e) => "Historical hunt " + interval(e);
const actionable = (verdict) =>
  ["exploitable", "potentially_exploitable"].includes(verdict);

// Both report formats require a deciding source span for this exact build.
// The hosted and unattended analyzers represent receipt selections differently.
export function matchesFinding(f, e) {
  const t = e.target;
  const p = f?.place;
  const sink = f?.proof?.sink;
  const site = sink?.callSite;
  return (
    actionable(f?.verdict) &&
    f.component === t.package &&
    f.version === t.version &&
    p?.artifact === t.digest &&
    p.revision === t.revision &&
    p.workload === t.service &&
    p.environment === t.environment &&
    [interval(e), observationWindow(e)].includes(p.observationWindow) &&
    (e.cve !== plan.case ||
      t.package !== "lodash" ||
      (t.affectedVersion !== false &&
        /(^|\.)defaultsDeep$/.test(sink?.function))) &&
    typeof site?.path === "string" &&
    site.path.length > 0 &&
    Number.isSafeInteger(site.line) &&
    site.line > 0 &&
    (site.commit == null || site.commit === t.revision) &&
    f.decidingEvidence?.some(
      (c) =>
        c.kind === "source" &&
        c.commit === t.revision &&
        c.path === site.path &&
        c.startLine <= site.line &&
        site.line <= c.endLine,
    ) === true
  );
}

function caseBytes(dir, name) {
  const path = join(dir, name);
  if (!lstatSync(path).isFile())
    throw new Error("Expected a regular case file. Check " + name);
  return readFileSync(path);
}

// The caller supplies digests of the reviewed inputs and verified patch.
// Never use a checkout path or commands from those records.
export function checkPreview(dir, repo, binding) {
  repo = realpathSync(repo);
  requirePinned(repo, binding.revision);
  const diff = caseBytes(dir, "proposal.diff");
  if (
    sha256(diff) !== binding.diffSha256 ||
    sha256(caseBytes(dir, "evidence.json")) !== binding.evidenceSha256 ||
    sha256(caseBytes(dir, "report.json")) !== binding.reportSha256
  )
    throw new Error("Preview does not match the reviewed and verified bytes.");
  execFileSync("git", ["apply", "--check", "--index", "-"], {
    ...gitOptions(repo),
    input: diff,
    stdio: "pipe",
  });
  return binding.diffSha256;
}

const nonempty = (s) => typeof s === "string" && s.trim().length > 0;
const digest = (s) => typeof s === "string" && /^[a-f0-9]{64}$/.test(s);

function validateAttestation(record, e, v, hunts) {
  const { investigator, author, review, verification, finding } = record;
  const same = (a, b) => a.trim().toLowerCase() === b.trim().toLowerCase();
  if (
    review?.status !== "approved" ||
    verification?.status !== "fixed" ||
    ![
      investigator,
      author,
      review.by,
      verification.by,
      review.evidence,
      verification.evidence,
    ].every(nonempty) ||
    same(review.by, investigator) ||
    same(review.by, author) ||
    same(verification.by, author)
  )
    throw new Error(
      "Need separate finding review and fix verification in preview.json.",
    );

  const f = v.findings?.[finding];
  if (
    record.revision !== e.target.revision ||
    v.status !== "complete" ||
    !actionable(v.result.verdict) ||
    !Number.isSafeInteger(finding) ||
    !v.result.findingRefs?.includes(finding) ||
    !matchesFinding(f, e) ||
    !f.decidingEvidence.some(
      (c) =>
        c.kind === "receipt" &&
        digest(c.receiptId) &&
        digest(c.originalPayloadSha256) &&
        hunts.some(
          (r) =>
            ["check_activity", "read_export", "search_job"].includes(r.tool) &&
            c.receiptId === r.receiptId &&
            c.originalPayloadSha256 === r.originalPayloadSha256 &&
            isDeepStrictEqual(c.selection, r.selection),
        ),
    )
  )
    throw new Error(
      "Need an actionable finding citing the pinned call site and exact hunt for this build.",
    );
}

export function attachSession(dir, repo) {
  dir = realpathSync(dir);
  outsideGit(dir);
  // Revoke stale links even if evidence was removed. A mistyped directory
  // must not cause us to replace an unrelated page.
  const unavailable =
    "<!doctype html><title>Session unavailable</title>Session unavailable. Check the case files and reattach.";
  if (lstatSync(join(dir, "index.html"), { throwIfNoEntry: false })) {
    const page = caseBytes(dir, "index.html").toString();
    if (page !== unavailable && !page.includes(caseHeading))
      throw new Error("Select a case directory. Unrecognized index.html.");
    publish(dir, unavailable);
  }
  const evidence = caseBytes(dir, "evidence.json");
  const e = parseJson(evidence);
  const state = {
    verdict: "Unassessed",
    review: "Session unavailable",
    patch: "No preview attached.",
    report: false,
  };
  try {
    const bytes = caseBytes(dir, "report.json");
    const report = parseJson(bytes);
    const v = report.vulnerabilities?.find((v) => v.id === e.cve);
    const snapshot = modelEvidence(e);
    const hunts = v?.analyses?.flatMap((a) =>
      Object.values(a.evidence?.receipts ?? {}).filter(
        (r) =>
          r.server === "splunk_case" &&
          isDeepStrictEqual(r.selection?.record, ["hunt"]) &&
          isDeepStrictEqual(r.result, snapshot),
      ),
    );
    if (
      report.status !== "complete" ||
      report.subject?.id !== e.cve ||
      report.target?.sha !== e.target.revision ||
      !hunts?.length ||
      v.result?.review?.status !== "not_reviewed"
    )
      throw new Error(
        "Need a finalized session report citing this exact hunt, CVE and revision.",
      );
    state.verdict =
      v.result.verdict.replaceAll("_", " ") + " (repository assessment)";
    state.review = "Native session status is not_reviewed.";
    state.report = true;
    if (existsSync(join(dir, "handoff.txt")))
      state.review +=
        " Investigator notes (unverified) — " +
        caseBytes(dir, "handoff.txt").toString().trim();
    if (repo === undefined) return;
    const record = parseJson(caseBytes(dir, "preview.json"));
    validateAttestation(record, e, v, hunts);
    if (
      sha256(bytes) !== record.reportSha256 ||
      sha256(evidence) !== record.evidenceSha256
    )
      throw new Error(
        "Preview does not match the reviewed report and evidence.",
      );
    state.diffSha256 = checkPreview(dir, repo, record);
    state.patch =
      "Preview applies to the pinned commit. No change applied. Local review and verification statements are unauthenticated.";
    state.attestation = record;
    return state.diffSha256;
  } finally {
    summary(dir, e, state);
  }
}

const usage =
  "node check.mjs CVE --inventory FILE (--export FILE | --profile FILE [--plan]) [--repo DIR]\nnode check.mjs attach-session CASE_DIR [--repo DIR]";
if (import.meta.main) {
  try {
    const { positionals, values } = parseArgs({
      allowPositionals: true,
      options: {
        inventory: { type: "string" },
        export: { type: "string" },
        profile: { type: "string" },
        repo: { type: "string" },
        plan: { type: "boolean" },
        help: { type: "boolean" },
      },
    });
    if (values.help) console.log(usage);
    else if (
      positionals[0] === "attach-session" &&
      positionals.length === 2 &&
      Object.keys(values).every((k) => k === "repo")
    ) {
      const hash = attachSession(positionals[1], values.repo);
      if (hash)
        console.log(
          "Patch applies to the reviewed base. Local attestations only.\nSHA-256",
          hash,
        );
      console.log(join(positionals[1], "index.html"));
    } else {
      if (positionals.length !== 1) throw new Error(usage);
      const result = await check(positionals[0], values);
      console.log(
        JSON.stringify(
          values.plan
            ? result
            : { ...result, evidence: modelEvidence(result.evidence) },
          null,
          2,
        ),
      );
      if (result.evidence?.search.coverage === "not_checked")
        process.exitCode = 2;
    }
  } catch (error) {
    console.error(
      (process.argv[2] === "attach-session"
        ? "Session not attached. "
        : "Not checked. ") + error.message,
    );
    process.exitCode = 1;
  }
}
