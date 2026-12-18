import { createHash } from "node:crypto";
import { render } from "./render.mjs";
import { execFileSync, spawnSync } from "node:child_process";
import {
  mkdtempSync,
  existsSync,
  renameSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline/promises";
import { isDeepStrictEqual, parseArgs } from "node:util";
import { correlate, validateInventory } from "./evidence.mjs";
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
  writeFileSync(
    join(dir, "index.html.new"),
    render({ evidence, action, ...state }),
    { flag: "wx" },
  );
  renameSync(join(dir, "index.html.new"), join(dir, "index.html"));
  return action;
}
// JSON parser diagnostics can echo raw event payloads into a Codex session.
function read(path) {
  const input = readFileSync(path, "utf8");
  try {
    return JSON.parse(input);
  } catch {
    throw new Error("Invalid JSON. Check the input file locally.");
  }
}
const git = (cwd, ...args) =>
  execFileSync("git", args, { cwd, encoding: "utf8" }).trim();

export function requirePinned(repo, revision) {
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
  console.error(
    "Search plan",
    JSON.stringify(
      {
        cve: inventory.cve,
        scope: inventory.scope,
        targetDigest: inventory.targetDigest,
        expectedRows: inventory.expectedRows,
        ...query,
      },
      null,
      2,
    ),
  );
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
    if (/^(SPLUNK_|GIT_)/.test(name)) delete process.env[name];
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
    if (git(repo, "rev-parse", "--show-prefix"))
      throw new Error("Select the checkout root.");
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

// Display a completed hosted session without changing its review status or
// authorizing a patch. A different hunt at the same commit is a different case.
export function attachSession(dir) {
  outsideGit(realpathSync(dir));
  const e = read(join(dir, "evidence.json"));
  const report = read(join(dir, "report.json"));
  const v = report.vulnerabilities?.find((v) => v.id === e.cve);
  const cites = v?.analyses?.some((a) =>
    Object.values(a.evidence?.receipts ?? {}).some(
      (r) =>
        r.server === "splunk_case" &&
        isDeepStrictEqual(r.selection?.record, ["hunt"]) &&
        isDeepStrictEqual(r.result, modelEvidence(e)),
    ),
  );
  if (
    report.status !== "complete" ||
    report.subject?.id !== e.cve ||
    report.target?.sha !== e.target.revision ||
    !cites ||
    v.result?.review?.status !== "not_reviewed"
  )
    throw new Error(
      "Need a finalized session report citing this exact hunt, CVE and revision.",
    );
  const notes = join(dir, "handoff.txt");
  summary(dir, e, {
    verdict: v.result.verdict.replaceAll("_", " ") + " (repository assessment)",
    review:
      "Native session status is not_reviewed." +
      (existsSync(notes)
        ? " Investigator notes — " + readFileSync(notes, "utf8").trim()
        : ""),
    patch: existsSync(join(dir, "proposal.diff"))
      ? "Preview ready for inspection. No change applied."
      : "No preview attached.",
    report: true,
  });
}

const usage =
  "node check.mjs CVE --inventory FILE (--export FILE | --profile FILE [--plan]) [--repo DIR]\nnode check.mjs attach-session CASE_DIR";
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
      !Object.keys(values).length
    ) {
      attachSession(positionals[1]);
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
