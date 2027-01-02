import { execFileSync } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import { isMain } from "../../sdk/typescript/scripts/is-main.mjs";
import { readRepositoryApi } from "./repository-api.mjs";

const successful = (job) =>
  job.status === "completed" && job.conclusion === "success";

function samePull(candidate, pr, base = pr.base.sha) {
  return (
    candidate?.number === pr.number &&
    candidate.head?.sha === pr.head.sha &&
    [pr.base.sha, base].includes(candidate.base?.sha) &&
    ["head", "base"].every(
      (side) =>
        candidate[side]?.ref === pr[side].ref &&
        candidate[side].repo?.id === pr[side].repo.id,
    )
  );
}

export function checkoutBase(pr, sha, cwd) {
  // A depth-one checkout still contains the raw commit and its parent IDs.
  const [object, ...headers] = execFileSync("git", ["cat-file", "--batch"], {
    cwd,
    input: "HEAD\n",
    encoding: "utf8",
  })
    .split("\n\n", 1)[0]
    .split("\n");
  const parents = headers
    .filter((line) => line.startsWith("parent "))
    .map((line) => line.slice(7));
  if (
    !object.startsWith(`${sha} commit `) ||
    parents.length !== 2 ||
    parents[1] !== pr.head.sha
  )
    throw new Error(
      `Stale test merge. Expected ${sha} with head ${pr.head.sha}, checked out ${object} with parents ${parents.join(" ")}. Start a fresh pull request event.`,
    );
  return parents[0];
}

// Above the bottom PR, GitHub merges onto the preceding PR's test merge.
// Its second parent must still be the branch tip named by this PR.
async function confirmStackParent(pr, stack, base, api) {
  const current = await api(`stacks/${stack.number}`);
  const entries = current.pull_requests;
  const index = entries.findIndex((entry) => entry.number === pr.number);
  if (
    !current.open ||
    current.number !== stack.number ||
    current.base.ref !== stack.base.ref ||
    !samePull(entries[index], pr) ||
    entries[index].state !== "open"
  )
    throw new Error("The preceding pull request in the stack changed.");

  // Live previews can be rebuilt independently. Follow both parents all the
  // way to the destination, even if the immediate preview has not moved.
  for (let i = index - 1; pr.base.ref !== stack.base.ref; i--) {
    const previous = entries[i];
    if (
      previous?.state !== "open" ||
      previous.head.repo.id !== pr.base.repo.id ||
      previous.head.ref !== pr.base.ref ||
      previous.head.sha !== pr.base.sha
    )
      throw new Error("The preceding pull request in the stack changed.");
    const ref = encodeURIComponent(`refs/pull/${previous.number}/merge`);
    const preview = await api(`commits/${ref}?per_page=1`);
    const branch = await api(
      `git/ref/heads/${encodeURIComponent(pr.base.ref)}`,
    );
    if (
      preview.sha !== base ||
      preview.parents.length !== 2 ||
      preview.parents[1].sha !== pr.base.sha ||
      branch.object.sha !== pr.base.sha
    )
      throw new Error("Stale test merge. The preceding stack preview changed.");
    base = preview.parents[0].sha;
    pr = previous;
  }
  // The stack names the destination. Its bottom open PR carries the SHA.
  const destination = await api(
    `git/ref/heads/${encodeURIComponent(stack.base.ref)}`,
  );
  if (
    base !== pr.base.sha ||
    base !== destination.object.sha ||
    (stack.base.sha !== undefined && base !== stack.base.sha)
  )
    throw new Error("Stale test merge. The stack destination changed.");
}

async function confirmTarget({ pr, sha, base, api, baseRef, retarget }) {
  const live = await api(`pulls/${pr.number}`);
  // GET /pulls may omit the webhook's stack. Use its number only if
  // GET /stacks confirms live membership and the checked-out ancestry.
  const stack = live.stack ?? pr.stack;
  const stacked = stack && stack.base.ref !== pr.base.ref;
  if (
    live.state !== "open" ||
    !samePull(live, pr, stacked ? undefined : base) ||
    live.merge_commit_sha !== sha ||
    (baseRef && baseRef !== (stack?.base.ref ?? live.base.ref)) ||
    (pr.stack && pr.stack.number !== stack?.number) ||
    (stacked &&
      pr.stack?.base &&
      (pr.stack.base.ref !== stack.base.ref ||
        pr.stack.base.sha !== stack.base.sha))
  )
    throw new Error(
      "The pull request target changed while its checks were running.",
    );
  if (stacked || (stack && !live.stack))
    return confirmStackParent(pr, stack, base, api);
  if (base !== pr.base.sha) {
    if (retarget)
      throw new Error(
        "Stale test merge. The new base has not been checked out.",
      );
    // PR metadata can lag its test merge. Compare the named branch itself, including its ancestry.
    const ref = encodeURIComponent(`refs/heads/${pr.base.ref}`);
    const comparison = await api(`compare/${ref}...${pr.base.sha}?per_page=1`);
    if (comparison.base_commit.sha !== base || comparison.status !== "behind")
      throw new Error(
        `Stale test merge. Checked out base ${base}, but ${pr.base.ref} is at ${comparison.base_commit.sha} and event base ${pr.base.sha} is ${comparison.status}. Reopen the pull request or push a commit after its merge ref updates.`,
      );
  }
}

export function realSource(page, run) {
  if (page.total_count !== page.jobs.length) return false;
  return ["ci", "classify changes"].every((name) => {
    const matches = page.jobs.filter((job) => job.name === name);
    if (matches.length !== 1) return false;
    const [job] = matches;
    if (
      job.run_id !== run.id ||
      job.run_attempt !== run.run_attempt ||
      !successful(job)
    )
      return false;
    return (
      name === "ci" ||
      job.steps.some(
        (step) => step.name === "Select required checks" && successful(step),
      )
    );
  });
}

// Fork approval can consume attempt 1 without executing any jobs. A real
// retry, including a partial retry, must never inherit a previous result.
async function approvalOnly(run, api) {
  const path = `actions/runs/${run.id}/attempts/1`;
  const first = await api(path);
  if (
    first.id !== run.id ||
    first.run_attempt !== 1 ||
    first.head_sha !== run.head_sha ||
    first.status !== "completed" ||
    first.conclusion !== "action_required"
  )
    return false;
  const page = await api(`${path}/jobs?per_page=1`);
  return page.total_count === 0 && page.jobs.length === 0;
}

function sourceCandidate(runs, input) {
  const { pr, sha, base, baseRef = pr.stack?.base.ref ?? pr.base.ref } = input;
  // run-name uses github.base_ref, which is the stack's destination branch.
  const target = `PR #${pr.number} → ${baseRef}`;
  const source = `Source CI · ${target}`;
  const edit = `PR edit CI · ${target}`;
  function identified(run, title) {
    const refs = run.referenced_workflows;
    // GitHub omits PR associations for forks. Bind both repositories and
    // the head branch directly, in addition to the PR-specific merge below.
    const associated = run.pull_requests.length
      ? run.pull_requests.some((p) =>
          samePull(p, pr, baseRef === pr.base.ref ? base : undefined),
        )
      : pr.head.repo.id !== pr.base.repo.id &&
        baseRef === pr.base.ref &&
        run.repository?.id === pr.base.repo.id &&
        run.head_repository?.id === pr.head.repo.id &&
        run.head_branch === pr.head.ref;
    return (
      run.event === "pull_request" &&
      run.head_sha === pr.head.sha &&
      associated &&
      refs?.length &&
      refs.every(
        (ref) => ref.sha === sha && ref.ref === `refs/pull/${pr.number}/merge`,
      ) &&
      run.display_title === title
    );
  }
  const current = runs.find((run) => run.id === input.runId);
  if (
    !current ||
    current.run_attempt !== input.runAttempt ||
    !identified(current, edit)
  )
    return "full";
  runs = runs.filter((run) => run.id !== input.runId);
  // Updating both branches in a stack can start two source runs for the
  // same preview. GitHub cancels the first when the second is queued.
  const [prior, replacement] = runs;
  if (
    baseRef !== pr.base.ref &&
    prior?.status === "completed" &&
    prior.conclusion === "cancelled" &&
    identified(prior, source) &&
    replacement?.display_title === source &&
    Date.parse(replacement.created_at) <= Date.parse(prior.updated_at)
  )
    runs = runs.slice(1);
  const [first, ...later] = runs; // Oldest first.
  if (
    !first ||
    !identified(first, source) ||
    !later.every((r) => identified(r, edit))
  )
    return "full";
  if (runs.some((r) => r.status !== "completed")) return "pending";
  if (runs.every(successful)) return first;
  if (
    first.conclusion === "failure" &&
    later.every((r) => ["failure", "cancelled"].includes(r.conclusion))
  ) {
    console.log(
      `Failed source CI: ${first.html_url}/attempts/${first.run_attempt}`,
    );
    return "failed";
  }
  return "full";
}

async function verifyHistory(input, wait) {
  const { pr, api } = input;
  // Only the completed approval record is immutable. Refresh live attempts
  // on every poll and start with a fresh cache at the final gate.
  const approved = new Set();
  async function candidate() {
    const page = await api(
      `actions/workflows/node-ci.yml/runs?event=pull_request&head_sha=${pr.head.sha}&per_page=100`,
    );
    if (page.total_count !== page.workflow_runs.length) return "full";
    // A head may belong to several PRs. Keep unassociated runs for verification.
    const runs = page.workflow_runs.filter(
      (run) =>
        !run.pull_requests.length ||
        run.pull_requests.some((p) => p.number === pr.number),
    );
    for (const run of runs) {
      if (run.run_attempt === 1) continue;
      if (run.run_attempt !== 2 || pr.head.repo.id === pr.base.repo.id)
        return "full";
      if (approved.has(run.id)) continue;
      if (!(await approvalOnly(run, api))) return "full";
      approved.add(run.id);
    }
    return sourceCandidate(
      runs.sort((a, b) => a.run_number - b.run_number),
      input,
    );
  }
  let source = await candidate();
  while (source === "pending" && wait && (await wait()))
    source = await candidate();
  if (typeof source === "string") return source === "pending" ? "full" : source;
  const page = await api(
    `actions/runs/${source.id}/jobs?filter=latest&per_page=100`,
  );
  if (!realSource(page, source)) return "full";
  const latest = await candidate();
  if (latest === "failed") return "failed";
  return latest.id === source.id && latest.run_attempt === source.run_attempt
    ? source.id
    : "full";
}

export async function verifyEdit(input, wait) {
  await confirmTarget(input);
  if (input.retarget) return "full";
  let result;
  try {
    result = await verifyHistory(input, wait);
  } catch (error) {
    console.log(
      `Source evidence unavailable. Running full qualification. ${error.message}`,
    );
    result = "full";
  }
  // A history failure can select full CI only while the originating PR target is still current.
  await confirmTarget(input);
  return result;
}

export async function confirmEdit(input, expectedId, classifierAttempt) {
  if (input.runAttempt !== classifierAttempt)
    throw new Error("Re-run all jobs to qualify this pull request edit.");
  if (expectedId && (await verifyHistory(input)) !== expectedId)
    throw new Error(
      "The selected source qualification changed before the CI gate finished.",
    );
  await confirmTarget(input);
}

if (isMain(import.meta.url)) {
  const env = process.env;
  const { pull_request: pr, changes } = JSON.parse(
    readFileSync(env.GITHUB_EVENT_PATH, "utf8"),
  );
  const sha = env.GITHUB_SHA;
  const input = {
    pr,
    sha,
    base: checkoutBase(pr, sha),
    baseRef: env.GITHUB_BASE_REF,
    retarget: Boolean(changes?.base),
    runId: Number(env.GITHUB_RUN_ID),
    runAttempt: Number(env.GITHUB_RUN_ATTEMPT),
    api: readRepositoryApi,
  };
  if (process.argv[2] === "confirm-target")
    await confirmEdit(
      input,
      Number(env.VERIFIED_SOURCE_RUN),
      Number(env.CLASSIFIER_ATTEMPT),
    );
  else {
    // The classifier timeout bounds the wait. A busy runner queue isn't a
    // reason to submit another copy of the same work.
    const result = await verifyEdit(input, () => sleep(30_000, true));
    console.log(`Source qualification: ${result}`);
    appendFileSync(env.GITHUB_OUTPUT, `edit-attempt=${input.runAttempt}\n`);
    if (result === "failed") process.exitCode = 1;
    if (typeof result === "number")
      appendFileSync(env.GITHUB_OUTPUT, `source-run=${result}\n`);
  }
}
