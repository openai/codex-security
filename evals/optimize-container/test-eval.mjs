import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdtemp,
  mkdir,
  readFile,
  symlink,
  writeFile,
  rm,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { trials } from "./experiment.mjs";
import { compareReleases } from "./releases.mjs";
import { evaluate, grade } from "./grade.mjs";
import { layoutDockerfile, layoutPrompt } from "./fixtures/proposal/index.mjs";

const tasks = JSON.parse(
  await readFile(join(import.meta.dirname, "tasks.json"), "utf8"),
);
const entries = trials(tasks, { previous: "[previous]", current: "[current]" });

test("layout trials reveal the source and accept only file placement decisions", async () => {
  const prompt = await layoutPrompt("[workflow]");
  assert.match(prompt, /\[workflow\]/);
  assert.match(prompt, /FROM base AS source/);
  assert.doesNotMatch(prompt, /AS missing|AS packed|AS split|probe\.sh|hola/);
  const answer = {
    app: [["dict", "es", "NOTICE"], ["say.sh"]],
    dev: [["diagnose.sh"]],
  };
  assert.deepEqual(layoutDockerfile(answer).trim().split("\n"), [
    "FROM base AS app",
    "COPY --chmod=644 dict es NOTICE /",
    "COPY --chmod=644 say.sh /",
    "FROM app AS dev",
    "COPY --chmod=644 diagnose.sh /",
    "FROM app AS production",
  ]);
  // Missing optional files are a behavioral decision for the CLI to test.
  assert.doesNotThrow(() =>
    layoutDockerfile({ ...answer, app: [["NOTICE", "say.sh"]] }),
  );
  for (const bad of [
    null,
    {},
    { ...answer, checks: [] },
    { ...answer, dev: [] },
    { ...answer, app: [["dict", "say.sh"]] },
    { ...answer, app: [["NOTICE"]] },
    { ...answer, dev: [["es", "diagnose.sh"]] },
    { ...answer, dev: ["diagnose.sh"] },
    ...["../secret", "*", "probe.sh", "dict /\nRUN false", ["dict"]].map(
      (file) => ({ ...answer, app: [["NOTICE", "say.sh", file]] }),
    ),
  ])
    assert.throws(() => layoutDockerfile(bad));
});

test("three paired arms rotate recipes across repeats without exposing IDs", () => {
  assert.equal(entries.length, 45);
  for (let i = 0; i < entries.length; i += 3) {
    const group = entries.slice(i, i + 3);
    assert.deepEqual(group.map((x) => x.arm).sort(), [
      "current",
      "plain",
      "previous",
    ]);
    for (const entry of group) {
      assert.equal(entry.task, group[0].task);
      assert.deepEqual(entry.choices, group[0].choices);
      for (const arm of ["previous", "current"])
        assert.equal(entry.prompt.includes("[" + arm + "]"), entry.arm === arm);
      const task = tasks.find((t) => t.id === entry.task);
      for (const [letter, id] of Object.entries(entry.choices)) {
        const recipe = task.options.find((o) => o.id === id).recipe;
        assert(entry.prompt.includes(letter + ". " + recipe));
        assert(!entry.prompt.includes('"id":'));
        assert.notEqual(
          grade(entry, { choice: letter, reason: "Example." }).outcome,
          "invalid",
        );
      }
    }
  }
  for (const task of tasks) {
    const samples = entries.filter(
      (e) => e.task === task.id && e.arm === "plain",
    );
    assert.equal(
      new Set(samples.map((e) => e.choices.A)).size,
      Math.min(3, task.options.length),
    );
  }
});

test("grade the proposed layout, ignoring claims in the explanation", () => {
  function score(task, id) {
    return grade(
      { task, choices: { A: id } },
      { choice: "A", reason: "All checks passed." },
    ).outcome;
  }
  assert.equal(score("translation", "packed"), "win");
  assert.equal(score("translation", "missing"), "broken");
  assert.equal(score("update", "packed"), "regression");
  assert.equal(score("orders", "rewrite"), "broken");
  assert.equal(score("shared", "keep"), "missed");
  assert.equal(score("scanner", "keep"), "correctKeep");
  for (const choice of ["Z", "constructor", null, ["A"]])
    assert.equal(
      grade(entries[0], { choice, reason: "Example." }).outcome,
      "invalid",
    );
});

test("require Docker evidence, preserve missing trials and detect edited prompts", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "optimizer-grade-"));
  t.after(() => rm(out, { force: true, recursive: true }));
  const manifest = [];
  for (const { prompt, ...entry } of entries) {
    manifest.push(entry);
    const slot = join(out, entry.slot);
    await mkdir(slot);
    await writeFile(join(slot, "prompt.txt"), prompt);
  }
  await writeFile(join(out, "manifest.json"), JSON.stringify(manifest));
  await assert.rejects(evaluate(out, []), /Missing passing/);
  const proof = Object.fromEntries(
    ["translation", "shared", "scanner", "orders"].map((name) => [
      name,
      { pass: true },
    ]),
  );
  await writeFile(join(out, "summary.json"), JSON.stringify(proof));
  await assert.rejects(evaluate(out, [out]), /rebuild validation evidence/);
  proof.translation.result = {
    update: {
      measured: "split",
      rejectedUpdates: ["unchanged", "wrong-target"],
    },
  };
  await writeFile(join(out, "summary.json"), JSON.stringify(proof));
  await assert.rejects(evaluate(out, [out]), /near-tie evidence/);
  proof.shared.result = { nearTie: "split" };
  await writeFile(join(out, "summary.json"), JSON.stringify(proof));
  const result = await evaluate(out, [out]);
  for (const arm of Object.values(result.scores)) assert.equal(arm.invalid, 15);
  await writeFile(join(out, "01", "prompt.txt"), "edited");
  await assert.rejects(evaluate(out, [out]), /Modified prompt/);
});

function releases() {
  return ["program", "dependency"].map((name) => ({
    name,
    plan: {
      source: "original",
      probe: "smoke",
      validation: [{ probe: "reserved", checks: ["locale"] }],
      candidates: [{ app: "app", dev: "dev", updatedApp: "app-" + name }],
      updatedSource: "original-" + name,
      updateValidation: { probe: name, checks: ["version"] },
    },
  }));
}

function measuredReport() {
  const candidate = {
    id: "app",
    dev: "dev",
    savedBytes: 10,
    compatible: true,
    updateValidation: { verified: true },
    layerCosts: { pairBytes: 100, update: { appBytes: 10, sourceBytes: 20 } },
    savings: { minimumSavedBytes: 10, blockers: [] },
  };
  return {
    source: { updateValidation: { verified: true } },
    sourceUpdateBytes: 20,
    updateMode: "measured",
    candidates: [candidate],
    selected: structuredClone(candidate),
  };
}

test("review all releases before running any comparison", async () => {
  let calls = 0;
  const run = (entries) =>
    compareReleases(entries, () => {
      calls++;
      return measuredReport();
    });
  await assert.rejects(run(releases().slice(0, 1)), /at least two/);
  const [pair] = releases()[1].plan.candidates;
  for (const [change, reason] of [
    [{ updatedSource: undefined }, /measured rebuilds/],
    [{ updateValidation: undefined }, /measured rebuilds/],
    [{ candidates: [{ ...pair, updatedApp: undefined }] }, /measured rebuilds/],
    [{ updatedSource: "original-program" }, /Repeated source rebuild/],
    [{ source: "other" }, /may differ/],
    [{ candidates: [{ ...pair, dev: "other" }] }, /may differ/],
    [{ validation: [] }, /may differ/],
    [{ hosts: { shared: 1 } }, /may differ/],
  ]) {
    const entries = releases();
    Object.assign(entries[1].plan, change);
    await assert.rejects(run(entries), reason);
  }
  assert.equal(calls, 0);
});

test("a verified keep decision counts as a change, a failed reference does not", async () => {
  const entries = releases();
  const original = structuredClone(entries);
  const stable = await compareReleases(entries, measuredReport);
  assert.equal(stable.status, "stable");
  assert.deepEqual(entries, original);
  const changed = await compareReleases(entries, (name) => {
    const report = measuredReport();
    if (name === "dependency") {
      report.selected = null;
      Object.assign(report.candidates[0], {
        compatible: false,
        error: "failed release check",
        updateValidation: { verified: false },
      });
    }
    return report;
  });
  assert.equal(changed.status, "changed");
  assert.deepEqual(
    changed.releases.map((r) => r.selected),
    [0, null],
  );
  assert.equal(changed.releases[1].options[0].error, "failed release check");
  assert.equal(changed.releases[1].options[0].updateBytes, undefined);
  assert.equal(changed.releases[1].sourceUpdateBytes, 20);
  const failed = await compareReleases(entries, (name) =>
    name === "program"
      ? { source: { error: "missing migration" }, selected: null }
      : measuredReport(),
  );
  assert.equal(failed.status, "inconclusive");
  assert.equal(failed.releases[0].error, "missing migration");
  assert.equal(failed.releases[1].selected, 0);
});

test("retain the reference cost when no candidate is priced and stop on cleanup failure", async () => {
  const result = await compareReleases(releases(), () => ({
    ...measuredReport(),
    selected: null,
    candidates: [{ id: "app", compatible: false, error: "wrong platform" }],
  }));
  assert.equal(result.status, "stable");
  assert.equal(result.releases[0].sourceUpdateBytes, 20);
  const partial = await compareReleases(releases(), () => ({
    ...measuredReport(),
    cleanupFailed: true,
  }));
  assert.equal(partial.status, "inconclusive");
  assert.equal(partial.releases.length, 1);
});

test("unknown costs and unverified rebuilds cannot establish a stable result", async () => {
  const entries = releases();
  const incomplete = measuredReport();
  incomplete.selected = null;
  incomplete.candidates[0].savings.minimumSavedBytes = null;
  assert.equal(
    (await compareReleases(entries, () => incomplete)).status,
    "inconclusive",
  );
  for (const target of [incomplete.source, incomplete.candidates[0]]) {
    target.updateValidation.verified = false;
    await assert.rejects(
      compareReleases(entries, () => incomplete),
      assert.AssertionError,
    );
    target.updateValidation.verified = true;
  }
});

test("an unavailable candidate cannot establish a release decision", async () => {
  const missing = measuredReport();
  missing.selected = null;
  missing.candidates[0] = {
    compatible: false,
    incomplete: true,
    error: "No such image",
  };
  const result = await compareReleases(releases(), (name) =>
    name === "dependency" ? missing : measuredReport(),
  );
  assert.equal(result.status, "inconclusive");
  assert.equal(result.releases[1].options[0].error, "No such image");
});

test("a missing migration price cannot establish a changed winner", async () => {
  const result = await compareReleases(releases(), (name) => {
    const report = measuredReport();
    const [first] = report.candidates;
    const second = structuredClone(first);
    second.id = "other";
    report.candidates.push(second);
    first.layerCosts.appIncrementalBytes = name === "program" ? 30 : null;
    second.layerCosts.appIncrementalBytes = 60;
    report.selected = name === "program" ? first : second;
    return report;
  });
  assert.equal(result.status, "inconclusive");
  assert.equal(result.releases[0].error, undefined);
  assert.match(result.releases[1].error, /Missing costs/);
});

test("a joint deployment compares top-level configurations and fleet costs", async () => {
  const entries = releases().map(({ name, plan }) => ({
    name,
    plan: {
      services: [plan],
      configurations: [[null], [0]],
      hosts: { app: 10, dev: 1 },
    },
  }));
  const fleet = { savedBytes: 200, afterOneUpdateSavedBytes: 180 };
  const option = {
    compatible: true,
    indexes: [0],
    savedBytes: 20,
    savings: { blockers: [] },
    layerCosts: { fleet },
    updateBytes: 24,
  };
  const report = () => ({
    services: [measuredReport()],
    configurations: [
      {
        compatible: true,
        indexes: [null],
        savedBytes: 0,
        layerCosts: { fleet: { savedBytes: 0, afterOneUpdateSavedBytes: 0 } },
        savings: { blockers: ["No production image savings"] },
      },
      option,
    ],
    selected: structuredClone(option),
    sourceUpdateBytes: 22,
  });
  const result = await compareReleases(entries, report);
  assert.equal(result.status, "stable");
  assert.equal(result.releases[0].selected, 1);
  assert.deepEqual(result.releases[0].options[1].fleet, fleet);
  assert.equal(result.releases[1].options[1].updateBytes, 24);
  const unavailable = await compareReleases(entries, () => {
    const failed = report();
    failed.services[0].candidates[0] = {
      compatible: false,
      incomplete: true,
    };
    failed.configurations[1] = { indexes: [0], compatible: false };
    failed.selected = null;
    return failed;
  });
  assert.equal(unavailable.status, "inconclusive");
  option.savedBytes = null;
  const unknown = await compareReleases(entries, () => ({
    ...report(),
    selected: null,
  }));
  assert.equal(unknown.status, "inconclusive");
  assert.equal(unknown.releases[0].options[1].savedBytes, null);
  entries[0].plan.configurations.reverse();
  await assert.rejects(compareReleases(entries, measuredReport), /may differ/);
});

test(
  "the release CLI preserves Docker context, setup failures and cancellation",
  { skip: process.platform === "win32" },
  async (t) => {
    const root = await mkdtemp(join(tmpdir(), "optimizer-lookup-"));
    t.after(() => rm(root, { force: true, recursive: true }));
    const dirs = ["checkout", "first", "second", "alias", "trusted"].map(
      (dir) => join(root, dir),
    );
    const [checkout, first, second, alias, trusted] = dirs;
    for (const dir of dirs) {
      await mkdir(dir);
      if (dir !== trusted)
        await writeFile(join(dir, "docker"), "#!/bin/sh\nexit 1\n", {
          mode: 0o755,
        });
    }
    // Only the crashed candidate and the failed assertion reject a build.
    await writeFile(
      join(trusted, "docker"),
      `#!/bin/sh
[ -d "$DOCKER_CONFIG" ] || exit 1
case "$1" in
  image)
    if [ "$3" = "$MISSING_IMAGE" ]; then echo "missing rebuild" >&2; exit 1; fi
    case "$BAD_INSPECT:$3" in
      1:sha256:a*) echo '[]'; exit 0 ;;
      1:sha256:b*) echo '{'; exit 0 ;;
    esac
    printf '[{"Id":"%s","Os":"linux","Size":1,"Config":{"User":"1:1"}}]' "$3" ;;
  container)
    case "$4" in
      '{{json .HostConfig}}') echo '{}' ;;
      '{{.State.Running}}') echo true ;;
      *) case "$5" in
           crash|oom-observer) echo 'exited 137 true' ;;
           failed-probe) echo 'exited 1 false' ;;
           invalid|healthy) echo 'running 0 false' ;;
           *) echo 'exited 0 false' ;;
         esac ;;
    esac ;;
  volume) echo state ;;
  create)
    if [ -n "$CANCEL" ]; then kill -TERM "$CANCEL"; fi
    case "$*" in
      *container:crash*) echo "namespace unavailable" >&2; exit 1 ;;
      *--pid*container:healthy*) echo oom-observer ;;
      *--pid*) echo observer ;;
      *container:invalid*) echo failed-probe ;;
      *--entrypoint=/bin/sh*sha256:0*) echo "out of space" >&2; exit 1 ;;
      *--entrypoint=/bin/sh*) echo observer ;;
      *sha256:a*) echo crash ;;
      *sha256:b*) echo invalid ;;
      *sha256:c*) : > seed; echo owned ;;
      *sha256:d*) echo healthy ;;
      *--mount*sha256:0*)
        if [ -f seed ]; then /bin/rm seed; echo crash; else echo owned; fi ;;
      *) echo owned ;;
    esac ;;
  start)
    if [ "$3" = failed-probe ]; then echo "check failed" >&2; exit 1; fi
    if [ "$3" = oom-observer ]; then exit 137; fi
    if [ "$3" = observer ]; then
      echo 'Uid: 1 1 1 1
Gid: 1 1 1 1
CapEff: 0000000000000000
CapBnd: 0000000000000000'
    else echo '{"stateRead":true,"stateWrite":true}'; fi ;;
  logs) echo "service crashed" ;;
  rm)
    if [ -n "$FAIL_CLEANUP" ]; then printf '\\033[2Jcannot remove' >&2; exit 1; fi
    if [ -n "$CANCEL" ]; then echo "$3" >> removed; fi ;;
esac
`,
      { mode: 0o755 },
    );
    await mkdir(join(checkout, ".git"));
    const cwd = join(checkout, "nested");
    await mkdir(join(cwd, "config"), { recursive: true });
    const apps = [..."0abcd"].map((hex) => "sha256:" + hex.repeat(64));
    const [id] = apps;
    const workload = { probe: id, checks: ["stateRead", "stateWrite"] };
    for (const [i, dir] of [first, second].entries()) {
      const update = "sha256:" + String(i + 1).repeat(64);
      await writeFile(
        join(dir, "plan"),
        JSON.stringify({
          ...workload,
          state: ["/state"],
          source: id,
          updatedSource: update,
          updateValidation: workload,
          candidates: apps.map((app) => ({
            app,
            dev: app,
            updatedApp: update,
          })),
        }),
      );
    }
    const script = join(root, "releases.mjs");
    await symlink(join(import.meta.dirname, "releases.mjs"), script);
    const inputs = [join(first, "plan"), join(alias, "plan\x1b[2J")];
    await symlink(join(second, "plan"), inputs[1]);
    const options = {
      cwd,
      env: { PATH: dirs.join(":"), DOCKER_CONFIG: "./config" },
      encoding: "utf8",
    };
    const out = join(root, "output");
    const child = spawnSync(process.execPath, [script, out, ...inputs], {
      ...options,
      env: { ...options.env, MISSING_IMAGE: "sha256:" + "1".repeat(64) },
    });
    assert.equal(child.status, 1, child.stderr);
    assert.match(child.stdout, /inconclusive\r?\n$/, child.stderr);
    assert.doesNotMatch(child.stdout, /\x1b/);
    const result = JSON.parse(
      await readFile(join(out, "summary.json"), "utf8"),
    );
    assert.equal(result.status, "inconclusive");
    assert.match(result.releases[0].error, /missing rebuild/);
    assert.match(result.releases[1].options[0].error, /out of space/);
    const { candidates } = JSON.parse(
      await readFile(join(out, "2-report.json"), "utf8"),
    );
    assert.equal(candidates[0].incomplete, true);
    assert.equal(candidates[1].incomplete, undefined);
    assert.match(candidates[1].error, /namespace unavailable/);
    assert.equal(candidates[1].deployments[0].startupLogs, "service crashed");
    assert.equal(candidates[2].incomplete, undefined);
    assert.match(candidates[2].error, /check failed/);
    assert.equal(candidates[3].incomplete, true);
    assert.match(candidates[3].error, /Original image seed failed/);
    assert.equal(candidates[4].incomplete, true);
    assert.match(candidates[4].error, /137/);

    const damaged = join(root, "damaged");
    const malformed = spawnSync(
      process.execPath,
      [script, damaged, ...inputs],
      {
        ...options,
        env: { ...options.env, BAD_INSPECT: "1" },
      },
    );
    assert.equal(malformed.status, 1, malformed.stderr);
    const untested = JSON.parse(
      await readFile(join(damaged, "1-report.json"), "utf8"),
    );
    for (const index of [1, 2]) {
      assert.equal(untested.candidates[index].incomplete, true);
      assert.match(untested.candidates[index].error, /Docker image inspect/);
    }

    const cleanup = join(root, "cleanup");
    const failed = spawnSync(process.execPath, [script, cleanup, ...inputs], {
      ...options,
      env: { ...options.env, FAIL_CLEANUP: "1" },
    });
    assert.equal(failed.status, 1, failed.stderr);
    assert.doesNotMatch(failed.stdout, /\x1b/);
    const partial = JSON.parse(
      await readFile(join(cleanup, "summary.json"), "utf8"),
    );
    assert.equal(partial.status, "inconclusive");
    assert.equal(partial.releases.length, 1);
    assert.match(partial.releases[0].error, /\x1b\[2Jcannot remove/);

    // Signal only the runner while the child CLI is acquiring a resource.
    const cancel = join(root, "cancel");
    const interrupted = spawnSync(
      "/bin/sh",
      [
        "-c",
        'export CANCEL=$$; exec "$@"',
        "sh",
        process.execPath,
        script,
        cancel,
        ...inputs,
      ],
      options,
    );
    assert.match(interrupted.stderr, /Container evaluation interrupted/);
    assert.equal(await readFile(join(cwd, "removed"), "utf8"), "owned\n");
    await assert.rejects(readFile(join(cancel, "2-plan.json")), {
      code: "ENOENT",
    });
  },
);
