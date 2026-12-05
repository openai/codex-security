import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { selectChecks, selectLockfileAudits } from "./select-ci-checks.mjs";
import { failedChecks } from "./check-ci-results.mjs";

const select = (paths, options = {}) =>
  selectChecks(paths, { event: "pull_request", ...options });

const build = ["package", "compatibility"];
const sdkJobs = [...build, "test", "windows-test"];
const pluginJobs = ["mcp", "plugin-host", "plugin-source"];
const sourceJobs = [...sdkJobs, "container-validate", ...pluginJobs];
const optionalJobs = [
  ...sourceJobs,
  "workflow-quality",
  "action-ci",
  "eval-contracts",
];

function required(...selected) {
  const jobs = { "static-checks": true };
  for (const name of optionalJobs) jobs[name] = selected.includes(name);
  return jobs;
}

function resultsFor({ required }, ...successful) {
  const needs = {
    "classify-changes": {
      result: "success",
      outputs: { required: JSON.stringify(required) },
    },
    "static-checks": { result: "success" },
  };
  for (const name of successful) needs[name] = { result: "success" };
  if (needs["action-ci"]) needs["action-ci"].outputs = { passed: "true" };
  return needs;
}

const linuxNode = (node) => ({ os: "ubuntu-latest", node });
const linuxPython = (python) => ({ os: "ubuntu-latest", python, markers: "" });
const linuxVersions = ["22.13.0", "24.0.0", "24", "26.0.0"].map(linuxNode);
const macNode = { os: "macos-latest", node: "22.13.0" };
const windowsNode = { os: "windows-latest", node: "22.13.0" };
const nativePython = [
  {
    os: "macos-latest",
    python: "3.12",
    markers: "cross_platform or native_macos",
  },
  {
    os: "windows-latest",
    python: "3.12",
    markers: "cross_platform or native_windows",
  },
];
const regularSource = {
  required: required(...sourceJobs, "eval-contracts"),
  "compatibility-matrix": { include: [...linuxVersions, macNode, windowsNode] },
  "python-matrix": { include: [linuxPython("3.12"), ...nativePython] },
};
const fullQualification = {
  required: required(...optionalJobs),
  "compatibility-matrix": {
    include: [
      ...linuxVersions,
      linuxNode("26"),
      macNode,
      windowsNode,
      { os: "windows-latest", node: "24" },
    ],
  },
  "python-matrix": {
    include: [...["3.10", "3.12", "3.14"].map(linuxPython), ...nativePython],
  },
};

const docs = { ...regularSource, required: required() };
const packaged = {
  ...docs,
  required: required(...build),
  "compatibility-matrix": { include: [linuxNode("24")] },
};
const sourceWithAction = {
  ...regularSource,
  required: required(...sourceJobs, "action-ci", "eval-contracts"),
};

test("the Docker context excludes the test modules skipped by container CI", () => {
  const ignore = ["Dockerfile.dockerignore", ".dockerignore"]
    .map((file) => new URL(`../../${file}`, import.meta.url))
    .find((file) => fs.existsSync(file));
  const rules = fs.readFileSync(ignore, "utf8");
  assert.match(rules, /^plugins\/codex-security\/tests\r?$/m);
  assert.match(rules, /^sdk\/typescript\/tests-ts\/\*\.test\.ts\r?$/m);
  assert.doesNotMatch(rules, /^\s*!/m);
});

test("only edits to existing direct pytest modules skip independent jobs", (t) => {
  const cwd = fs.mkdtempSync(resolve(tmpdir(), "ci-pytest-"));
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
  const files = join(cwd, "plugins/codex-security/tests");
  const output = join(cwd, "output");
  const script = join(import.meta.dirname, "select-ci-checks.mjs");
  const env = {
    ...process.env,
    EVENT_NAME: "pull_request",
    BASE_CHANGED: "false",
    GITHUB_OUTPUT: output,
  };
  // A Git hook may export its own repository and index into this process.
  for (const name of Object.keys(env))
    if (/^GIT_/iu.test(name)) delete env[name];
  env.GIT_CONFIG_GLOBAL = join(cwd, "empty.gitconfig");
  env.GIT_CONFIG_NOSYSTEM = "1";
  const git = (...args) => execFileSync("git", args, { cwd, env });
  git("init", "-q");
  git("config", "user.name", "CI Fixture");
  git("config", "user.email", "fixture@example.com");
  fs.mkdirSync(files, { recursive: true });
  let revision = 0;
  function commit(...names) {
    for (const name of names)
      fs.writeFileSync(join(files, name), String(revision++));
    git("add", "--force", "plugins");
    git("commit", "-qm", "fixture");
  }
  commit("test_2fa.py", "conftest.py");
  const reduced = {
    ...fullQualification,
    "compatibility-matrix": {
      include: [...linuxVersions, linuxNode("26"), macNode],
    },
    required: required(...build, ...pluginJobs, "workflow-quality"),
  };
  for (const [names, expected] of [
    [["test_2fa.py"], reduced],
    [["test_2fa.py", "test_added.py"], fullQualification],
    [["test_2fa.py", "conftest.py"], fullQualification],
  ]) {
    commit(...names);
    fs.writeFileSync(output, "");
    execFileSync(process.execPath, [script], { cwd, env });
    const lines = fs.readFileSync(output, "utf8").trim().split("\n");
    const fields = Object.fromEntries(lines.map((line) => line.split("=")));
    assert.equal(fields["audit-lockfiles"], "");
    delete fields["audit-lockfiles"];
    for (const key of Object.keys(fields))
      fields[key] = JSON.parse(fields[key]);
    assert.deepEqual(fields, expected);
  }
});

test("ordinary documentation selects static checks", () => {
  assert.deepEqual(select(["README.md", "docs/bedrock.md"]), docs);
  for (const path of [
    "plugins/codex-security/skills/security-scan/SKILL.md",
    "plugins/codex-security/references/core-scan.md",
    "plugins/codex-security/schemas/finding.schema.json",
    "sdk/typescript/src/api.ts",
    "new-runtime/file",
    "AGENTS.md",
  ]) {
    assert.ok(select(["README.md", path]).required.test, path);
  }
  assert.deepEqual(select([]), fullQualification);
  assert.deepEqual(
    select(["README.md"], { baseChanged: true }),
    fullQualification,
  );
});

test("the Action README also requires Action documentation and release contracts", () => {
  const expected = { ...docs, required: required("action-ci") };
  assert.deepEqual(select(["github-action/README.md"]), expected);
  assert.deepEqual(select(["docs/ci.md", "github-action/README.md"]), expected);
  assert.deepEqual(
    select(["sdk/typescript/src/cost.ts", "github-action/README.md"]),
    sourceWithAction,
  );
  assert.deepEqual(failedChecks(resultsFor(expected)), ["action-ci"]);
});

test("Action-only changes require Action CI and integration against the built package", () => {
  const expected = { ...packaged, required: required(...build, "action-ci") };
  for (const paths of [
    ["action.yml", "github-action/README.md"],
    ["github-action/src/results.ts", "github-action/dist/index.cjs"],
    ["github-action/dist/post.cjs"],
    ["github-action/package.json", "github-action/package-lock.json"],
    [
      "github-action/runtime/package.json",
      "github-action/runtime/package-lock.json",
    ],
    [
      "github-action/tests/release.test.mjs",
      "github-action/scripts/release.mjs",
    ],
  ]) {
    assert.deepEqual(select(paths), expected, paths.join(", "));
  }
  const needs = resultsFor(expected, "action-ci");
  assert.deepEqual(failedChecks(needs), ["package", "compatibility"]);
  for (const name of ["package", "compatibility"])
    needs[name] = { result: "success" };
  assert.deepEqual(failedChecks(needs), []);
  for (const action of [
    { result: "failure", outputs: { passed: "true" } },
    { result: "success", outputs: { passed: "false" } },
    { result: "success" },
  ]) {
    assert.deepEqual(failedChecks({ ...needs, "action-ci": action }), [
      "action-ci",
    ]);
  }
  assert.deepEqual(
    select(["sdk/typescript/src/git-remote.ts"]),
    sourceWithAction,
  );
});

test("Dependency, Standard and triage eval changes require deterministic eval contracts", () => {
  const expected = { ...docs, required: required("eval-contracts") };
  for (const paths of [
    [
      "evals/dependency-reachability/grade.mjs",
      "evals/dependency-reachability/fixtures/mixed-services/notes/package-lock.json",
    ],
    ["evals/package-application-mapping/run.mjs"],
    [
      "evals/standard-time-budget/fixtures.mts",
      "evals/standard-time-budget/test_production.mts",
    ],
    [
      "evals/standard-time-budget/experiment.json",
      "evals/standard-time-budget/README.md",
    ],
    [
      "evals/triage-finding/package.json",
      "evals/triage-finding/pnpm-lock.yaml",
    ],
    [
      "evals/triage-finding/assertions/output.mts",
      "evals/triage-finding/scripts/test-triage-io.mts",
    ],
  ]) {
    assert.deepEqual(select(paths), expected, paths.join(", "));
  }
  const needs = resultsFor(expected);
  needs["eval-contracts"] = { result: "skipped" };
  assert.deepEqual(failedChecks(needs), ["eval-contracts"]);
  assert.deepEqual(
    failedChecks({ ...needs, "eval-contracts": { result: "success" } }),
    [],
  );
});

test("packaged guides keep the archive and installed-package gates", () => {
  for (const paths of [
    ["sdk/typescript/README.md"],
    ["RELEASING.md", "sdk/typescript/docs/cli.md"],
    // --no-renames includes the old required path even when the new path is ordinary docs.
    ["sdk/typescript/docs/hosted-scans.md", "docs/hosted-scans.md"],
  ]) {
    assert.deepEqual(select(paths), packaged, paths.join(", "));
  }
  assert.deepEqual(failedChecks(resultsFor(packaged)), [
    "package",
    "compatibility",
  ]);
});

test("release guide changes select the static route", () => {
  assert.deepEqual(select(["RELEASING.md"]), docs);
  assert.deepEqual(select(["README.md", "RELEASING.md"]), docs);
});

test("release helper changes select their release-progress regression checks", () => {
  assert.deepEqual(
    select(["sdk/typescript/scripts/release-pr.mjs"]),
    fullQualification,
  );
});

test("ordinary TypeScript source and tests retain the reduced version matrices", () => {
  for (const path of [
    "sdk/typescript/src/cost.ts",
    "sdk/typescript/src/index.ts",
    "sdk/typescript/tests-ts/support/test-subprocess.ts",
    "plugins/codex-security/mcp-app/src/stdio-transport.ts",
    "plugins/codex-security/mcp-app/tests/test_deep_scan_executor.ts",
    "plugins/codex-security/mcp-app/tests/support/fixture.ts",
  ]) {
    assert.deepEqual(select([path]), regularSource, path);
    for (const guide of ["README.md", "sdk/typescript/docs/cli.md"]) {
      assert.deepEqual(select([guide, path]), regularSource, path);
    }
  }
});

test("SDK test-only PRs skip independent suites and retain any changed eval input", () => {
  const paths = [
    "sdk/typescript/tests-ts/skeleton.test.ts",
    "sdk/typescript/tests-ts/windows-machine-policy.test.ts",
  ];
  const sdk = { ...packaged, required: required(...sdkJobs) };
  assert.deepEqual(select(paths), sdk);
  assert.deepEqual(
    select([...paths, "sdk/typescript/tests-ts/codex-dependency-pins.test.ts"]),
    { ...sdk, required: required(...sdkJobs, "eval-contracts") },
  );
  for (const other of [
    "README.md",
    "sdk/typescript/tests-ts/support/test-subprocess.ts",
    "sdk/typescript/src/api.ts",
  ]) {
    assert.deepEqual(select([...paths, other]), regularSource, other);
  }
  for (const options of [
    { event: "push" },
    { event: "schedule" },
    { event: "workflow_dispatch" },
    { baseChanged: true },
  ]) {
    assert.deepEqual(select(paths, options), fullQualification);
  }
});

test("unknown paths and dependency configuration receive full qualification", () => {
  for (const paths of [
    ["new-runtime/file"],
    ["sdk/typescript/src/new-runtime.json"],
    ["sdk/typescript/src/runtime.mjs"],
    ["sdk/typescript/tests-ts/runtime.mts"],
    ["sdk/typescript/src-extra/runtime.ts"],
    ["plugins/codex-security/mcp-app/src/runtime.yaml"],
    ["plugins/codex-security/mcp-app/main.ts"],
    ["other/sdk/typescript/src/runtime.ts"],
    [".npmrc"],
    ["sdk/typescript/.npmrc"],
    ["sdk/typescript/docs/unlisted.md"],
    ["RELEASING.md", "sdk/typescript/src/api.ts"],
    ["sdk/typescript/docs/cli.md", "sdk/typescript/docs/unlisted.md"],
    ["plugins/codex-security/mcp-app/src/.npmrc"],
    ["pnpm-workspace.yaml"],
    ["sdk/typescript/pnpm-workspace.yaml"],
    ["plugins/codex-security/mcp-app/pnpm-workspace.yaml"],
    ["evals/triage-finding/pnpm-workspace.yaml"],
    ["evals/standard-time-budget/fixtures.mts", "sdk/typescript/src/cost.ts"],
    ["evals/triage-finding/fixtures/repo/package.json"],
    [
      "evals/triage-finding/pnpm-lock.yaml",
      "github-action/runtime/package-lock.json",
    ],
    ["github-action/src/main.ts", "sdk/typescript/src/git-remote.ts"],
    ["github-action/src/main.ts", "github-action/src/nested/unknown.ts"],
    ["github-action/tsconfig.json"],
    ["github-action/package.json", "github-action/.npmrc"],
    ["plugins/codex-security/examples/completed-scan/findings.jsonl"],
    ["README.md", "new-runtime/file"],
    ["sdk/typescript/src/cost.ts", "new-runtime/file"],
    // --no-renames reports both sides when source becomes an unknown input.
    ["sdk/typescript/src/runtime.ts", "new-runtime/runtime.ts"],
    ["sdk/typescript/src/runtime.ts", "sdk/typescript/.npmrc"],
  ]) {
    assert.deepEqual(select(paths), fullQualification, paths.join(", "));
  }
});

test("tooling and non-TypeScript product inputs receive full qualification", () => {
  for (const path of [
    "Dockerfile",
    ".github/workflows/container-ci.yml",
    ".github/workflows/container-validate.yml",
    ".github/workflows/container-release.yml",
    "sdk/typescript/scripts/run-ci-tests.mts",
    "plugins/codex-security/skills/example/SKILL.md",
    "package.json",
    "sdk/typescript/pnpm-lock.yaml",
    "sdk/typescript/bunfig.toml",
    "sdk/typescript/tsconfig.json",
    "sdk/typescript/scripts/build-plugin.mjs",
    ".github/workflows/node-ci.yml",
    ".github/workflows/action-ci.yml",
    "plugins/codex-security/scripts/workbench_db.py",
    "plugins/codex-security/tests/test_database.py",
    "plugins/codex-security/requirements-test.txt",
    "plugins/codex-security/pyproject.toml",
    "plugins/codex-security/schemas/finding.schema.json",
    "plugins/codex-security/skills/security-scan/SKILL.md",
    ".github/actions/setup-tools/action.yml",
  ]) {
    assert.deepEqual(select([path]), fullQualification, path);
  }
});

test("main, scheduled, manual, empty and retargeted changes receive full qualification", () => {
  for (const options of [
    { event: "push" },
    { event: "schedule" },
    { event: "workflow_dispatch" },
    { baseChanged: true },
  ]) {
    assert.deepEqual(select(["README.md"], options), fullQualification);
  }
  assert.deepEqual(select([]), fullQualification);
});

function successfulFullRun() {
  return resultsFor(select([".github/workflows/node-ci.yml"]), ...optionalJobs);
}

test("the final gate rejects every missing or unsuccessful selected check", () => {
  const needs = successfulFullRun();
  assert.deepEqual(failedChecks(needs), []);
  for (const name of Object.keys(needs)) {
    for (const result of ["failure", "cancelled", "skipped", undefined]) {
      assert.deepEqual(
        failedChecks({ ...needs, [name]: { ...needs[name], result } }),
        [name],
      );
    }
  }
});

test("the final gate distinguishes a failed check from a skipped dependent job", () => {
  const run = (needs) =>
    spawnSync(process.execPath, ["check-ci-results.mjs"], {
      cwd: new URL(".", import.meta.url),
      env: { ...process.env, CI_RESULTS: JSON.stringify(needs) },
      encoding: "utf8",
    });
  const needs = successfulFullRun();
  const pythonTests = select(
    ["plugins/codex-security/tests/test_workbench.py"],
    {
      modifiedOnly: true,
    },
  );
  const passed = run({
    ...resultsFor(pythonTests, ...optionalJobs),
    test: { result: "failure" },
    "windows-test": { result: "cancelled" },
    "container-validate": { result: "skipped" },
  });
  assert.equal(passed.status, 0, passed.stderr);
  assert.equal(passed.stdout.trim(), "All selected required CI checks passed.");

  needs["static-checks"].result = "failure";
  needs["container-validate"].result = "skipped";
  const failed = run(needs);
  assert.equal(failed.status, 1, failed.stderr);
  assert.match(
    failed.stderr,
    /^Required CI checks did not pass: static-checks \(failure\), container-validate \(skipped\)$/m,
  );
});

test("documentation requires static checks and explicit selection, without skipped source failures", () => {
  const selection = select(["README.md"]);
  const needs = resultsFor(selection);
  assert.deepEqual(failedChecks(needs), []);
  assert.deepEqual(
    failedChecks({ ...needs, "static-checks": { result: "failure" } }),
    ["static-checks"],
  );
  for (const payload of [
    undefined,
    "",
    "invalid",
    "null",
    "{}",
    '{"static-checks":false}',
  ]) {
    needs["classify-changes"].outputs.required = payload;
    assert.deepEqual(failedChecks(needs), ["required classification"]);
  }
  for (const name of optionalJobs) {
    for (const invalid of [undefined, "false"]) {
      const required = { ...selection.required, [name]: invalid };
      assert.deepEqual(failedChecks(resultsFor({ required }, name)), [
        `${name} classification`,
      ]);
    }
  }
});

test("only an authenticated, successful classifier can propagate a source result", () => {
  const classification = {
    result: "success",
    outputs: { "source-run": "123" },
  };
  assert.deepEqual(failedChecks({ "classify-changes": classification }), []);
  for (const result of ["failure", "cancelled", "skipped"]) {
    assert.deepEqual(
      failedChecks({ "classify-changes": { ...classification, result } }),
      ["classify-changes"],
    );
  }
});

test("audits changed dependency inputs and checks every inventory on full event runs", () => {
  const pr = { event: "pull_request" };
  const mcp = "plugins/codex-security/mcp-app/pnpm-lock.yaml";
  const evals = "evals/triage-finding/pnpm-lock.yaml";
  assert.equal(selectLockfileAudits([mcp], pr), "mcp");
  assert.equal(selectLockfileAudits([evals], pr), "evals");
  assert.equal(selectLockfileAudits([mcp, evals], pr), "mcp evals");
  for (const input of [
    "sdk/typescript/pnpm-lock.yaml",
    "sdk/typescript/scripts/build-embedding-tokenizer.mjs",
    "sdk/typescript/src/server/embedding-tokenizer.ts",
  ])
    assert.equal(selectLockfileAudits([input], pr), "tokenizer");
  assert.equal(selectLockfileAudits(["README.md"], pr), "");
  for (const event of ["schedule", "workflow_dispatch", "push"])
    assert.equal(selectLockfileAudits([], { event }), "mcp evals tokenizer");
  assert.equal(
    selectLockfileAudits([], { ...pr, baseChanged: true }),
    "mcp evals tokenizer",
  );
  assert.equal(
    selectLockfileAudits(
      [".github/actions/audit-pnpm-lockfiles/action.yml"],
      pr,
    ),
    "mcp evals tokenizer",
  );
});
