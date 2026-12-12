import { afterEach, expect, test } from "bun:test";
import { join } from "node:path";
import { git, initGitFixture } from "./git-fixture.js";
import { writeSource } from "./support/shell.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { namedStep, workflow } from "./support/workflow.js";
import { runWorkflowScript } from "./support/workflow-script.js";

const dirs = createTemporaryDirectoriesSync();
afterEach(dirs.cleanup);

const writer = workflow("wolfi-update").jobs["propose"]!;
const step = namedStep(
  writer.steps!,
  "Maintain one pull request per update type",
);
const branch = "automation/wolfi-tools";
const binaryJq =
  process.platform === "win32" ? 'jq() { command jq --binary "$@"; }' : "";

function fixture() {
  const origin = dirs.create("wolfi origin ");
  const runner = dirs.create("wolfi runner ");
  initGitFixture(origin, {
    ".github/PULL_REQUEST_TEMPLATE.md": "## Public disclosure review\n",
    "docker/wolfi/tools.json": "original\n",
    "docker/wolfi/builder.yaml": "base\n",
  });
  git(origin, "branch", "-M", "main");
  git(origin, "clone", "-q", "--depth=1", "--no-local", origin, runner);
  function propose(pulls: object[], candidate = "update") {
    git(runner, "fetch", "-q", "origin", "refs/heads/main");
    git(runner, "checkout", "-qf", "--detach", "FETCH_HEAD");
    const result = runWorkflowScript(
      join(runner, "docker/wolfi"),
      `${binaryJq}
      gh() {
        case "$1 $2" in
          "auth setup-git") ;;
          "pr list") printf '%s\\n' "$PULLS" ;;
          "pr create") cat >/dev/null; echo created ;;
          *) return 90 ;;
        esac
      }
      ${step.run}`,
      {
        GITHUB_WORKSPACE: runner.replaceAll("\\", "/"),
        KIND: "tools",
        FILES: "tools.json",
        CHANGES: "Review the tool digests.",
        CANDIDATE: JSON.stringify({ "tools.json": candidate + "\n" }),
        PULLS: JSON.stringify(pulls),
      },
      ["-e", "-o", "pipefail"],
    );
    expect(result.status, result.stderr).toBe(0);
    return result.stdout.includes("created");
  }
  const head = () => git(origin, "rev-parse", branch);
  const pull = () => ({
    isCrossRepository: false,
    number: 1,
    state: "OPEN",
    baseRefName: "main",
    headRefOid: head(),
  });
  return { origin, propose, head, pull };
}

test("keeps reviewed Wolfi tools until the pins or build inputs change", () => {
  const { origin, propose, head, pull } = fixture();
  expect(propose([])).toBe(true);
  const first = head();
  function advance(path: string) {
    writeSource(origin, path, "new\n");
    git(origin, "add", path);
    git(origin, "commit", "-qm", "main advanced");
    expect(propose([pull()])).toBe(false);
  }
  advance("README.md");
  expect(head()).toBe(first);
  advance("docker/wolfi/builder.yaml");
  expect(head()).not.toBe(first);
  expect(git(origin, "show", branch + ":docker/wolfi/builder.yaml")).toBe(
    "new",
  );
  expect(propose([pull()], "newer")).toBe(false);
  expect(git(origin, "show", branch + ":docker/wolfi/tools.json")).toBe(
    "newer",
  );
});

test("leaves retargeted and closed Wolfi proposals at the reviewed commit", () => {
  const { propose, head, pull } = fixture();
  propose([]);
  const first = head();
  for (const change of [
    { baseRefName: "release" },
    { state: "CLOSED" },
    { headRefOid: "a".repeat(40) },
  ]) {
    expect(propose([{ ...pull(), ...change }], "newer")).toBe(false);
    expect(head()).toBe(first);
  }
  expect(
    propose(
      [
        { ...pull(), state: "MERGED" },
        { ...pull(), isCrossRepository: true },
      ],
      "newer",
    ),
  ).toBe(true);
  expect(head()).not.toBe(first);
});

test("refuses extra files even when the previous commit keeps the bot identity and title", () => {
  const { origin, propose, head, pull } = fixture();
  propose([]);
  git(origin, "checkout", "-q", branch);
  const email = git(origin, "show", "-s", "--format=%ce");
  writeSource(origin, "notes.md", "pending review\n");
  git(origin, "add", "notes.md");
  git(origin, "-c", "user.email=" + email, "commit", "--amend", "--no-edit");
  git(origin, "checkout", "-q", "main");
  const first = head();
  expect(() => propose([pull()], "newer")).toThrow(
    "Refusing to replace manual edits",
  );
  expect(head()).toBe(first);
});
