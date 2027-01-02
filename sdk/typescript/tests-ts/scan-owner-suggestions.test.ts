import { afterEach, expect, mock, test } from "bun:test";
import { withProtectedExecutableRoots } from "../src/trusted-executable.js";
import { suggestOwnersFromScan } from "../src/suggest-owners.js";
import { mkdir, readFile, writeFile, symlink } from "node:fs/promises";
import { join } from "node:path";
import { ScanResult } from "../src/result.js";
import { writeScanOwnerSuggestions } from "../src/scan-owner-suggestions.js";
import { fakeResult } from "./cli-fixtures.js";
import { git } from "./git-fixture.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "scan-owners-");

async function fixture(mode: ScanResult["mode"]) {
  const root = await temporaryDirectory();
  const repository = join(root, "service");
  await mkdir(repository);
  await writeFile(
    join(repository, "handler.ts"),
    "export const service = 1;\n",
  );
  git(root, "init", "-q");
  git(root, "add", ".");
  git(root, "commit", "-qm", "Create service");
  const revision = git(root, "rev-parse", "HEAD");
  const scanDir = await temporaryDirectory();
  const result = new ScanResult({ ...fakeResult(["high"]), mode, scanDir });
  const target = result.manifest.scan.target;
  target.kind = "git_revision";
  target.revision = revision;
  Object.assign(result.findings.findings[0]!, {
    findingId: "first",
    occurrenceId: "first-occurrence",
    locations: [{ path: "./handler.ts", startLine: 1 }],
    title: "Handler",
    summary: "Handler issue.",
  });
  const restore = mock((name: string, bytes: Uint8Array) =>
    writeFile(join(scanDir, name), bytes),
  );
  const startThread = mock(() => {
    throw new Error("Unexpected model turn");
  });
  const options = {
    model: "recorded-model",
    reasoningEffort: "recorded-effort",
    environment: { ...process.env, CODEX_HOME: scanDir },
    codex: { startThread },
  };
  const write = (scan = result) =>
    writeScanOwnerSuggestions(repository, scan, { restore }, options);
  return { root, revision, result, restore, startThread, write };
}

test.skipIf(process.platform === "win32")(
  "owner lookup respects each concurrent campaign’s protected Git roots",
  async () => {
    const { root: repository } = await fixture("diff");
    const sibling = await temporaryDirectory();
    // The only candidate is an alias for the real Git. Its directory is
    // selectable by one caller but belongs to the other caller's campaign.
    const systemGit = Bun.which("git");
    if (!systemGit) throw new Error("This fixture needs Git.");
    await symlink(systemGit, join(sibling, "git"));
    const prepare = () =>
      suggestOwnersFromScan(repository, [], {
        environment: { ...process.env, PATH: sibling },
      });
    const revision = git(repository, "rev-parse", "HEAD");
    expect((await prepare()).revision).toBe(revision);
    await Promise.all([
      withProtectedExecutableRoots([repository, sibling], async () => {
        await expect(prepare()).rejects.toThrow("Git is required");
      }),
      withProtectedExecutableRoots([repository], async () => {
        expect((await prepare()).revision).toBe(revision);
      }),
    ]);
    expect((await prepare()).revision).toBe(revision);
  },
);

test("uses the diff head and service path to resolve colliding CODEOWNERS entries", async () => {
  const { root, revision, result, restore, startThread, write } =
    await fixture("diff");
  const { scanDir } = result;
  const { target } = result.manifest.scan;
  await writeFile(join(root, "handler.ts"), "export const root = 1;\n");
  await writeFile(
    join(root, "CODEOWNERS"),
    "/handler.ts root@example.test\n/service/handler.ts service@example.test\n",
  );
  git(root, "add", ".");
  git(root, "commit", "-qm", "Declare owners");
  target.kind = "git_diff";
  target.baseRevision = revision;
  target.headRevision = git(root, "rev-parse", "HEAD");
  // Finalization must leave sealed bytes intact and ignore ambient inference settings.
  const before = structuredClone(result.findings);
  const sealed = ["scan-manifest.json", "findings.json"];
  for (const file of sealed) await writeFile(join(scanDir, file), file);
  await writeFile(join(scanDir, "config.toml"), "invalid = [");
  const path = await write();
  expect(startThread).not.toHaveBeenCalled();
  expect(result.findings).toEqual(before);
  for (const file of sealed)
    expect(await readFile(join(scanDir, file), "utf8")).toBe(file);
  expect(restore.mock.calls.map(([name]) => name)).toEqual([
    "owner-suggestions.json",
  ]);
  expect(path).toBe(join(scanDir, "owner-suggestions.json"));
  expect(JSON.parse(await readFile(path, "utf8"))).toMatchObject({
    schemaVersion: 2,
    model: "recorded-model",
    reasoningEffort: "recorded-effort",
    revision: target.headRevision,
    results: [
      {
        findingId: "first",
        occurrenceId: "first-occurrence",
        status: "identified",
        owner: { kind: "person", email: "service@example.test" },
      },
    ],
  });
});

test("unfinished scans, worktree targets and moved revisions permit neither inference nor writes", async () => {
  const { root, revision, result, restore, startThread, write } =
    await fixture("repository");
  const { target } = result.manifest.scan;
  result.manifest.scan.status = "interrupted";
  await expect(write()).rejects.toThrow("committed Git content");
  result.manifest.scan.status = "completed";
  for (const kind of ["directory_snapshot", "git_worktree"] as const) {
    target.kind = kind;
    await expect(write()).rejects.toThrow("committed Git content");
  }
  target.kind = "git_diff";
  delete target.revision;
  target.headRevision = target.baseRevision = revision;
  const working = new ScanResult({ ...result, mode: "working_tree" });
  await expect(write(working)).rejects.toThrow("committed Git content");

  target.kind = "git_revision";
  target.revision = revision;
  delete target.headRevision;
  delete target.baseRevision;
  git(root, "commit", "--allow-empty", "-qm", "Moved checkout");
  await expect(write()).rejects.toThrow("checkout does not match");
  expect(startThread).not.toHaveBeenCalled();
  expect(restore).not.toHaveBeenCalled();
});
