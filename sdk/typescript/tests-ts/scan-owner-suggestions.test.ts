import { afterEach, expect, mock, test } from "bun:test";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { ScanResult } from "../src/result.js";
import { writeScanOwnerSuggestions } from "../src/scan-owner-suggestions.js";
import { fakeResult } from "./cli-fixtures.js";
import { git } from "./git-fixture.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { cleanup, temporaryDirectory } = createApiTestFixtures("scan-owners-");
afterEach(cleanup);

async function fixture() {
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
  const result = new ScanResult({
    ...fakeResult(["high"]),
    scanDir: await temporaryDirectory(),
  });
  const target = result.manifest.scan.target;
  target.kind = "git_revision";
  target.revision = revision;
  Object.assign(result.findings.findings[0]!, {
    findingId: "first",
    occurrenceId: "first-occurrence",
    locations: [{ path: "handler.ts", startLine: 1 }],
    title: "Handler",
    summary: "Handler issue.",
  });
  const writer = {
    restore: mock((name: string, bytes: Uint8Array) =>
      writeFile(join(result.scanDir, name), bytes),
    ),
  };
  const codex = {
    startThread: mock(() => {
      throw new Error("Unexpected model turn");
    }),
  };
  async function write() {
    const before = structuredClone(result.findings);
    const sealed = [
      join(result.scanDir, "scan-manifest.json"),
      join(result.scanDir, "findings.json"),
    ];
    await Promise.all(sealed.map((file) => writeFile(file, "Original bytes")));
    const path = await writeScanOwnerSuggestions(repository, result, writer, {
      codex,
    });
    expect(result.findings).toEqual(before);
    expect(codex.startThread).not.toHaveBeenCalled();
    expect(path).toBe(join(result.scanDir, "owner-suggestions.json"));
    expect(writer.restore.mock.calls.map(([name]) => name)).toEqual([
      "owner-suggestions.json",
    ]);
    for (const file of sealed)
      expect(await readFile(file, "utf8")).toBe("Original bytes");
    return JSON.parse(await readFile(path, "utf8"));
  }
  return { root, revision, target, result, writer, codex, write };
}

test("uses the diff head and service path to resolve colliding CODEOWNERS entries", async () => {
  const { root, revision, target, write } = await fixture();
  await writeFile(join(root, "handler.ts"), "export const root = 1;\n");
  await writeFile(
    join(root, "CODEOWNERS"),
    "/handler.ts root@example.test\n/service/handler.ts service@example.test\n",
  );
  git(root, "add", ".");
  git(root, "commit", "-qm", "Declare owners");
  target.kind = "git_diff";
  delete target.revision;
  target.baseRevision = revision;
  target.headRevision = git(root, "rev-parse", "HEAD");
  expect(await write()).toMatchObject({
    schemaVersion: 2,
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

test("finalizes each inline hint from committed history without inference", async () => {
  const { root, revision, target, result, write } = await fixture();
  git(root, "commit", "--allow-empty", "-qm", "Later revision");
  target.revision = git(root, "rev-parse", "HEAD");
  const hint = {
    email: "fixture@example.com",
    commit: revision,
    reason: "Maintains this source.",
  };
  const finding = result.findings.findings[0]!;
  result.findings.findings = [
    hint,
    undefined,
    "invalid",
    { ...hint, email: "unobserved@example.test" },
    { ...hint, commit: target.revision },
  ].map((ownerSuggestion, index) => ({
    ...finding,
    findingId: `finding-${index}`,
    occurrenceId: `occurrence-${index}`,
    ...(ownerSuggestion && { extensions: { ownerSuggestion } }),
  }));
  expect((await write()).results).toMatchObject([
    { status: "identified", owner: { email: hint.email } },
    { status: "abstained" },
    { status: "error" },
    { status: "error" },
    { status: "error" },
  ]);
});

test("uncommitted targets and a moved checkout permit neither inference nor writes", async () => {
  const { root, target, writer, codex, write } = await fixture();
  for (const kind of ["directory_snapshot", "git_worktree"] as const) {
    target.kind = kind;
    await expect(write()).rejects.toThrow("committed Git content");
  }
  target.kind = "git_revision";
  git(root, "commit", "--allow-empty", "-qm", "Moved checkout");
  await expect(write()).rejects.toThrow("checkout does not match");
  expect(codex.startThread).not.toHaveBeenCalled();
  expect(writer.restore).not.toHaveBeenCalled();
});
