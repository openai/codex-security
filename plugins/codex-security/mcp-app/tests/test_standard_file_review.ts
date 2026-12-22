import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import fs, { existsSync } from "node:fs";
import {
  mkdir,
  readFile,
  readdir,
  rename,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { basename, join } from "node:path";
import { test, type TestContext } from "node:test";
import { importPluginSource, syncBuiltinMocks } from "./import-module.ts";
import { finding, workerDraft } from "./scan-draft-fixture.ts";
import { readJson, writeJson } from "./support/json.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";

const { reviewFileDigests } = await importPluginSource(
  "src/workbench/standard-file-review.ts",
);
const { completionScan } = await importPluginSource(
  "src/workbench/completion-binding.ts",
);
const { scanWriteCommand } = await importPluginSource(
  "src/workbench/scan-draft.ts",
);

async function setup(t: TestContext, gitRepo = true, subdirectory = false) {
  const f = await createWorkbenchFixture(t);
  const git = (...args: string[]) =>
    execFileSync("git", args, { cwd: f.targetPath });
  if (gitRepo) {
    git("init", "-q");
    git("config", "core.autocrlf", "false");
  }
  const target = subdirectory ? join(f.targetPath, "component") : f.targetPath;
  const src = join(target, "src");
  await mkdir(src, { recursive: true });
  function commit() {
    git("add", ".");
    git(
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=test@example.invalid",
      "commit",
      "--no-gpg-sign",
      "-qm",
      "Review inputs",
    );
  }
  async function register(...excludePaths: string[]) {
    if (gitRepo) commit();
    await mkdir(f.scanRoot, { mode: 0o700 });
    const { scanId } = await f.command("register-cli-scan", {
      repository: target,
      scanDir: f.scanRoot,
      recipeJson: JSON.stringify({
        repository: target,
        mode: "standard",
        config: {},
        target: { kind: "paths", paths: ["src"] },
        excludePaths,
      }),
    });
    const db = f.openDatabase();
    const scan = completionScan(db, scanId);
    return (paths: unknown) => reviewFileDigests(db, scan, paths);
  }
  return { ...f, src, target, git, commit, register };
}

test("a Standard receipt requires a canonical in-scope path and the registered Git blob", async (t) => {
  const f = await setup(t);
  const selected = "src/selected.bin";
  const source = join(f.target, selected);
  const bytes = Buffer.from("original\0bytes");
  await writeFile(source, bytes);
  await writeFile(join(f.target, ".gitignore"), "ignored.bin\n");
  await writeFile(join(f.src, "ignored.bin"), bytes);
  await mkdir(join(f.src, "selected"));
  await writeFile(join(f.src, "selected/tracked.bin"), bytes);
  const review = await f.register("src/selected");
  assert.deepEqual(await review([]), new Map());
  for (const malformed of [
    null,
    false,
    0,
    {},
    "",
    selected,
    { [selected]: true },
    [1],
  ])
    await assert.rejects(review(malformed));
  assert.deepEqual(
    await review([selected]),
    new Map([[selected, hash("sha256", bytes)]]),
  );
  for (const invalid of [
    "fixture.py",
    "src/ignored.bin",
    "src/selected/tracked.bin",
    "src/missing",
    "src",
    "src/../src/selected.bin",
    "./src/selected.bin",
  ])
    await assert.rejects(review([selected, invalid]));
  await assert.rejects(
    review(["src/first-missing", "src/second-missing"]),
    /first-missing/,
  );
  await writeFile(source, "replaced\0bytes");
  await assert.rejects(review([selected]), /registered Git blob/);
  if (process.platform !== "win32") {
    const outside = join(f.target, "..", "outside");
    await writeFile(outside, bytes);
    await unlink(source);
    await symlink(outside, source);
    await assert.rejects(review([selected]));
  }
});

test("a Git review rejects a batch when an earlier file changes during a later read", async (t) => {
  const f = await setup(t);
  const first = join(f.src, "first.py");
  f.git("config", "core.autocrlf", "true");
  await writeFile(first, "original\r\n");
  await writeFile(join(f.src, "later.py"), "later");
  const review = await f.register();
  const open = fs.openSync;
  t.mock.method(fs, "openSync", (...args: Parameters<typeof open>) => {
    if (basename(String(args[0])) === "later.py")
      fs.writeFileSync(first, "modified\r\n");
    return open(...args);
  });
  syncBuiltinMocks(t);
  await assert.rejects(
    review(["src/first.py", "src/later.py"]),
    /first\.py.*changed/,
  );
});

for (const git of [true, false])
  test(`${git ? "Git" : "directory"} exclusions follow filesystem aliases only`, async (t) => {
    const f = await setup(t, git);
    await mkdir(join(f.src, "Private"));
    await writeFile(join(f.src, "Private/main.py"), "pass");
    const lower = join(f.src, "private");
    const alias = existsSync(lower);
    if (!alias) {
      await mkdir(lower);
      await writeFile(join(lower, "main.py"), "other");
    }
    const review = await f.register("src/private");
    const path = "src/Private/main.py";
    if (alias)
      await assert.rejects(review([path]), /outside the registered scope/);
    else
      assert.deepEqual(
        await review([path]),
        new Map([[path, hash("sha256", "pass")]]),
      );
  });

test("directory receipts come from the same verified snapshot and respect metadata and exclusions", async (t) => {
  const f = await setup(t, false);
  if (process.platform !== "win32")
    await writeFile(join(f.target, "notes\\old.txt"), "notes");
  for (const name of ["a", "b", "c"]) await writeFile(join(f.src, name), name);
  await mkdir(join(f.src, ".svn"));
  await writeFile(join(f.src, ".svn/entries"), "a");
  const review = await f.register("src/c");
  assert.deepEqual(
    await review(["src/a"]),
    new Map([["src/a", hash("sha256", "a")]]),
  );
  await assert.rejects(
    review(["src/a", "src/c"]),
    /outside the registered scope/,
  );
  await assert.rejects(review(["src/.svn/entries"]));
  await rename(join(f.src, "b"), join(f.src, "d"));
  // Even a previously reviewed file must still belong to the same snapshot.
  await assert.rejects(review(["src/a"]), /registered directory snapshot/);
  await assert.rejects(review(["src/d"]), /registered directory snapshot/);
});

test("a subdirectory target selects exact filenames from its own tree", async (t) => {
  const f = await setup(t, true, true);
  await writeFile(join(f.src, "Foo"), "first");
  const alias = existsSync(join(f.src, "fOO"));
  if (!alias) await writeFile(join(f.src, "fOO"), "second");
  await mkdir(join(f.targetPath, "src"));
  await writeFile(join(f.targetPath, "src/Foo"), "outer");
  const review = await f.register();
  const expected = new Map([["src/Foo", hash("sha256", "first")]]);
  if (alias) await assert.rejects(review(["src/fOO"]), /registered Git tree/);
  else expected.set("src/fOO", hash("sha256", "second"));
  assert.deepEqual(await review([...expected.keys()]), expected);
});

for (const conversion of ["autocrlf", "text", "text=auto", "-text"])
  test(`CRLF receipts respect Git conversion policy (${conversion})`, async (t) => {
    const f = await setup(t, true, true);
    const source = join(f.src, "main.py");
    // Split a CRLF across the 64 KiB streaming read boundary.
    const line = conversion === "text" ? "x".repeat(65535) : "pass";
    await writeFile(source, line + "\n");
    if (conversion === "autocrlf") f.git("config", "core.autocrlf", "true");
    else
      await writeFile(
        join(f.target, ".gitattributes"),
        `*.py ${conversion} eol=crlf\n`,
      );
    const review = await f.register();
    await unlink(source);
    f.git("checkout", "--", "component/src/main.py");
    if (conversion === "-text") {
      await writeFile(source, line + "\r\n");
      await assert.rejects(review(["src/main.py"]), /registered Git blob/);
    } else {
      assert.equal(await readFile(source, "utf8"), line + "\r\n");
      assert.deepEqual(
        await review(["src/main.py"]),
        new Map([["src/main.py", hash("sha256", line + "\r\n")]]),
      );
    }
  });

for (const driver of ["clean", "process"])
  test(`receipt checks never execute Git ${driver} filters`, async (t) => {
    const f = await setup(t);
    const source = join(f.src, "main.py");
    await writeFile(source, "pass\n");
    const review = await f.register();
    await writeFile(
      join(f.target, ".gitattributes"),
      "*.py text filter=fixture=value\n",
    );
    f.git(
      "config",
      `filter.fixture=value.${driver}`,
      "echo ran > filter-ran && echo pass",
    );
    f.git("config", "filter.fixture=value.required", "true");
    await writeFile(source, "pass\r\n");
    assert.deepEqual(
      await review(["src/main.py"]),
      new Map([["src/main.py", hash("sha256", "pass\r\n")]]),
    );
    await writeFile(source, "changed\n");
    await assert.rejects(review(["src/main.py"]), /registered Git blob/);
    assert.equal(existsSync(join(f.target, "filter-ran")), false);
  });

const reviewed = "-reviewed.py";
const deferred = [
  {
    id: "unread",
    reason: "Review time expired.",
    paths: ["fixture.py", "pending.py"],
  },
];

async function draftFixture(
  t: TestContext,
  mode: "model" | "partial" | "finding",
) {
  const f = await setup(t);
  for (const name of [reviewed, "pending.py"])
    await writeFile(join(f.target, name), "pass");
  f.commit();
  const { scanDir, scanId } = await f.registerStandard("review", {
    kind: "repository",
    paths: [],
  });
  const findings = mode === "finding" ? [finding("test", "fixture.py")] : [];
  const reviewState = {
    ...workerDraft([]).reviewState,
    deferred: mode === "partial" ? deferred : [],
  };
  const paths = {
    scanId,
    draftPath: join(scanDir, "drafts/abc.json"),
    checkpointPath: join(scanDir, "drafts/def.checkpoint.json"),
  };
  const scan = {
    mode: "repository",
    target: { kind: "git_revision" },
    scope: { includePaths: ["."], excludePaths: [] },
    threatModel:
      mode === "model"
        ? {
            format: "markdown",
            content: "# Service boundaries\n\nReview the repository.\n",
            scope: { includePaths: ["."] },
            origin: "generated",
          }
        : undefined,
  };
  await mkdir(join(scanDir, "drafts"), { recursive: true });
  async function submit(reviewedFiles?: unknown, complete = false) {
    await writeJson(paths.draftPath, {
      manifest: { scan: { ...scan, complete } },
      findings: { findings },
      reviewState,
    });
    await writeJson(paths.checkpointPath, {
      scanId,
      complete,
      findings,
      reviewState: { ...reviewState, reviewedFiles },
    });
    return scanWriteCommand(f.state, "write-scan-draft", paths);
  }
  async function checkpoint() {
    const head = await readJson(scanDir, "checkpoint-head.json");
    return readJson(scanDir, "checkpoints", head.checkpoint);
  }
  async function progress(progressOnly = false) {
    return (
      await f.command("get-scan", {
        scanId,
        ...(progressOnly ? { progressOnly } : {}),
      })
    ).scan.progress;
  }
  const receipts = () =>
    f
      .openDatabase()
      .prepare(
        "SELECT relative_path,content_sha256,closed_at FROM standard_reviewed_files WHERE scan_id=?",
      )
      .all(scanId);
  return {
    ...f,
    scanDir,
    scanId,
    submit,
    receipts,
    checkpoint,
    progress,
    findings,
  };
}

test("only a verified file advances a threat-model-only checkpoint", async (t) => {
  const f = await draftFixture(t, "model");
  await f.submit();
  assert.equal((await f.progress()).phase, "threat_model");
  await f.submit(["missing.py"]);
  assert.equal((await f.progress()).phase, "threat_model");
  const db = f.openDatabase();
  db.exec(`CREATE TRIGGER reject_review BEFORE INSERT ON standard_reviewed_files
    BEGIN SELECT RAISE(ABORT,'fixture could not write receipt'); END`);
  const result = await f.submit([reviewed]);
  assert.match(result.warnings[0], /fixture could not write receipt/);
  assert.equal((await f.progress()).phase, "threat_model");
  db.exec("DROP TRIGGER reject_review");
  await f.submit([reviewed]);
  const progress = await f.progress(true);
  assert.equal(progress.phase, "discovery");
  assert.equal(progress.coverage.filesReviewed, 1);
});

for (const prepare of [false, true])
  test(`Standard file receipts survive partial completion (${prepare ? "prepared" : "direct"})`, async (t) => {
    const f = await draftFixture(t, "partial");
    const { scanId } = f;
    const before = (await f.progress()).coverage;
    assert.equal(Object.hasOwn(before, "filesReviewed"), false);
    assert.deepEqual(await f.submit([reviewed]), {
      scanId,
      status: "draft_written",
    });
    const coverage = { ...before, filesReviewed: 1 };
    const history = (await f.command("list-scans", {})).scans[0];
    for (const progress of [
      await f.progress(),
      await f.progress(true),
      history.progress,
    ])
      assert.deepEqual(progress.coverage, coverage);
    const original = f.receipts();
    assert.equal(original.length, 1);
    assert.equal(original[0].relative_path, reviewed);
    assert.equal(original[0].content_sha256, hash("sha256", "pass"));
    assert.ok(original[0].closed_at);
    await f.submit([reviewed, reviewed]);
    assert.deepEqual(f.receipts(), original);
    for (const invalid of [
      ["pending.py", "absent.py"],
      { "pending.py": false },
    ]) {
      const result = await f.submit(invalid);
      assert.match(
        result.warnings[0],
        /Skipped this batch of file review receipts/,
      );
      assert.deepEqual(f.receipts(), original);
    }
    await f.submit(undefined, true);
    if (prepare) {
      const prepared = (await f.command("prepare-scan-completion", { scanId }))
        .scan.progress;
      assert.equal(prepared.status, "running");
      assert.deepEqual(prepared.coverage, coverage);
    }
    const result = (await f.command("complete-scan", { scanId })).scan.progress;
    assert.equal(result.status, "complete");
    assert.deepEqual(result.coverage, coverage);
    const accepted = await f.checkpoint();
    assert.deepEqual(accepted.reviewState.deferred, deferred);
    assert.equal(Object.hasOwn(accepted.reviewState, "reviewedFiles"), false);
  });

for (const failure of ["changed file", "database write"])
  test(`a rejected file batch preserves findings after cancellation (${failure})`, async (t) => {
    const f = await draftFixture(t, "finding");
    const changed = failure === "changed file";
    if (changed) await writeFile(join(f.target, "fixture.py"), "changed");
    else
      f.openDatabase()
        .exec(`CREATE TRIGGER reject_second_review BEFORE INSERT ON standard_reviewed_files
      WHEN EXISTS (SELECT 1 FROM standard_reviewed_files WHERE scan_id = NEW.scan_id)
      BEGIN SELECT RAISE(ABORT,'fixture could not write receipt'); END`);
    const result = await f.submit(["fixture.py", reviewed]);
    assert.equal(result.status, "draft_written");
    assert.match(
      result.warnings[0],
      changed
        ? /registered Git blob: fixture\.py/
        : /fixture could not write receipt/,
    );
    await f.command("cancel-scan", { scanId: f.scanId });
    assert.deepEqual(f.receipts(), []);
    const checkpoints = join(f.scanDir, "checkpoints");
    for (const name of await readdir(checkpoints))
      assert.equal(
        (await readJson(checkpoints, name)).reviewState.reviewedFiles,
        undefined,
      );
    assert.equal(
      Object.hasOwn((await f.progress()).coverage, "filesReviewed"),
      false,
    );
    for (const doc of [
      await f.checkpoint(),
      await readJson(f.scanDir, "findings.json"),
    ])
      assert.equal(doc.findings[0].title, f.findings[0].title);
  });
