import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

test("counts hits across Linux shards and omits scores without measurements", (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "sdk-diff-"));
  t.after(() => rmSync(cwd, { force: true, recursive: true }));
  const git = (...args) => execFileSync("git", args, { cwd });
  git("init", "-q");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.invalid");
  git("config", "commit.gpgSign", "false");
  git("commit", "--allow-empty", "-qm", "base");
  const dir = join(cwd, "sdk/typescript/src/nested");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "example.ts"), "first();\nsecond();\n// ignored\n");
  git("add", "sdk");
  git("commit", "-qm", "change");

  const summary = join(cwd, "summary.md");
  const run = () => {
    const script = join(import.meta.dirname, "coverage.mjs");
    execFileSync(process.execPath, [script, "artifacts", "out"], {
      cwd,
      env: { ...process.env, GITHUB_STEP_SUMMARY: summary },
    });
    return readFileSync(join(cwd, "out/coverage.txt"), "utf8");
  };
  const source = "SF:src/nested/example.ts";
  function shard(i, rows) {
    const dir = join(cwd, `artifacts/bun-Linux-${i}/sdk/typescript/coverage`);
    mkdirSync(dir, { recursive: true });
    const record = `${source}\n${rows}\nend_of_record\n`;
    writeFileSync(join(dir, "lcov.info"), record);
  }
  for (let i = 1; i < 6; i++) shard(i, "DA:1,0\nDA:2,0");
  assert.match(run(), /unavailable.*bun-Linux-6/);
  for (const incomplete of ["", `DA:1,1\n${source}\nDA:2,1`]) {
    shard(6, incomplete);
    assert.match(run(), /unavailable.*bun-Linux-6/);
  }
  shard(6, "DA:1,1");
  assert.match(run(), /1 of 2 .*50%/);
  assert.match(readFileSync(summary, "utf8"), /50%/);
  git("commit", "--allow-empty", "-qm", "no source changes");
  assert.match(run(), /No changed SDK source lines were measured/);
});
