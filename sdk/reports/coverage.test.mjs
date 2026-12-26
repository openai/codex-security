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
import { fileURLToPath } from "node:url";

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

  const run = () => {
    execFileSync(
      process.execPath,
      [
        fileURLToPath(new URL("coverage.mjs", import.meta.url)),
        "artifacts",
        "out",
      ],
      {
        cwd,
        env: { ...process.env, GITHUB_STEP_SUMMARY: join(cwd, "summary.md") },
      },
    );
    return readFileSync(join(cwd, "out/coverage.txt"), "utf8");
  };
  for (let i = 1; i <= 6; i++) {
    if (i === 6) assert.match(run(), /unavailable.*bun-Linux-6/);
    const shard = join(
      cwd,
      "artifacts",
      `bun-Linux-${i}`,
      "sdk/typescript/coverage",
    );
    mkdirSync(shard, { recursive: true });
    const measured = i === 6 ? "DA:1,1" : "DA:1,0\nDA:2,0";
    writeFileSync(
      join(shard, "lcov.info"),
      `SF:src/nested/example.ts\n${measured}\nend_of_record\n`,
    );
  }
  assert.match(run(), /1 of 2 .*50%/);
  assert.match(readFileSync(join(cwd, "summary.md"), "utf8"), /50%/);
  git("commit", "--allow-empty", "-qm", "no source changes");
  assert.match(run(), /No changed SDK source lines were measured/);
});
