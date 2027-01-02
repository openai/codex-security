#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import {
  installSastBench,
  parseArgs,
  verifyInstallation,
} from "./install-sastbench.mts";

test("missing installation target cannot swallow a dry run", () => {
  assert.throws(() => parseArgs(["--target", "--dry-run"]), {
    code: "ERR_PARSE_ARGS_INVALID_OPTION_VALUE",
  });
});

test("installation verifies the pinned pristine SastBench v0.1 checkout and dataset", () => {
  const valid = {
    origin: "https://github.com/RivalSecurity/sastbench.git",
    head: "b8d95b7720491b21d039b7504999577ba7ebb12b",
    clean: true,
    datasetSha256:
      "57c765633bdefc2130d3725dd9648bc49b85456e4dd733c55f49d44d883c9487",
    caseCount: 2737,
    labelCounts: { true_positive: 299, false_positive: 2438 },
  };
  verifyInstallation(valid);
  for (const [change, reason] of [
    [{ origin: "https://example.invalid/other" }, /origin mismatch/],
    [{ head: "0".repeat(40) }, /commit mismatch/],
    [{ clean: false }, /local changes/],
    [{ datasetSha256: "0".repeat(64) }, /dataset SHA-256 mismatch/],
  ] as const)
    assert.throws(() => verifyInstallation({ ...valid, ...change }), reason);
});

function target(t: TestContext) {
  const root = fs.mkdtempSync(join(tmpdir(), "sastbench-install-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return join(root, "checkout");
}

test("a failed fetch rolls back its checkout and a retry reaches Git again", (t) => {
  const dir = target(t);
  const install = () =>
    execFileSync(
      process.execPath,
      [
        "--experimental-strip-types",
        join(import.meta.dirname, "install-sastbench.mts"),
        "--target",
        dir,
      ],
      {
        env: { ...process.env, GIT_ALLOW_PROTOCOL: "", LC_ALL: "C" },
        stdio: "pipe",
      },
    );
  for (let attempt = 0; attempt < 2; attempt++) {
    assert.throws(install, /transport .* not allowed/);
    assert.equal(fs.existsSync(dir), false);
  }
});

test("a competing installation and an existing directory both retain their contents", (t) => {
  const dir = target(t);
  const file = join(dir, "keep.txt");
  const exists = fs.existsSync;
  const race = t.mock.method(fs, "existsSync", (candidate: fs.PathLike) => {
    if (candidate === dir && !exists(dir)) {
      fs.mkdirSync(dir);
      fs.writeFileSync(file, "competing install");
      return false;
    }
    return exists(candidate);
  });
  assert.throws(() => installSastBench(dir), { code: "EEXIST" });
  race.mock.restore();
  assert.throws(() => installSastBench(dir), /not a Git checkout/);
  assert.equal(fs.readFileSync(file, "utf8"), "competing install");
});
