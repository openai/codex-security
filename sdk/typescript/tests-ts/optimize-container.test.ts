import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { test } from "bun:test";
import {
  parseProbe,
  checkIdentity,
  checkShutdown,
  compare,
  differences,
  remove,
  smallerPair,
  withCleanup,
} from "../bin/optimize-container/scripts/compare.mjs";

test("semantic changes, missing checks and failed references cannot pass", () => {
  const keys = ["locale", "published"];
  assert.deepEqual(
    differences(
      { locale: "Dokument", published: true },
      { locale: "Document" },
      keys,
    ),
    keys,
  );
  assert.deepEqual(
    differences(null, { locale: "", published: false }, keys),
    keys,
  );
  assert.throws(() => differences(null, { other: true }, keys));
  assert.throws(() => compare({ checks: [] }), /check names/);
  assert.throws(
    () =>
      compare({ checks: keys, candidates: [{}], state: ["/data,source=/"] }),
    /volume path/,
  );
  assert.throws(
    () => compare({ checks: keys, candidates: [{}], source: "demo:latest" }),
    /image ID/,
  );
});

test("rejects ignored options, duplicate state and excessive volume creation", () => {
  const plan = { checks: ["ok"], candidates: [{}] };
  assert.throws(() => compare({ ...plan, privileged: true }), /Unrecognized/);
  for (const key of ["args", "env", "state"]) {
    assert.throws(
      () =>
        compare({ ...plan, candidates: [{ app: "a", dev: "d", [key]: [] }] }),
      /only app and dev/,
    );
  }
  for (const state of [
    ["/a", "/a"],
    Array.from({ length: 33 }, (_, i) => `/v${i}`),
  ]) {
    assert.throws(() => compare({ ...plan, state }), /volume path/);
  }
});

test("rank passing pairs by app size and then dev size, keeping exact ties stable", () => {
  const small = { bytes: 700, devBytes: 800 };
  const big = { bytes: 700, devBytes: 1800 };
  assert.ok(smallerPair(big, null));
  assert.ok(smallerPair(small, big));
  assert.ok(!smallerPair(big, small));
  assert.ok(!smallerPair(small, small));
  assert.ok(smallerPair({ ...big, bytes: 699 }, small));
});

test("cleanup failures identify the operation and generated resources", async () => {
  const unavailable = () => {
    throw new Error("unavailable");
  };
  await assert.rejects(
    () =>
      withCleanup(
        () => remove("container", ["example"], unavailable),
        () => remove("volume", ["one", "two"], unavailable),
      ),
    /Docker rm -fv example failed: unavailable\nDocker volume rm one two failed: unavailable/,
  );
});

test("rejects crashes, forced shutdown and OOM kills", () => {
  checkShutdown("exited 0 false");
  checkShutdown("exited 143 false");
  for (const status of [
    "exited 1 false",
    "exited 137 false",
    "exited 0 true",
    "running 0 false",
  ]) {
    assert.throws(() => checkShutdown(status), /stop cleanly/);
  }
});

test("the dev shell and service must keep all four non-root UIDs and GIDs", () => {
  const uids = Array(4).fill("70");
  const gids = Array(4).fill("80");
  const identity = checkIdentity({ uids, gids }, { uid: "70" }, "Dev shell");
  assert.deepEqual(identity, { uid: "70", gid: "80" });
  checkIdentity({ uids, gids }, identity, "Runtime");
  for (const ids of [[], ["70"], ["70", "0", "70", "70"], Array(4).fill("1")])
    assert.throws(
      () => checkIdentity({ uids: ids, gids }, identity, "Runtime"),
      /UID mismatch/,
    );
  for (const ids of [[], ["80", "80", "0", "80"], Array(4).fill("0")])
    assert.throws(
      () => checkIdentity({ uids, gids: ids }, { uid: "70" }, "Dev shell"),
      /GID/,
    );
  assert.throws(
    () => checkIdentity({ uids, gids: uids }, identity, "Runtime"),
    /GID/,
  );
});

const entry = fileURLToPath(
  new URL("../bin/codex-security.mjs", import.meta.url),
);
function cli(...args: string[]) {
  return spawnSync("node", [entry, "optimize-container", ...args], {
    encoding: "utf8",
  });
}

test("optimize-container accepts one action without an experimental flag", () => {
  const help = cli("--help");
  assert.equal(help.status, 0);
  assert.match(help.stdout, /optimize-container/);
  assert.doesNotMatch(help.stdout, /--experimental/);
  for (const args of [
    [],
    ["--experimental", "--skill"],
    ["--demo", "--plan", "missing"],
    ["--plan"],
    ["--plan", "--help"],
  ]) {
    const result = cli(...args);
    assert.equal(result.status, 2);
    assert.equal(result.stderr, help.stdout);
    assert.equal(result.stdout, "");
  }
  const skill = cli("--skill");
  assert.equal(skill.status, 0);
  assert.match(skill.stdout, /optimize-container --plan/);
});

test.skipIf(process.env["CODEX_SECURITY_DOCKER_TEST"] !== "1")(
  "replacement detects lost state and selects a smaller non-root pair",
  () => {
    const result = cli("--demo");
    assert.equal(result.status, 0, result.stderr);
    const { candidates, selected } = JSON.parse(result.stdout);
    assert.match(candidates[0].error, /USER/);
    assert.deepEqual(candidates[1].deployments[1].failed, ["phase"]);
    // The rewrite image handles its own volumes but cannot update original orders.
    assert.ok(candidates[2].error);
    assert.equal(candidates[2].deployments.length, 4);
    assert.deepEqual(selected, candidates[4]);
    assert.deepEqual(
      selected.deployments.map((run: { image: string }) => run.image),
      [selected.id, selected.id, candidates[0].id, selected.id],
    );
    assert.ok(selected.devShell && selected.savedBytes > 0);
  },
  180000,
);

test("validates every image before starting the reference", () => {
  const id = "sha256:" + "1".repeat(64);
  const pair = { app: id, dev: id };
  const plan = { source: id, probe: id, checks: ["ok"] };
  const comparePair = (candidate: unknown) => () =>
    compare({ ...plan, candidates: [pair, candidate] });
  for (const invalid of [{}, { app: id }, { ...pair, dev: "demo:latest" }])
    assert.throws(comparePair(invalid), /image ID/);
  const extra = ["checks", "env", "state"].map((key) => ({
    ...pair,
    [key]: [],
  }));
  for (const invalid of [null, [], ...extra])
    assert.throws(comparePair(invalid), /only app and dev/);
});

test("probe check names must be unique after decoding JSON escapes", () => {
  for (const raw of [
    '{"order":false,"order":true}',
    '{"order":false,"\\u006frder":true}',
  ]) {
    assert.throws(() => parseProbe(raw), /unique check names/);
  }
  const valid = { order: true, phase: 'value: "order": false' };
  assert.deepEqual(parseProbe(JSON.stringify(valid)), valid);
});
