import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "bun:test";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { buildImage } from "../bin/optimize-container/demo/run.mjs";
import { readPlan } from "../bin/optimize-container/run.mjs";
import {
  parseProbe,
  checkIdentity,
  checkShutdown,
  checkVolumes,
  compare,
  differences,
  remove,
  withCleanup,
  withDocker,
} from "../bin/optimize-container/scripts/compare.mjs";

const id = "sha256:" + "1".repeat(64);
const pair = { app: id, dev: id };
const plan = { source: id, probe: id, checks: ["ok"], candidates: [pair] };

function rejectPlan(overrides: object, reason: RegExp) {
  assert.throws(() => compare({ ...plan, ...overrides }), reason);
}

test("semantic changes, missing checks and failed references cannot pass", () => {
  const keys = ["published", "locale"];
  assert.deepEqual(
    differences(
      { locale: "Dokument", published: true },
      { locale: "Document" },
      ["published"],
      ["locale"],
    ),
    keys,
  );
  assert.deepEqual(
    differences(
      null,
      { locale: "", published: false },
      ["published"],
      ["locale"],
    ),
    keys,
  );
  for (const value of ["false", "HTTP 500", 1, null, false]) {
    assert.deepEqual(differences(null, { ok: value }, ["ok"]), ["ok"]);
  }
  const observed = { published: true, locale: "Dokument" };
  assert.deepEqual(
    differences(observed, observed, ["published"], ["locale"]),
    [],
  );
  assert.throws(() => differences(null, { other: true }, keys));
  rejectPlan({ checks: [] }, /check names/);
  rejectPlan({ observations: ["ok"] }, /check names/);
});

test("command status and stateful assertions must be explicit and unambiguous", () => {
  rejectPlan({ mode: "batch" }, /mode/);
  rejectPlan({ exitCode: 1 }, /exitCode/);
  for (const exitCode of [null, "0", -1, 1.5, 256])
    rejectPlan({ mode: "command", exitCode }, /exitCode/);
  for (const checks of [["ok"], ["stateRead"], ["stateWrite"]])
    rejectPlan({ checks, state: ["/data"] }, /stateRead and stateWrite/);
});

test("rejects ignored options, invalid paths and excessive volume creation", () => {
  rejectPlan({ privileged: true }, /Unrecognized/);
  rejectPlan({ coInstalled: "image" }, /coInstalled/);
  for (const state of [
    ["/data,source=/"],
    ["/a", "/a"],
    Array.from({ length: 33 }, (_, i) => `/v${i}`),
  ])
    rejectPlan({ state }, /volume path/);
});

test("declared volumes match the state paths that Docker mounts over", () => {
  const declared = (...paths: string[]) => ({
    Config: { Volumes: Object.fromEntries(paths.map((path) => [path, {}])) },
  });
  checkVolumes({ Config: {} }, []);
  // Docker cleans a declared path before looking for an existing mount.
  for (const path of ["/data", "/data/", "//data", "/srv/../data"])
    checkVolumes(declared(path), ["/data"]);
  for (const path of ["/cache/", "/data/cache", "/", "data"])
    assert.throws(
      () => checkVolumes(declared("/data", path), ["/data"]),
      /every declared VOLUME/,
    );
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

test("validation workloads cannot replace the targets or weaken state checks", () => {
  const checks = ["stateRead", "stateWrite"];
  const extra = { probe: id, checks };
  const reject = (workload: object, reason: RegExp) =>
    rejectPlan({ checks, state: ["/data"], validation: [workload] }, reason);
  rejectPlan({ validation: "x" }, /validation/);
  for (const fields of [
    { source: id },
    { state: [] },
    { candidates: [] },
    { mode: "command" },
  ])
    reject({ ...extra, ...fields }, /workload/);
  reject({ ...extra, checks: ["ok"] }, /stateRead and stateWrite/);
  reject({ probe: id }, /check names/);
  reject({ checks }, /image ID/);
  reject({ ...extra, exitCode: 1 }, /exitCode/);
});

test("proposals supply only candidate IDs to the reviewer's validation plan", async () => {
  await using dir = await scopedTemporaryDirectory("review-");
  const path = join(dir.path, "plan.json");
  const checks = { probe: id, checks: ["ok"] };
  const plan = {
    source: id,
    ...checks,
    validation: [{ ...checks, args: ["es"] }],
  };
  const proposal = "first proposal.json";
  const file = join(dir.path, proposal);
  const save = (value: unknown) => writeFile(path, JSON.stringify(value));
  await save({ ...plan, proposal });
  await writeFile(file, JSON.stringify([pair]));
  assert.deepEqual(readPlan(path), { ...plan, candidates: [pair] });

  const second = [{ ...pair, dev: "sha256:" + "3".repeat(64) }];
  if (process.platform !== "win32") {
    await using checkout = await scopedTemporaryDirectory("alias-");
    const alias = join(checkout.path, "plan.json");
    await symlink(path, alias);
    await writeFile(join(checkout.path, proposal), JSON.stringify(second));
    assert.deepEqual(readPlan(alias), { ...plan, candidates: [pair] });
  }
  await writeFile(join(dir.path, "second.json"), JSON.stringify(second));
  const configurations = [
    [0, 0],
    [null, 0],
  ];
  await save({
    services: [
      { ...plan, proposal },
      { ...plan, proposal: "second.json" },
    ],
    configurations,
  });
  assert.deepEqual(readPlan(path), {
    services: [
      { ...plan, candidates: [pair] },
      { ...plan, candidates: second },
    ],
    configurations,
  });
  for (const key of [
    "source",
    "probe",
    "checks",
    "validation",
    "coInstalled",
    "hosts",
    "transfer",
    "updateValidation",
    "selected",
  ]) {
    await writeFile(file, JSON.stringify([{ ...pair, [key]: [] }]));
    assert.throws(() => compare(readPlan(path)), /only app and dev/);
  }
  await writeFile(file, JSON.stringify({ ...plan, candidates: [pair] }));
  assert.throws(() => compare(readPlan(path)), /one to five/);
});

test("proposal plans require a reserved workload and an unambiguous local file", async () => {
  await using dir = await scopedTemporaryDirectory("proposal-");
  const path = join(dir.path, "plan.json");
  const plan = { proposal: "pair.json", validation: [{}] };
  const reject = async (fields: object, message: RegExp) => {
    await writeFile(path, JSON.stringify({ ...plan, ...fields }));
    assert.throws(() => readPlan(path), message);
  };
  for (const validation of [undefined, [], "x"])
    await reject({ validation }, /reserved validation/);
  await reject({ candidates: [] }, /either proposal or candidates/);
  for (const proposal of ["../pair.json", "C:\\pair.json", "C:pair.json", null])
    await reject({ proposal }, /filename/);
  await reject({}, /regular proposal/);
  if (process.platform !== "win32") {
    await symlink(path, join(dir.path, "link.json"));
    await reject({ proposal: "link.json" }, /regular proposal/);
  }
  await writeFile(join(dir.path, "pair.json"), "{");
  await reject({}, /proposal as JSON/);
  const result = cli("--plan", path);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /proposal as JSON/);
  assert.equal(result.stdout, "");
});

test("rebuild costs require a complete set of immutable IDs", () => {
  const updated = { ...pair, updatedApp: id };
  rejectPlan({ updatedSource: id }, /updatedApp/);
  rejectPlan({ candidates: [updated] }, /updatedSource/);
  rejectPlan({ updatedSource: id, candidates: [updated, pair] }, /updatedApp/);
  rejectPlan(
    { updatedSource: id, candidates: [{ ...pair, updatedApp: "latest" }] },
    /image ID/,
  );
});

test("measured releases require a reviewer workload with matching state guarantees", () => {
  const release = { probe: id, checks: ["version"] };
  const rebuild = {
    updatedSource: id,
    candidates: [{ ...pair, updatedApp: id }],
  };
  rejectPlan(rebuild, /updateValidation/);
  rejectPlan({ updateValidation: release }, /updatedSource/);
  for (const extra of [
    null,
    [],
    { source: id },
    { state: [] },
    { mode: "command" },
  ])
    rejectPlan({ ...rebuild, updateValidation: extra }, /workload/);
  rejectPlan(
    {
      ...rebuild,
      state: ["/data"],
      checks: ["stateRead", "stateWrite"],
      updateValidation: release,
    },
    /stateRead and stateWrite/,
  );
  rejectPlan(
    { ...rebuild, updateValidation: { ...release, probe: "latest" } },
    /image ID/,
  );
  rejectPlan({ transfer: "zip" }, /transfer/);
  rejectPlan({ hosts: { app: 1, server: 2 } }, /hosts/);
});

test("deployment configurations are validated before any service runs", () => {
  const input = { services: [plan, plan], configurations: [[0, null]] };
  for (const configurations of [
    [],
    [[0]],
    [[0, -1]],
    [[0, 1]],
    [["0", 0]],
    [[0, 0, 0]],
  ]) {
    assert.throws(() => compare({ ...input, configurations }), /configuration/);
  }
  const rejectService = (fields: object, reason: RegExp) =>
    assert.throws(
      () => compare({ ...input, services: [plan, { ...plan, ...fields }] }),
      reason,
    );
  rejectService({ coInstalled: [] }, /coInstalled/);
  rejectService({ hosts: { app: 1 } }, /hosts/);
  rejectService({ transfer: "gzip" }, /transfer/);
  rejectService(
    {
      updatedSource: id,
      candidates: [{ ...pair, updatedApp: id }],
      updateValidation: { probe: id, checks: ["release"] },
    },
    /all services/,
  );
  rejectService({ validation: [plan] }, /workload/);
  assert.throws(
    () => compare({ ...input, privileged: true }),
    /deployment option/,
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
    assert.deepEqual(candidates[1].deployments[1].failed, [
      "phase",
      "stateRead",
    ]);
    // The rewrite image handles its own volumes but cannot update original orders.
    assert.ok(candidates[2].error);
    assert.equal(candidates[2].deployments.length, 4);
    assert.deepEqual(candidates[2].deployments[3].failed, ["stateWrite"]);
    assert.equal(candidates[3].compatible, true);
    assert.equal(candidates[3].savedBytes, 0);
    assert.ok(candidates[3].savings.blockers.length);
    assert.deepEqual(selected, candidates[4]);
    assert.deepEqual(selected.reused, ["devDeployments"]);
    assert.deepEqual(selected.devDeployments, candidates[3].devDeployments);
    assert.deepEqual(
      selected.deployments.map((run: { image: string }) => run.image),
      [selected.id, selected.id, candidates[0].id, selected.id],
    );
    assert.ok(selected.devShell && selected.savedBytes > 0);
    assert.deepEqual(selected.savings.blockers, []);
    assert.ok(selected.savings.minimumSavedBytes > 0);
    assert.deepEqual(
      selected.devDeployments.map((run: { image: string }) => run.image),
      [selected.dev, selected.dev, candidates[0].id, selected.dev],
    );
  },
  180000,
);

test.skipIf(process.env["CODEX_SECURITY_DOCKER_TEST"] !== "1")(
  "command probes see both streams and artifacts, and a shell-only dev disqualifies the pair",
  async () => {
    await using temp = await scopedTemporaryDirectory("command-");
    const demo = await readFile(
      new URL("../bin/optimize-container/demo/Dockerfile", import.meta.url),
      "utf8",
    );
    await writeFile(
      join(temp.path, "Dockerfile"),
      `${demo.split("\n")[0]}
RUN mkdir /data && chown 1000:1000 /data
USER 1000:1000
FROM base AS app
CMD ["sh", "-c", "echo x >> /data/count && echo ok && echo detail >&2 && exit 7"]
FROM app AS source
COPY probe.sh /unused
FROM base AS probe
COPY --chmod=444 probe.sh /probe.sh
ENTRYPOINT ["sh", "/probe.sh"]
FROM base AS shell
CMD ["sh"]
`,
    );
    await writeFile(
      join(temp.path, "probe.sh"),
      String.raw`set -eu
input=$(cat)
[ "$input" = '{"stdout":"ok\n","stderr":"detail\n","exitCode":7}' ]
lines=$(wc -l < /run/optimizer-state/data/count)
if [ "$1" = fresh ]; then [ "$lines" = 1 ]; else [ "$lines" = 2 ]; fi
if touch /run/optimizer-state/data/probe; then exit 1; fi
echo '{"stateRead":true,"stateWrite":true}'
`,
    );
    const tags: string[] = [];
    const build = (target: string) => buildImage(tags, target, temp.path);
    await withDocker(undefined, () =>
      withCleanup(
        async () => {
          const source = await build("source");
          const app = await build("app");
          const probe = await build("probe");
          const shell = await build("shell");
          const plan = {
            mode: "command",
            exitCode: 7,
            source,
            probe,
            state: ["/data"],
            checks: ["stateRead", "stateWrite"],
            candidates: [
              { app, dev: shell },
              { app: source, dev: source },
            ],
          };
          const path = join(temp.path, "plan.json");
          await writeFile(path, JSON.stringify(plan));
          const result = cli("--plan", path);
          assert.equal(result.status, 1, result.stderr);
          const report = JSON.parse(result.stdout);
          assert.equal(report.source.error, undefined);
          const [broken, unchanged] = report.candidates;
          assert.ok(broken && unchanged);
          assert.equal(broken.devShell, true);
          assert.equal(broken.devDeployments[0].status, "exited 0 false");
          assert.equal(broken.compatible, false);
          assert.equal(unchanged.compatible, true);
          assert.equal(unchanged.savedBytes, 0);
          assert.equal(report.selected, null);

          // The command exits immediately when misconfigured as a service.
          // Preserve the application error even if attaching the observer fails.
          await writeFile(
            path,
            JSON.stringify({ ...plan, mode: "service", exitCode: undefined }),
          );
          const early = cli("--plan", path);
          assert.equal(early.status, 1, early.stderr);
          const [run] = JSON.parse(early.stdout).source.deployments;
          assert.equal(run.status, "exited 7 false");
          assert.match(run.startupLogs, /detail/);
        },
        () => remove("image", tags),
      ),
    );
  },
  180000,
);

test("validates every image before starting the reference", () => {
  rejectPlan({ source: "demo:latest" }, /image ID/);
  rejectPlan({ coInstalled: ["service:latest"] }, /image ID/);
  for (const invalid of [{}, { app: id }, { ...pair, dev: "demo:latest" }])
    rejectPlan({ candidates: [pair, invalid] }, /image ID/);
  const extra = ["args", "checks", "env", "state"].map((key) => ({
    ...pair,
    [key]: [],
  }));
  for (const invalid of [null, [], ...extra])
    rejectPlan({ candidates: [pair, invalid] }, /only app and dev/);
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

test.skipIf(process.env["CODEX_SECURITY_DOCKER_TEST"] !== "1")(
  "the release probe must pass when upgrading each app's own v1 data",
  async () => {
    await using temp = await scopedTemporaryDirectory("release-");
    const demo = await readFile(
      new URL("../bin/optimize-container/demo/Dockerfile", import.meta.url),
      "utf8",
    );
    await writeFile(
      join(temp.path, "Dockerfile"),
      `${demo.split("\n")[0]}
RUN mkdir /data && chown 1000:1000 /data
USER 1000:1000
FROM base AS source
CMD ["sh","-c","test $RELEASE = one && echo original >> /data/orders"]
FROM base AS app
CMD ["sh","-c","echo legacy >> /data/orders"]
FROM base AS updated
CMD ["sh","-c","test $RELEASE = two && echo current >> /data/orders"]
FROM base AS probe
COPY --chmod=444 probe.sh /probe.sh
ENV RELEASE=one
ENTRYPOINT ["sh","/probe.sh"]
FROM probe AS release-probe
ENV RELEASE=two
`,
    );
    await writeFile(
      join(temp.path, "probe.sh"),
      `set -eu
cat >/dev/null
file=/run/optimizer-state/data/orders
readable=true
if [ "$1" = replacement ]; then
  test "$(wc -l < "$file")" = 2
  if [ "$RELEASE" = two ] && [ "$(head -1 "$file")" = legacy ]; then readable=false; fi
fi
if [ "$RELEASE" = two ]; then test "$(tail -1 "$file")" = current; fi
printf '{"stateRead":%s,"stateWrite":true}\\n' "$readable"
`,
    );
    const tags: string[] = [];
    const build = (target: string) => buildImage(tags, target, temp.path);
    await withDocker(undefined, () =>
      withCleanup(
        async () => {
          const source = await build("source");
          const app = await build("app");
          const updated = await build("updated");
          const probe = await build("probe");
          const releaseProbe = await build("release-probe");
          const checks = ["stateRead", "stateWrite"];
          const report = await compare({
            mode: "command",
            source,
            probe,
            env: ["RELEASE=one"],
            state: ["/data"],
            checks,
            updatedSource: updated,
            updateValidation: {
              probe: releaseProbe,
              checks,
              env: ["RELEASE=two"],
            },
            candidates: [{ app, dev: app, updatedApp: updated }],
          });
          assert.equal(
            report.source.error,
            undefined,
            JSON.stringify(report.source),
          );
          assert.equal(report.source.updateValidation.verified, true);
          const [candidate] = report.candidates;
          const release = candidate.updateValidation;
          assert.equal(release.verified, false);
          assert.deepEqual(
            release.deployments.map((run: { image: string }) => run.image),
            [updated, updated, app, updated],
          );
          assert.deepEqual(release.deployments[3].failed, ["stateRead"]);
          assert.equal(report.selected, null);
        },
        () => remove("image", tags),
      ),
    );
  },
  180000,
);
