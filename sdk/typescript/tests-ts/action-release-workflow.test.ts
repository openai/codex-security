import { afterEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { git as fixtureGit } from "./git-fixture.js";
import { writeSource } from "./support/shell.js";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { releaseRunner } from "./support/release-runner.js";
import { argumentsFor, runWorkflowScript } from "./support/workflow-script.js";
import {
  bindValues,
  expression,
  namedStep,
  workflow,
} from "./support/workflow.js";

const flow = workflow("node-github-release");
const { jobs } = flow;

function step(job: string, name: string) {
  return namedStep(jobs[job]!.steps!, name);
}

const reuse = "Reuse an existing immutable Action distribution";
const stage = "Stage verified CLI runtime lock";
const publish = "Publish immutable Action tag and metadata";
const verify = "action-verify";
const tag = "action-v99.1.2";
const action = "github-action/";
const manifest = "action-release-manifest.json";
const sbom = "action-sbom.cdx.json";
const token = "fixture-token";
const project = "example/security-tool";
const assets = {
  [manifest]: "verified manifest\n",
  [sbom]: "verified SBOM\n",
};
const fake = readFileSync(
  new URL("./fixtures/gh-action-release.sh", import.meta.url),
  "utf8",
);
function path(value: string) {
  return value.replaceAll("\\", "/");
}

const directories = createTemporaryDirectoriesSync(true);
const version = "99.1.2";
const packageName = "@openai/codex-security";
const integrity = "sha512-synthetic-verified-integrity";

function runtimeLock(cliIntegrity = integrity) {
  return {
    lockfileVersion: 3,
    packages: {
      "": { dependencies: { [packageName]: version } },
      [`node_modules/${packageName}`]: { version, integrity: cliIntegrity },
    },
  };
}

afterEach(directories.cleanup);

function fixture(includeAction = true) {
  const directory = directories.create("action release workflow ");
  const repository = join(directory, "release-source");
  mkdirSync(repository);
  for (const name of ["release", "promote"]) {
    const script = `github-action/scripts/${name}.mjs`;
    writeSource(
      directory,
      `automation/${script}`,
      readFileSync(new URL(`../../../${script}`, import.meta.url)),
    );
  }
  const git = (...args: string[]) => fixtureGit(repository, ...args);
  const write = (file: string, value: string) =>
    writeSource(repository, file, value);
  const json = (file: string, data: unknown) =>
    write(file, JSON.stringify(data));
  const read = (file: string) => readFileSync(join(repository, file), "utf8");
  function commit(message: string) {
    git("add", "--all");
    git("commit", "-m", message);
    return git("rev-parse", "HEAD");
  }
  git("init");
  git("config", "core.autocrlf", "false");
  git("config", "commit.gpgsign", "false");
  json("sdk/typescript/package.json", { name: packageName, version });
  if (includeAction) {
    write("action.yml", "name: Synthetic Action");
    const initial = { name: "example-action", version: "99.1.1" };
    write(action + "src/index.ts", "reviewed entrypoint");
    write(action + "dist/index.cjs", "unpromoted checkout bytes");
    json(action + "package.json", initial);
    json(action + "package-lock.json", {
      ...initial,
      packages: { "": initial },
    });
    json(action + "runtime/package.json", {
      dependencies: { [packageName]: initial.version },
    });
  }
  const source = commit("CLI source");
  const outputs = { sha: source, version, integrity };
  const context = {
    github: { token, sha: "a".repeat(40) },
    steps: {
      release: { outputs },
      distribution: { outputs: { existing: "" } },
    },
    needs: {
      release: { outputs },
      "action-verify": {
        outputs: {
          "verified-attempt": "2",
          "runtime-lock-artifact": "41",
          "distribution-digest": "a".repeat(64),
        },
      },
      "action-rebuild": {
        outputs: { "distribution-artifact": "43" },
      },
    },
  };
  const execute = releaseRunner(directory, context, {
    GITHUB_REPOSITORY: project,
    GITHUB_RUN_ID: "123",
    GITHUB_RUN_ATTEMPT: "2",
  });
  function run(job: string, name: string, extra = {}, prefix = "") {
    return execute(
      flow,
      job,
      name,
      job === "release" ? { GITHUB_WORKSPACE: path(repository) } : extra,
      prefix,
    );
  }
  function runSuccessfully(...args: Parameters<typeof run>) {
    const result = run(...args);
    expect(result.status, result.stderr).toBe(0);
    return result.outputs;
  }
  function prepare() {
    const lock = JSON.stringify(runtimeLock());
    writeSource(directory, "action-runtime-lock/package-lock.json", lock);
    const bundles = ["dist/index.cjs", "dist/post.cjs"];
    for (const file of bundles) write(action + file, file);
    runSuccessfully("action-rebuild", stage);
    expect(read(action + "runtime/package-lock.json")).toBe(lock);
    expect(read(action + "src/index.ts")).toBe("reviewed entrypoint");
    for (const file of bundles) expect(read(action + file)).toBe(file);
  }
  function distribution(change?: () => void) {
    prepare();
    change?.();
    const sha = commit("Distribution");
    git("tag", tag, sha);
    git("checkout", "--detach", source);
    return sha;
  }
  return {
    directory,
    git,
    write,
    json,
    read,
    commit,
    source,
    outputs,
    context,
    prepare,
    distribution,
    runSuccessfully,
    run,
  };
}

test("verifies and independently rebuilds read-only, then promotes exact identified artifacts without installing in the writer", () => {
  const verification = jobs["action-verify"]!;
  const rebuild = jobs["action-rebuild"]!;
  const publication = jobs["action"]!;
  for (const job of [verification, rebuild, publication])
    expect(job["cache-mode"]).toBe("none");
  expect(verification.permissions).toEqual({ contents: "read" });
  expect(rebuild.permissions).toEqual({ contents: "read" });
  expect(publication.permissions).toEqual({ contents: "write" });
  expect(publication.needs).toContain("action-verify");
  expect(publication.needs).toContain("action-rebuild");
  const steps = publication.steps!;
  const promote = step("action", "Promote the latest Action release");
  expect(steps.indexOf(promote)).toBeGreaterThan(
    steps.indexOf(step("action", publish)),
  );
  expect(promote.if).toBeUndefined();
  expect(step("action", "Checkout verified CLI source").with).toMatchObject({
    ref: "${{ needs.release.outputs.sha }}",
    path: "release-source",
    "persist-credentials": false,
  });
  const artifacts = verification.steps!.filter((step) =>
    step.uses?.startsWith("actions/upload-artifact@"),
  );
  expect(artifacts).toHaveLength(1);
  expect(artifacts[0]?.with?.["path"]).toBe(
    "release-source/github-action/runtime/package-lock.json",
  );
  expect(verification.outputs?.["runtime-lock-artifact"]).toBe(
    `\${{ steps.${artifacts[0]!.id}.outputs.artifact-id }}`,
  );
  expect(
    step(
      "action-rebuild",
      "Check Action distribution before publication",
    ).run?.trim(),
  ).toBe("npm run check-dist");
  const distributions = rebuild.steps!.filter((step) =>
    step.uses?.startsWith("actions/upload-artifact@"),
  );
  expect(distributions).toHaveLength(1);
  const distribution = step(
    "action-rebuild",
    "Save independently rebuilt Action distribution",
  );
  expect(distributions[0]).toBe(distribution);
  expect(distribution.with).toMatchObject({ archive: false });
  expect(rebuild.outputs?.["distribution-artifact"]).toBe(
    `\${{ steps.${distribution.id}.outputs.artifact-id }}`,
  );
  const publicationCommands = publication
    .steps!.map((step) => step.run ?? "")
    .join("\n");
  expect(publicationCommands).not.toMatch(
    /(?:^|\n)\s*(?:sfw\s+)?npm\s|test:cli|scripts\/linux-smoke\.mjs/u,
  );
});

test("rejects empty, multiple or nonnumeric Action artifact identifiers before downloading", () => {
  const release = fixture();
  const { needs } = release.context;
  for (const [job, upstream, key] of [
    ["action-rebuild", "action-verify", "runtime-lock-artifact"],
    ["action", "action-rebuild", "distribution-artifact"],
  ] as const) {
    const steps = jobs[job]!.steps!;
    const download = steps.find((step) =>
      step.uses?.startsWith("actions/download-artifact@"),
    )!;
    const source = "${{ needs." + upstream + ".outputs." + key + " }}";
    const options = download.with!;
    expect(options["artifact-ids"]).toBe(source);
    expect(options["digest-mismatch"]).toBe("error");
    const guard = steps[steps.indexOf(download) - 1]!;
    expect(Object.values(guard.env!)).toContain(source);
    expect(guard.if).toBeUndefined();
    expect(guard["continue-on-error"]).toBeFalsy();
    for (const id of ["", "1,2", "invalid", "0", "12"]) {
      Object.assign(needs[upstream].outputs, { [key]: id });
      expect(release.run(job, guard.name!).status).toBe(id === "12" ? 0 : 1);
    }
    if (job === "action") {
      expect(options["skip-decompress"]).toBe(true);
      needs["action-verify"].outputs["distribution-digest"] = "";
      expect(release.run(job, guard.name!).status).toBe(1);
    } else
      expect(options["path"]).toBe("${{ runner.temp }}/action-runtime-lock");
  }
});

test.each([0, 42])(
  "gates runtime verification through Socket with an empty cache (exit %j)",
  (firewallExit) => {
    const install = step(verify, "Install Action and CLI dependencies");
    const validate = step(verify, "Validate the packaged Action");
    const upload = step(verify, "Save verified CLI runtime lock");
    const steps = jobs[verify]!.steps!;
    expect(steps.indexOf(install)).toBeLessThan(steps.indexOf(validate));
    expect(steps.indexOf(validate)).toBeLessThan(steps.indexOf(upload));
    for (const value of [install, validate, upload]) {
      expect(value["continue-on-error"]).toBeUndefined();
      expect(value.if).toBeUndefined();
    }

    const directory = directories.create("action runtime firewall ");
    const runner = join(directory, "runner");
    const existingCache = join(runner, "existing-cache");
    mkdirSync(existingCache, { recursive: true });
    writeFileSync(join(existingCache, "cached-package"), "cached bytes");
    const result = runWorkflowScript(
      directory,
      `npm() { printf 'npm %s\\n' "$*"; }
node() { printf 'node %s\\n' "$*"; }
sfw() {
  printf '%s\\0' "$@" > "$SFW_ARGUMENTS"
  local argument cache
  for argument in "$@"; do
    case "$argument" in --cache=*) cache="\${argument#--cache=}" ;; esac
  done
  [[ -d "$cache" && -z "$(ls -A "$cache")" ]] || return 91
  touch "$cache/downloaded-package"
  return "$FIREWALL_EXIT"
}
${install.run}
${validate.run}`,
      {
        RUNNER_TEMP: runner.replaceAll("\\", "/"),
        npm_config_cache: existingCache.replaceAll("\\", "/"),
        SFW_ARGUMENTS: path(directory) + "/arguments",
        FIREWALL_EXIT: String(firewallExit),
      },
    );
    expect(result.status, result.stderr).toBe(firewallExit);
    const args = argumentsFor(directory);
    expect(args.slice(0, 4)).toEqual(["npm", "ci", "--prefix", "runtime"]);
    expect(args).toContain("--registry=https://registry.npmjs.org/");
    expect(args).toContain("--ignore-scripts");
    expect(args).toContain("--include=optional");
    expect(readdirSync(runner)).toEqual(["existing-cache"]);
    const commands = result.stdout;
    if (firewallExit === 0) {
      expect(commands).toContain("npm run test:cli\n");
      expect(commands).toContain("node scripts/linux-smoke.mjs\n");
      expect(commands.trim().split("\n").at(-1)).toBe("npm run check-dist");
    } else {
      expect(commands).not.toContain("npm run");
      expect(commands).not.toContain("node ");
    }
  },
);

const jobsUsingDistribution = [verify, "action-rebuild", "action"];
test("all jobs reuse the tagged distribution before installation and rebuild preserves its bytes", () => {
  const release = fixture();
  // A historical release can encode equivalent JSON differently from today's writer.
  const distribution = release.distribution(() =>
    release.json(action + "package.json", { name: "example-action", version }),
  );
  for (const job of jobsUsingDistribution) {
    const steps = jobs[job]!.steps!;
    const install = steps.findIndex((s) => s.run?.includes("npm ci"));
    const check = step(job, reuse);
    if (install !== -1) {
      expect(steps.indexOf(check)).toBeLessThan(install);
      expect(steps[install]?.if).toBeUndefined();
    }
    expect(check["continue-on-error"]).toBeUndefined();
    expect(check.if).toBeUndefined();
    release.git("checkout", "--detach", release.source);
    const existing = release.runSuccessfully(job, reuse)["existing"]!;
    expect(existing).toBe("true");
    expect(release.git("rev-parse", "HEAD")).toBe(distribution);
    if (job === "action-rebuild")
      release.context.steps.distribution.outputs.existing = existing;
  }

  const original = release.read(action + "package.json");
  release.runSuccessfully("action-rebuild", stage);
  expect(release.read(action + "package.json")).toBe(original);
  const lock = release.read(action + "runtime/package-lock.json");
  writeSource(
    release.directory,
    "action-runtime-lock/package-lock.json",
    lock + "\n",
  );
  expect(release.run("action-rebuild", stage).status).not.toBe(0);
  expect(release.read(action + "runtime/package-lock.json")).toBe(lock);
});

const reviewed = "must preserve the reviewed release source";
const scripts = { prepare: "node changed.mjs" };
test.each([
  ["package.json", { name: "example-action", version, scripts }, reviewed],
  [
    "runtime/package.json",
    { dependencies: { [packageName]: version }, scripts },
    reviewed,
  ],
  [
    "runtime/package.json",
    { dependencies: { [packageName]: "99.1.3" } },
    "versions must agree",
  ],
  [
    "runtime/package-lock.json",
    runtimeLock("sha512-different"),
    "must install the verified npm release",
  ],
  ["src/index.ts", "changed", "outside release packaging"],
] as const)(
  "each job rejects unauthorized edits in %s (%j)",
  (file, content, error) => {
    const release = fixture();
    release.distribution(() => release.json(action + file, content));
    for (const job of jobsUsingDistribution) {
      release.git("checkout", "--detach", release.source);
      const result = release.run(job, reuse);
      expect(result.status, job).not.toBe(0);
      expect(result.stderr, job).toContain(error);
      expect(result.outputs, job).toEqual({});
    }
  },
);

test("rejects an Action distribution derived from a different CLI commit", () => {
  const release = fixture();
  release.git("commit", "--allow-empty", "-m", "Unrelated parent");
  release.distribution();
  const result = release.run("action", reuse);
  expect(result.status).not.toBe(0);
  expect(result.stderr).toContain("exact CLI source");
  expect(release.git("rev-parse", "HEAD")).toBe(release.source);
});

function publication() {
  const release = fixture();
  const store = join(release.directory, "origin");
  release.git("init", "--bare", store);
  release.git("remote", "add", "origin", path(store));
  const dir = join(store, tag);
  const read = (file: string) => readFileSync(join(dir, file), "utf8");
  writeFileSync(join(store, "writes"), "");
  return {
    ...release,
    dir,
    publish: (interrupt = "") =>
      release.run(
        "action",
        publish,
        { INTERRUPT: interrupt, RELEASE_STORE: path(store) },
        fake,
      ),
    state: () => ({
      latest: read("published").trim(),
      assets: Object.fromEntries(
        readdirSync(join(dir, "assets")).map((file) => [
          file,
          read("assets/" + file),
        ]),
      ),
    }),
    writes: () => readFileSync(join(store, "writes"), "utf8"),
  };
}

function prepareVerifiedArtifact(release: ReturnType<typeof fixture>) {
  release.prepare();
  const digest = (file: string) =>
    createHash("sha256")
      .update(release.read(action + file))
      .digest("hex");
  release.json(action + "build/release-manifest.json", {
    actionVersion: version,
    cliVersion: version,
    actionLockSha256: digest("package-lock.json"),
    runtimeLockSha256: digest("runtime/package-lock.json"),
    files: Object.fromEntries(
      ["dist/index.cjs", "dist/post.cjs"].map((file) => [
        file,
        {
          sha256: digest(file),
          bytes: Buffer.byteLength(release.read(action + file)),
        },
      ]),
    ),
  });
  release.write(action + "build/sbom.cdx.json", assets[sbom]);
  const verified = release.runSuccessfully(verify, "distribution-identity");
  const outputs = release.context.needs[verify].outputs;
  const bound = bindValues(jobs[verify]!.outputs, {
    steps: {
      "distribution-identity": { outputs: verified },
      "runtime-lock": { outputs: { "artifact-id": "41" } },
    },
  });
  expect(bound).toMatchObject({
    "distribution-digest": verified["digest"],
    "verified-attempt": "2",
    "runtime-lock-artifact": "41",
  });
  Object.assign(outputs, bound);
  const rebuilt = bindValues(jobs["action-rebuild"]!.outputs, {
    steps: { "rebuilt-distribution": { outputs: { "artifact-id": "43" } } },
  });
  expect(rebuilt["distribution-artifact"]).toBe("43");
  Object.assign(release.context.needs["action-rebuild"].outputs, rebuilt);

  // Place the rebuild's output where the writer will download it.
  const downloaded = join(release.directory, "action-rebuilt-distribution");
  mkdirSync(downloaded);
  release.runSuccessfully(
    "action-rebuild",
    "Package independently rebuilt Action distribution",
    {
      GITHUB_RUN_ATTEMPT: "3",
      RUNNER_TEMP: path(downloaded),
    },
  );
  release.git("reset", "--hard", release.source);
  release.git("clean", "-fdx");
}

test("promotes the verified Action and recovers a pushed tag with the same distribution and assets", () => {
  const release = publication();
  const distribution = release.context.steps.distribution.outputs;
  const check = () => {
    distribution.existing =
      release.runSuccessfully("action", reuse)["existing"] ?? "";
  };
  check();
  expect(distribution.existing).toBe("");
  prepareVerifiedArtifact(release);
  const metadata = () => {
    release.runSuccessfully("action", "Promote matching Action distribution", {
      GITHUB_RUN_ATTEMPT: "4",
    });
    expect(release.read(action + "dist/index.cjs")).toBe("dist/index.cjs");
    release.runSuccessfully("action", "Commit and verify release metadata");
    return release.git("rev-parse", "HEAD");
  };
  const commit = metadata();
  expect(release.git("rev-parse", "HEAD^")).toBe(release.source);
  const stopped = release.publish("create");
  expect(stopped.status, stopped.stderr).toBe(42);
  release.git("fetch", "origin", "tag", tag);
  expect(release.git("rev-parse", tag)).toBe(commit);
  release.git("checkout", "--detach", release.source);
  check();
  expect(distribution.existing).toBe("true");
  expect(metadata()).toBe(commit);
  const result = release.publish();
  expect(result.status, result.stderr).toBe(0);
  const published = release.state();
  expect(published.latest).toBe("false");
  expect(published.assets[sbom]).toBe(assets[sbom]);
  expect(JSON.parse(published.assets[manifest]!)).toMatchObject({
    status: "released",
    sourceCommit: release.source,
    actionCommit: commit,
    cliIntegrity: integrity,
  });
  const notes = readFileSync(join(release.dir, "notes"), "utf8");
  expect(notes).toContain(
    "https://github.com/example/security-tool/releases/tag/npm-v99.1.2",
  );
  expect(notes).toContain("uses: example/security-tool@" + commit);
  expect(release.publish().status).toBe(0);
  expect(release.writes()).toBe("create\ncreate\n");
}, 30_000);

function recovery() {
  const release = publication();
  release.context.steps.distribution.outputs.existing = "true";
  release.git("tag", tag);
  release.git("push", "origin", tag);
  release.write(action + "build/release-manifest.json", assets[manifest]);
  release.write(action + "build/sbom.cdx.json", assets[sbom]);
  mkdirSync(join(release.dir, "assets"), { recursive: true });
  return release;
}

test("resumes the draft after losing the response to each committed upload", () => {
  const release = recovery();
  for (const count of [1, 2]) {
    const result = release.publish("upload");
    expect(result.status, result.stderr).toBe(42);
    expect(readdirSync(join(release.dir, "assets"))).toHaveLength(count);
    expect(readdirSync(release.dir)).not.toContain("published");
  }
  const result = release.publish();
  expect(result.status, result.stderr).toBe(0);
  expect(release.state()).toEqual({ latest: "false", assets });
  expect(release.writes()).toBe("upload\nupload\nedit\n");
});

test("refuses publication if the remote Action tag changes after distribution verification", () => {
  const release = recovery();
  release.git("commit", "--allow-empty", "-m", "Unrelated distribution");
  release.git("tag", "-f", tag);
  release.git("push", "--force", "origin", tag);
  release.git("checkout", "--detach", release.source);
  const result = release.publish();
  expect(result.status).not.toBe(0);
  expect(result.stderr).toContain("remote Action tag no longer identifies");
  expect(release.writes()).toBe("");
});

test("rejects promoted bytes that differ from an existing tagged distribution", () => {
  const release = fixture();
  release.distribution();
  release.runSuccessfully("action", reuse);
  release.context.steps.distribution.outputs.existing = "true";
  release.write(action + "dist/index.cjs", "newly promoted independent bundle");
  const result = release.run("action", "Commit and verify release metadata");
  expect(result.status).not.toBe(0);
  expect(result.stderr).toContain(
    "distribution differs from its commit: github-action/dist/index.cjs",
  );
});

test("stops before completing a draft marked as a prerelease", () => {
  const release = recovery();
  writeFileSync(join(release.dir, "prerelease"), "");
  const result = release.publish();
  expect(result.status).not.toBe(0);
  expect(result.stderr).toContain("prerelease");
  expect(release.writes()).toBe("");
});

test.each([
  [true, manifest, "different", "metadata differs"],
  [false, sbom, "different", "metadata differs"],
  [false, sbom, "", "missing metadata"],
] as const)(
  "leaves conflicting metadata intact (draft=%j, %s=%j)",
  (draft, file, value, error) => {
    const release = recovery();
    if (!draft) writeFileSync(join(release.dir, "published"), "false");
    for (const [key, text] of Object.entries({ ...assets, [file]: value }))
      if (text) writeFileSync(join(release.dir, "assets", key), text);
    const result = release.publish();
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain(error);
    expect(release.writes()).toBe("");
  },
);

test("detects channels on the released commit during historical recovery", () => {
  const release = fixture(false);
  function detect(sha: string, version: string) {
    Object.assign(release.outputs, { sha, version });
    const steps: Record<string, unknown> = {};
    for (const name of [
      "Detect Action release source",
      "Detect container release source",
    ]) {
      const result = release.run("release", name);
      expect(result.status, result.stderr).toBe(0);
      steps[step("release", name).id!] = { outputs: result.outputs };
    }
    return ["has-action", "has-container", "has-wolfi"].filter(
      (key) =>
        expression(jobs["release"]!.outputs![key]!, { steps }) === "true",
    );
  }
  release.write("Dockerfile", "FROM scratch");
  const debian = release.commit("Debian builder");
  release.write("action.yml", "name: Synthetic Action");
  release.write(".github/workflows/wolfi-build.yml", "name: Wolfi");
  const both = release.commit("Add Wolfi and Action");
  release.git("rm", "Dockerfile");
  const withoutContainer = release.commit("Remove Dockerfile");
  expect(detect(release.source, "0.5.0")).toEqual([]);
  expect(detect(debian, "0.1.26")).toEqual([]);
  expect(detect(debian, "0.4.0")).toEqual([]);
  expect(detect(debian, "0.5.0")).toEqual(["has-container"]);
  expect(detect(debian, "1.0.0")).toEqual(["has-container"]);
  expect(detect(both, "0.10.0")).toEqual([
    "has-action",
    "has-container",
    "has-wolfi",
  ]);
  expect(detect(withoutContainer, "0.10.0")).toEqual(["has-action"]);
});

const debian = "sha256:" + "a".repeat(64);
const wolfi = "sha256:" + "b".repeat(64);
const requireComplete = "Require completed release channels";
const summarize = "Summarize release channels";
function channels(
  name: string,
  overrides: Record<string, string>,
  summary = "",
) {
  const {
    release,
    installed,
    action,
    container,
    hasAction = "true",
    hasContainer = "true",
    hasWolfi = "",
    debian = "",
    wolfi = "",
  } = overrides;
  const job = (result = "success", outputs = {}) => ({ result, outputs });
  const context = {
    needs: {
      release: job(release, {
        version,
        sha: "a".repeat(40),
        "has-action": hasAction,
        "has-container": hasContainer,
        "has-wolfi": hasWolfi,
      }),
      installed: job(installed),
      action: job(action),
      container: job(container, {
        "debian-digest": debian,
        "wolfi-digest": wolfi,
      }),
    },
  };
  const root = summary
    ? dirname(summary)
    : directories.create("channel status ");
  const run = releaseRunner(root, context, { GITHUB_REPOSITORY: project });
  return run(flow, "complete", name, { GITHUB_STEP_SUMMARY: path(summary) });
}

test.each([
  [{}, true],
  [{ release: "failure" }, false],
  [{ installed: "failure" }, false],
  [{ installed: "cancelled" }, false],
  [{ action: "failure" }, false],
  [{ action: "skipped" }, false],
  [{ action: "skipped", hasAction: "" }, true],
  [{ container: "failure" }, false],
  [{ container: "cancelled" }, false],
  [{ container: "skipped" }, false],
  [{ container: "skipped", hasContainer: "" }, true],
  [{ hasWolfi: "true", debian }, false],
  [{ hasWolfi: "true", wolfi }, false],
  [{ hasWolfi: "true", debian, wolfi }, true],
] as const)(
  "checks required release channels with %j",
  (settings, succeeds) => {
    expect(channels(requireComplete, settings).status === 0).toBe(succeeds);
  },
);

test("reports each verified image with its signer, and a cancelled publication without an image", () => {
  expect(step("complete", summarize)["continue-on-error"]).toBe(true);
  const summary = join(directories.create("release summary "), "summary.md");
  function report(settings: Record<string, string>) {
    writeFileSync(summary, "");
    const result = channels(summarize, settings, summary);
    expect(result.status, result.stderr).toBe(0);
    return readFileSync(summary, "utf8");
  }
  const complete = report({ debian, wolfi, hasWolfi: "true" });
  expect(complete).toMatch(/Container image\s*\|\s*success/);
  expect(complete).toContain("/releases/edit/action-v99.1.2");
  for (const [digest, signer] of [
    [debian, "container-publish"],
    [wolfi, "publish-wolfi"],
  ]) {
    const ref = "ghcr.io/example/security-tool@" + digest;
    expect(complete).toContain("docker pull " + ref);
    const line = complete
      .split("\n")
      .find((s) => s.startsWith("gh attestation verify oci://" + ref));
    expect(line).toContain("--repo example/security-tool");
    expect(line).toContain(
      "--cert-identity https://github.com/example/security-tool/.github/workflows/" +
        signer +
        ".yml@refs/heads/main",
    );
    expect(line).toContain("--source-ref refs/heads/main");
  }
  const failed = report({ action: "failure", container: "cancelled" });
  expect(failed).toMatch(/Container image\s*\|\s*cancelled/);
  expect(failed).not.toContain("docker pull");
  expect(failed).not.toContain("/releases/edit/action-");
});
