import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { afterEach, expect, test } from "bun:test";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { delimiter, join } from "node:path";
import { gitText, writeSource } from "./support/shell.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { releaseRunner } from "./support/release-runner.js";
import {
  bindValues,
  expression,
  namedStep,
  workflow,
  type Workflow,
} from "./support/workflow.js";

const coordinator = workflow("node-github-release");
const release = workflow("container-publish");
const wolfi = workflow("publish-wolfi");
const directories = createTemporaryDirectoriesSync();
afterEach(directories.cleanup);

// macOS ships Bash 3.2. Use the same portable lowercase operation as the
// source job for the owner expansion in the Ubuntu workflow steps.
if (process.platform === "darwin") {
  for (const step of Object.values(release.jobs).flatMap(
    (job) => job.steps ?? [],
  )) {
    if (step.run)
      step.run = step.run.replaceAll(
        "${GITHUB_REPOSITORY_OWNER,,}",
        `$(printf '%s' "$GITHUB_REPOSITORY_OWNER" | tr '[:upper:]' '[:lower:]')`,
      );
  }
}

// Public indexes at ghcr.io/openai/codex-security, fetched by tag and digest.
// Preserve the bytes, including the final newline of the Debian index.
const version = "0.10.1";
const source = "9293f253bb979fd470d91e7ba1117362c0b304a3";
const recipe = "ec0d6c10b44723cae307ceab91d255083d9e8d32";
const digest =
  "sha256:7964474ca2a2c1edd9f99c61ec21ef2d10ff4b55f5d198492f9df04967cd306a";
const arm64 =
  "sha256:d1d81cf5040b9e4d2a00f4401e06bad5874ce97e91aa7430f123f321bf310155";
const wolfiDigest =
  "sha256:a031d9979134bf402f2282b957e50072079516c20ff8066110acad4ec283f6bf";
const otherDigest = "sha256:" + "b".repeat(64);
const image = "ghcr.io/openai/codex-security";
const shaTag = "sha-" + source;
const wolfiTag = "0.10.1-wolfi-amd64";
const main = "refs/heads/main";
const project = "openai/codex-security";
const github = {
  sha: recipe,
  ref: main,
  repository: project,
  ref_protected: true,
  token: "fixture-token",
  workflow_ref: project + "/.github/workflows/node-github-release.yml@" + main,
  event_name: "workflow_dispatch",
};
const verifiedPackage = {
  "release-integrity": "sha512-tested",
  "release-tarball-artifact": "123",
  "runtime-lock-artifact": "456",
};
const inputs = {
  "release-sha": source,
  "release-version": version,
  ...verifiedPackage,
};
const job = (outputs: Record<string, string> = {}, result = "success") => ({
  result,
  outputs,
});

const fixture = (file: string) =>
  readFileSync(
    new URL("./fixtures/" + file, import.meta.url),
    "utf8",
  ).replaceAll("\r\n", "\n");
const index = fixture("debian-0.10.1.oci");
const wolfiManifest = fixture("wolfi-0.10.1.oci");
const releaseInfo = {
  image,
  version,
  sha: source,
  wolfi: "true",
  "existing-digest": "",
};
function runner(context: Record<string, unknown>) {
  const dir = directories.create("container release ");
  const run = releaseRunner(
    dir,
    { github, ...context },
    {
      PATH: join(dir, "bin") + delimiter + process.env["PATH"],
      GITHUB_REPOSITORY_OWNER: "OpenAI",
      GITHUB_REPOSITORY: project,
      GITHUB_SHA: recipe,
      GITHUB_REF: main,
      GITHUB_REF_PROTECTED: "true",
    },
  );
  return { dir, run };
}

function outputs(result: ReturnType<ReturnType<typeof releaseRunner>>) {
  expect(result.status, result.stderr).toBe(0);
  return result.outputs;
}

test("allows backfills only from main for the exact npm tag and package", () => {
  const candidate = { ...inputs };
  const needs = { source: job() };
  const { dir, run } = runner({ inputs: candidate, needs });
  const git = (...args: string[]) =>
    gitText(args, { cwd: dir, stdio: "pipe" }).trim();
  git("init", "-b", "main");
  git("remote", "add", "origin", dir);
  git("config", "user.name", "release");
  git("config", "user.email", "release@example.invalid");
  git("config", "commit.gpgsign", "false");
  function commit(v: string) {
    writeSource(
      dir,
      "sdk/typescript/package.json",
      JSON.stringify({ version: v }),
    );
    git("add", "sdk");
    git("commit", "--allow-empty", "-m", v);
    return git("rev-parse", "HEAD");
  }
  const tagged = commit(version);
  git("tag", "npm-v" + version);
  const later = commit(version);
  function validate(sha = tagged, v = version, env = {}) {
    candidate["release-sha"] = sha;
    candidate["release-version"] = v;
    return run(release, "source", "release", env);
  }
  expect(outputs(validate())).toEqual({ image });
  expect(validate(later).status).not.toBe(0);
  git("tag", "npm-v1.0.0", tagged);
  expect(validate(tagged, "1.0.0").status).not.toBe(0);
  for (const ref of ["refs/heads/feature", "refs/tags/npm-v" + version])
    expect(validate(tagged, version, { GITHUB_REF: ref }).status).not.toBe(0);

  const wrapper = workflow("container-release");
  const resolve = (sha: string, ref = main) =>
    run(wrapper, "source", "release", {
      GITHUB_REF: ref,
      GITHUB_SHA: sha,
      GITHUB_EVENT_NAME: ref === main ? "workflow_dispatch" : "push",
    });
  const push = "refs/tags/container-v" + version;
  needs.source.outputs = outputs(resolve(later));
  expect(needs.source.outputs).toEqual({ version });
  const dispatch = run(
    wrapper,
    "dispatch",
    "dispatch",
    {},
    'gh() { printf "%s\\n" "$@" > "$RUNNER_TEMP/request"; echo 318; }',
  );
  expect(outputs(dispatch)).toEqual({ "run-id": "318" });
  const request = readFileSync(join(dir, "request"), "utf8").split("\n");
  expect(request).toContain(
    "repos/openai/codex-security/actions/workflows/node-github-release.yml/dispatches",
  );
  expect(request).toContain("ref=main");
  expect(request).toContain("inputs[tag]=npm-v0.10.1");
  expect(outputs(resolve(tagged, push))).toEqual({ version });
  expect(resolve(later, push).status).not.toBe(0);
  expect(resolve(tagged, "refs/tags/container-v0.1.0").status).not.toBe(0);

  git("checkout", "-b", "feature");
  writeSource(dir, ".github/workflows/wolfi-build.yml", "name: Wolfi");
  git("add", ".github");
  const next = commit("0.11.0");
  git("tag", "npm-v0.11.0");
  expect(validate(next, "0.11.0").status).not.toBe(0);
  expect(resolve(next).status).not.toBe(0);
  git("checkout", "main");
  git("merge", "--ff-only", next);
  const check = (env = {}) => validate(next, "0.11.0", env);
  expect(outputs(check())).toEqual({ wolfi: "true", image });
  for (const field of ["CLI_INTEGRITY", "TARBALL", "RUNTIME_LOCK"])
    expect(check({ [field]: "" }).status, field).not.toBe(0);
  expect(check({ GITHUB_REF_PROTECTED: "false" }).status).not.toBe(0);
}, 30000);

test("Wolfi backfills run the workflow revision's converters without replacing the release recipe", () => {
  const { dir, run } = runner({});
  const git = (...args: string[]) =>
    gitText(args, { cwd: dir, stdio: "pipe" }).trim();
  git("init", "-b", "main");
  git("config", "user.name", "release");
  git("config", "user.email", "release@example.invalid");
  git("config", "commit.gpgsign", "false");
  writeSource(dir, "docker/wolfi/to-oci.py", "old recipe");
  git("add", "docker");
  git("commit", "-m", "original release");
  const original = git("rev-parse", "HEAD");
  writeSource(
    dir,
    "docker/wolfi/to-oci.mts",
    `import "../../sdk/typescript/scripts/package-smoke-npm.mjs"; console.log("${wolfiDigest}");`,
  );
  writeSource(dir, "sdk/typescript/scripts/package-smoke-npm.mjs", "");
  writeSource(
    dir,
    "docker/wolfi/release-sbom.mts",
    `import "../../sdk/typescript/src/record.ts";
    import { writeFileSync } from "node:fs";
    writeFileSync(process.argv[4], '{"packages":[{"externalRefs":[{"referenceLocator":"pkg:npm/pdfjs-dist@1"}]}]}');`,
  );
  writeSource(dir, "sdk/typescript/src/record.ts", "export {};");
  git("add", "docker", "sdk");
  git("commit", "-m", "workflow with Node converters");
  const workflowSha = git("rev-parse", "HEAD");
  git("checkout", "--detach", original);
  writeSource(
    dir,
    "wolfi/public-components.json",
    JSON.stringify({
      installed_npm: [
        {
          path: "node_modules/@openai/codex-security",
          version,
          integrity: "sha512-tested",
        },
        { path: "node_modules/pdfjs-dist", version: "1" },
      ],
    }),
  );
  const result = run(
    workflow("wolfi-build"),
    "build",
    "prepare",
    {
      GITHUB_EVENT_NAME: "workflow_dispatch",
      GITHUB_SHA: workflowSha,
      NODE_OPTIONS: "--experimental-strip-types",
      SCANNER_VERSION: version,
      SCANNER_INTEGRITY: "sha512-tested",
      SCANNER_SHA: source,
      MANIFEST: wolfiManifest,
    },
    `skopeo() { printf '%s' "$MANIFEST"; }
docker() { echo "https://github.com/openai/codex-security/tree/$SCANNER_SHA"; }
if ! command -v sha256sum >/dev/null; then sha256sum() { shasum -a 256 "$@"; }; fi`,
  );
  expect(outputs(result)["digest"]).toBe(wolfiDigest);
  expect(git("rev-parse", "HEAD")).toBe(original);
});

function enabled(
  flow: Workflow,
  name: string,
  needs: Record<string, unknown>,
  context: Record<string, unknown> = {},
) {
  const task = flow.jobs[name]!;
  const prerequisites = [task.needs ?? []].flat();
  return expression(task.if!, {
    github,
    always: () => true,
    cancelled: () => false,
    needs: Object.fromEntries(prerequisites.map((key) => [key, needs[key]])),
    ...context,
  });
}

test("only uses the npm approval for candidates built from the reviewed recipes", () => {
  const trigger = coordinator.jobs["container"]!;
  expect(trigger.uses).toBe("./.github/workflows/container-publish.yml");
  expect(trigger.needs).toContain("action-verify");
  expect(trigger.needs).toContain("action");
  expect(coordinator.jobs["complete"]!.needs).toContain("container");
  const preflight = release.jobs["preflight"]!;
  expect(release.jobs["authorize"]!.environment).toBe("container");
  const { run } = runner({});
  for (const phase of ["preflight", "authorize"]) {
    const guard = namedStep(
      release.jobs[phase]!.steps!,
      "Require a public registry before uploading either image",
    );
    expect(guard.if).toBeUndefined();
    expect(guard["continue-on-error"]).toBeFalsy();
    const visibility = (value: string) =>
      run(
        release,
        phase,
        guard.name!,
        { VISIBILITY: value },
        `gh() {
         [[ "$GH_TOKEN" == fixture-token ]] || return 92
         [[ "$*" == "api orgs/openai/packages/container/codex-security" ]] || return 92
         printf '{"visibility":"%s"}' "$VISIBILITY"
       }`,
      );
    expect(visibility("public").status).toBe(0);
    expect(visibility("private").status).toBeGreaterThan(0);
  }
  const checkout = workflow("wolfi-build").jobs["build"]!.steps![0]!;
  for (const [combined, refresh, existing, approved] of [
    ["true", false, "false", true],
    ["", false, "false", false],
    ["true", true, "false", false],
    ["true", true, "true", true],
  ] as const) {
    const outputs = {
      version,
      sha: source,
      integrity: "sha512-tested",
      "release-tarball-artifact": "123",
      "combined-approval": combined,
    };
    const forwarded = bindValues(trigger.with, {
      inputs: { "refresh-wolfi-recipe": refresh },
      needs: {
        release: job(outputs),
        "action-verify": job({ "runtime-lock-artifact": "456" }),
      },
    });
    const selected = forwarded["refresh-wolfi-recipe"] === "true";
    const labels = "org.opencontainers.image.revision=" + source;
    const ctx = {
      github,
      inputs: { ...forwarded, "refresh-wolfi-recipe": selected },
      steps: {
        release: job(releaseInfo),
        metadata: job({ labels }),
        existing: job(),
      },
    };
    const resolved = bindValues(release.jobs["source"]!.outputs, ctx);
    const build = {
      inputs: forwarded,
      needs: { source: job(resolved), wolfi: job({ existing }) },
    };
    const debian = bindValues(release.jobs["validate"]!.with, build);
    expect(debian).toMatchObject({
      labels,
      ...verifiedPackage,
      ref: source,
      "release-version": version,
    });
    const builder = bindValues(release.jobs["wolfi"]!.with, build);
    expect(builder).toMatchObject(inputs);
    const ref = bindValues(checkout.with, { github, inputs: builder })["ref"];
    expect(ref).toBe(refresh ? recipe : source);
    const { run } = runner(build);
    const result = run(release, "preflight", "preflight");
    expect(result.status, result.stderr).toBe(0);
    const steps = { preflight: job(result.outputs) };
    const gate = job(bindValues(preflight.outputs, { steps }));
    expect(enabled(release, "authorize", { preflight: gate })).toBe(!approved);
  }
});
const writers = ["manifest", "publish-wolfi", "promote"];
test("stops registry writers when preflight, approval or an earlier publication fails", () => {
  expect(release.concurrency).toEqual({
    group: "container-release-publish",
    queue: "max",
  });
  const failed = job({}, "failure");
  const skipped = job({}, "skipped");
  const npm = job({ "npm-approved": "true" });
  const needs = {
    source: job(releaseInfo),
    debian: job(),
    wolfi: job(),
    preflight: npm,
    authorize: skipped,
    attest: job(),
    "publish-wolfi": job(),
  };
  expect(enabled(release, "preflight", needs)).toBe(true);
  for (const key of ["debian", "wolfi", "source"])
    expect(
      enabled(release, "preflight", { ...needs, [key]: failed }),
      key,
    ).toBe(false);
  const allowed = (changes = {}, cancelled = false) =>
    writers.filter((name) =>
      enabled(
        release,
        name,
        { ...needs, ...changes },
        { cancelled: () => cancelled },
      ),
    );
  expect(allowed()).toEqual(writers);
  expect(allowed({ preflight: job(), authorize: job() })).toEqual(writers);
  expect(allowed({ preflight: job(), authorize: failed })).toEqual([]);
  expect(allowed({ preflight: failed, authorize: job() })).toEqual([]);
  expect(allowed({}, true)).toEqual([]);
  expect(allowed({ attest: failed })).toEqual(["manifest"]);
  expect(allowed({ "publish-wolfi": failed })).not.toContain("promote");
  const upload = namedStep(
    release.jobs["manifest"]!.steps!,
    "Upload the approved index and verify its anonymous digest",
  );
  expect(upload.run).toContain(
    "skopeo copy --all --src-no-creds --preserve-digests",
  );
  expect(upload.run).toContain(
    '"docker://$IMAGE@$DIGEST" "oci:$RUNNER_TEMP/public:scanner"',
  );
});

test("requires a container review for a standalone Wolfi OS update", () => {
  const update = wolfi.jobs["os-update"]!;
  expect(update.uses).toBe("./.github/workflows/wolfi-build.yml");
  const inputs = { "release-version": version, artifact: "" };
  const caller = {
    ...github,
    workflow_ref: project + "/.github/workflows/publish-wolfi.yml@" + main,
  };
  const needs = { authorize: job() };
  const allows = (job: string, flags = {}) =>
    enabled(wolfi, job, needs, { github: { ...caller, ...flags }, inputs });
  expect(bindValues(update.with, { inputs })).toEqual({
    "release-version": version,
    "os-update": "true",
  });
  expect(wolfi.jobs["authorize"]).toMatchObject({
    environment: "container",
    needs: "os-update",
  });
  expect(allows("os-update")).toBe(true);
  expect(allows("os-update", { ref_protected: false })).toBe(false);
  expect(allows("os-update", { event_name: "push" })).toBe(false);
  expect(allows("publish")).toBe(true);
  needs.authorize.result = "skipped";
  expect(allows("publish", github)).toBe(false);
  inputs.artifact = "456";
  expect(allows("publish")).toBe(false);
  expect(allows("publish", github)).toBe(true);
  expect(allows("publish", { ...github, ref_protected: false })).toBe(false);
});

test("stages verified scanner inputs for current and historical Debian Dockerfiles", () => {
  const bytes = Buffer.from("verified npm package");
  const sha512 = (data: Buffer) =>
    "sha512-" + createHash("sha512").update(data).digest("base64");
  const integrity = sha512(bytes);
  const inputs = {
    ...verifiedPackage,
    "release-integrity": integrity,
    "release-version": version,
    labels: "release",
  };
  const { dir, run } = runner({ inputs });
  const flow = workflow("container-validate");
  const steps = flow.jobs["validate"]!.steps!;
  const when = steps.find((s) => s.id === "scanner")!.if!;
  const candidate = steps.find((s) => s.id === "candidate")!;
  const wolfiPr = { ...inputs, labels: "" };
  const checkout = { ...wolfiPr, "release-tarball-artifact": "" };
  expect(expression(when, { inputs })).toBe(true);
  expect(expression(when, { inputs: wolfiPr })).toBe(true);
  expect(expression(candidate.if!, { inputs: wolfiPr })).toBe(false);
  expect(expression(when, { inputs: checkout })).toBe(false);
  expect(expression(candidate.if!, { inputs })).toBe(true);
  const stage = () => run(flow, "validate", "scanner");
  const { target = "", "build-contexts": contexts = "" } = candidate.with!;
  const build = () =>
    bindValues(
      { target, contexts },
      { inputs, steps: { scanner: { outputs: outputs(stage()) } } },
    );
  const archive = join(dir, "scanner-artifacts", "published.tgz");
  const destination = join(dir, "release-inputs");
  const context = destination.replaceAll("\\", "/");
  mkdirSync(join(dir, "scanner-artifacts"));
  writeFileSync(archive, "wrong archive");
  expect(stage().status).not.toBe(0);
  writeFileSync(archive, bytes);
  expect(build()).toEqual({
    contexts: "package=" + context,
    target: "",
  });
  expect(readFileSync(join(destination, "build/package/scanner.tgz"))).toEqual(
    bytes,
  );
  rmSync(destination, { recursive: true });

  writeSource(dir, ".github/workflows/wolfi-build.yml", "");
  const helper = "docker/prepare-release-package.mjs";
  writeSource(
    dir,
    helper,
    readFileSync(new URL("../../../" + helper, import.meta.url)),
  );
  const scanner = {
    version,
    integrity,
    resolved: "https://registry.npmjs.org/scanner.tgz",
  };
  const packages = {
    "": { dependencies: { "@openai/codex-security": version } },
    "node_modules/@openai/codex-security": scanner,
    "node_modules/dependency": { version: "3.2.1", integrity: "unchanged" },
  };
  writeSource(
    dir,
    "scanner-artifacts/package-lock.json",
    JSON.stringify({ lockfileVersion: 3, packages }),
  );
  function rejected() {
    expect(stage().status).not.toBe(0);
    expect(existsSync(join(destination, "scanner.tgz"))).toBe(false);
    rmSync(destination, { recursive: true, force: true });
  }
  inputs["release-version"] = "0.10.0";
  rejected();
  inputs["release-version"] = version;
  inputs["release-integrity"] = sha512(Buffer.from("different package"));
  rejected();
  inputs["release-integrity"] = integrity;
  writeFileSync(archive, "wrong archive");
  rejected();
  writeFileSync(archive, bytes);
  expect(build()).toEqual({
    contexts: "release-inputs=" + context,
    target: "scanner-release",
  });
  expect(readFileSync(join(destination, "scanner.tgz"))).toEqual(bytes);
  scanner.resolved = "file:scanner.tgz";
  expect(
    JSON.parse(readFileSync(join(destination, "package-lock.json"), "utf8"))
      .packages,
  ).toEqual(packages);
  expect(
    JSON.parse(readFileSync(join(destination, "package.json"), "utf8")),
  ).toEqual(packages[""]);

  // The workflow always creates a fresh directory. Exercise reuse at the helper boundary.
  writeFileSync(archive, "changed after verification");
  const retry = spawnSync(
    "node",
    [
      helper,
      archive,
      join(dir, "scanner-artifacts/package-lock.json"),
      destination,
    ],
    { cwd: dir, encoding: "utf8" },
  );
  expect(retry.status).toBe(1);
  expect(retry.stderr).toContain(
    "Scanner archive differs from the release runtime lock",
  );
  expect(readFileSync(join(destination, "scanner.tgz"))).toEqual(bytes);
});

function published(name: string | undefined, ...tags: string[]) {
  return { name, metadata: { container: { tags } } };
}
const page = (...entries: ReturnType<typeof published>[]) =>
  JSON.stringify(entries);
const promote = "Promote and verify each release tag";
const attest = "Verify the published provenance";
const reference = image + "@" + digest;
function registry() {
  const needs = {
    source: job({ ...releaseInfo }),
    debian: job({ digest }),
    wolfi: job({ digest: wolfiDigest }),
    promote: job(),
    "publish-wolfi": job(),
  };
  const steps = { release: needs.source, version: job() };
  const coordinatorInputs = {
    ...inputs,
    digest: wolfiDigest,
    tag: wolfiTag,
    "sbom-sha": "verified",
  };
  const { dir, run } = runner({ inputs: coordinatorInputs, needs, steps });
  const tags = join(dir, "tags");
  const log = join(dir, "events");
  mkdirSync(tags);
  const list = () => readdirSync(tags).sort();
  const tag = (alias: string, bytes = index) =>
    writeFileSync(join(tags, alias), bytes);
  mkdirSync(join(dir, "bin"));
  const install = (cmd: string, bytes: string) =>
    writeFileSync(join(dir, "bin", cmd), bytes, { mode: 0o755 });
  for (const cmd of ["gh", "docker", "skopeo"])
    install(cmd, fixture("container-registry.sh"));
  if (process.platform === "darwin" && !Bun.which("sha256sum"))
    install("sha256sum", '#!/bin/sh\nexec shasum -a 256 "$@"\n');
  mkdirSync(join(dir, "docker"));
  const check = "docker/verify-container-release-version.sh";
  copyFileSync(new URL("../../../" + check, import.meta.url), join(dir, check));
  function execute(task: string, step: string, env = {}, flow = release) {
    writeFileSync(log, "");
    const result = run(flow, task, step, {
      PACKAGE: image,
      SUBJECT: digest,
      PAGES: "[]\n" + page(published(digest, ...list())),
      INDEX: index,
      SIGNER: "container-publish",
      SIGNER_REF: main,
      SOURCE_REF: main,
      SIGNED_SHA: recipe,
      CLI_VERSION: version,
      ...env,
    });
    return { ...result, events: readFileSync(log, "utf8") };
  }
  const recover = (env = {}) => execute("source", "existing", env);
  function checkVersion(env = {}) {
    const result = execute("promote", "version", env);
    steps.version.outputs = result.outputs;
    return result;
  }
  const publish = (env = {}) => execute("promote", promote, env);
  return { execute, needs, recover, checkVersion, publish, list, tag };
}

test("resumes a partial promotion at the attested index and finishes both public tags", () => {
  const { needs, recover, checkVersion, publish, execute, list, tag } =
    registry();
  const first = recover();
  expect(outputs(first)).toEqual({});
  expect(first.events).not.toContain("pull");
  expect(outputs(checkVersion())).toEqual({ publish_latest: "true" });
  expect(publish({ LOST_RESPONSE: version }).status).not.toBe(0);
  expect(list()).toEqual([version]);
  const retry = recover();
  const { events } = retry;
  expect(outputs(retry)).toEqual({ digest, complete: "false" });
  const verify = "attestation verify oci://" + reference + " --repo " + project;
  const logout = events.indexOf("logout ghcr.io");
  expect(events).toContain(verify);
  expect(logout).toBeGreaterThan(events.indexOf(verify));
  for (const target of ["arm64 " + image + "@" + arm64, "amd64 " + reference]) {
    const pull = "pull --platform linux/" + target;
    expect(events.indexOf(pull)).toBeGreaterThan(logout);
  }
  expect(events).toContain(
    "run --rm --platform linux/amd64 " + reference + " --version",
  );
  expect(events).not.toContain("imagetools create");
  needs.source.outputs["existing-digest"] = digest;
  needs.debian = job({}, "skipped");
  expect(checkVersion().status).toBe(0);
  expect(publish().status).toBe(0);
  expect(list()).toEqual([version, "latest", shaTag]);
  expect(outputs(recover())).toEqual({ digest, complete: "true" });

  const finish = () => execute("complete", "result");
  needs.source.outputs["wolfi"] = "";
  expect(outputs(finish())["debian"]).toBe(digest);
  needs.source.outputs["wolfi"] = "true";
  expect(finish().status).not.toBe(0);
  tag(wolfiTag, index);
  expect(finish().status).not.toBe(0);
  tag(wolfiTag, wolfiManifest);
  const steps = { result: job(outputs(finish())) };
  expect(bindValues(release.jobs["complete"]!.outputs, { steps })).toEqual({
    "debian-digest": digest,
    "wolfi-digest": wolfiDigest,
  });
  tag(version, wolfiManifest);
  expect(finish().status).not.toBe(0);
}, 30000);

test("checks signatures, including the commit for historical tag signers", () => {
  const { needs, tag, recover, execute } = registry();
  tag(version);
  expect(execute("attest", attest).status).toBe(0);
  const historical = { SIGNER: "container-release" };
  for (const claims of [
    historical,
    { SIGNER: "container-ci" },
    { SIGNER_REF: "refs/heads/feature" },
    { SOURCE_REF: "refs/heads/feature" },
    { SIGNATURE_EXIT: "1" },
  ]) {
    const rejected = recover(claims);
    expect(rejected.status, JSON.stringify(claims)).not.toBe(0);
    expect(rejected.events).not.toContain("run --");
    expect(execute("attest", attest, claims).status).not.toBe(0);
  }
  needs.source.outputs["wolfi"] = "";
  expect(outputs(recover(historical))["digest"]).toBe(digest);
  const ref = "refs/tags/container-v" + version;
  const signed = { ...historical, SIGNER_REF: ref, SOURCE_REF: ref };
  expect(outputs(recover({ ...signed, SIGNED_SHA: source }))["digest"]).toBe(
    digest,
  );
  expect(recover({ ...signed, SIGNED_SHA: recipe }).status).not.toBe(0);
}, 30000);

test("requires both Wolfi attestations from the coordinator commit before adding the public tag", () => {
  const { execute, list } = registry();
  const promotion = "Promote only the verified Wolfi tag";
  const claims = {
    SUBJECT: wolfiDigest,
    INDEX: wolfiManifest,
    SIGNER: "publish-wolfi",
  };
  const publish = (fault = {}) =>
    execute("publish", promotion, { ...claims, ...fault }, wolfi);
  for (const fault of [
    { MISSING_PREDICATE: "https://slsa.dev/provenance/v1" },
    { MISSING_PREDICATE: "https://spdx.dev/Document/v2.3" },
    { SIGNED_SHA: source },
    { SOURCE_REF: "refs/heads/feature" },
    { SIGNER: "container-publish" },
  ]) {
    expect(publish(fault).status).not.toBe(0);
    expect(list()).toEqual([]);
  }
  expect(publish().status).toBe(0);
  expect(list()).toEqual([wolfiTag]);
});

test("repairs missing exact aliases and checks an orphaned latest against the source", () => {
  const { recover } = registry();
  for (const tags of [
    [version, shaTag],
    [version, "latest"],
    [shaTag, "latest"],
    ["latest"],
  ]) {
    const PAGES = page(published(digest, ...tags));
    expect(outputs(recover({ PAGES }))).toEqual({ digest, complete: "false" });
  }
  const PAGES = page(published(digest, "latest"));
  const stale = index.replaceAll(version, "0.10.0");
  expect(recover({ PAGES, INDEX: stale })).toMatchObject({
    status: 0,
    outputs: {},
  });
  const existing = published(digest, version);
  for (const invalid of [
    { INDEX: index.replaceAll(source, recipe), PAGES },
    { INDEX: stale },
    { INDEX: index.replace('"arm64"', '"amd64"') },
    { PAGES: page(existing, published(otherDigest, shaTag)) },
    { API_EXIT: "1" },
    { ARM_EXIT: "1" },
    { CLI_VERSION: "0.10.0" },
  ]) {
    const result = recover({ PAGES: page(existing), ...invalid });
    expect(result.status).not.toBe(0);
    expect(result.outputs).toEqual({});
  }
}, 30000);

test("backfills a tagged index without stealing latest from a newer release on another page", () => {
  const { checkVersion, publish, recover, list } = registry();
  const nextPage = (v: string) =>
    "[]\n" + page(published(otherDigest, v, "latest"));
  const latest = (v: string) =>
    outputs(checkVersion({ PAGES: nextPage(v), VERSION: "0.10.2" }))[
      "publish_latest"
    ];
  expect(latest("0.9.9")).toBe("true");
  for (const v of ["0.10.10", "0.11.0", "1.0.0"])
    expect(latest(v)).toBe("false");
  expect(outputs(checkVersion({ PAGES: nextPage("1.0.0") }))).toEqual({
    publish_latest: "false",
  });
  expect(publish().status).toBe(0);
  expect(list()).toEqual([version, shaTag]);
  const PAGES = page(
    published(digest, ...list()),
    published(otherDigest, "1.0.0", "latest"),
  );
  expect(outputs(recover({ PAGES }))).toEqual({ digest, complete: "true" });
});

test("rejects conflicting immutable tags even on a backfill", () => {
  const { checkVersion } = registry();
  const existing = published(digest, version);
  for (const invalid of [
    { MANIFEST_DIGEST: "", PAGES: page(existing) },
    { PAGES: page(published(otherDigest, shaTag)) },
    { PAGES: page(existing, published(otherDigest, version, "1.0.0")) },
    { PAGES: page(published(undefined, version)) },
    { MANIFEST_DIGEST: "invalid", PAGES: page(published("invalid", version)) },
    { API_EXIT: "1" },
    { PAGES: "not-json" },
    { PAGES: "{}" },
  ]) {
    const result = checkVersion(invalid);
    expect(result.status).not.toBe(0);
    expect(result.outputs).toEqual({});
  }
});

test("compares the index version numerically when latest has lost its stable alias", () => {
  const { checkVersion } = registry();
  const PAGES = page(
    published(digest, version),
    published(otherDigest, "latest"),
  );
  const orphan = (v: string, target = version) => {
    const INDEX = v && index.replaceAll(version, v);
    return checkVersion({
      PAGES,
      SUBJECT: otherDigest,
      INDEX,
      VERSION: target,
    });
  };
  expect(outputs(orphan("0.9.9"))["publish_latest"]).toBe("true");
  expect(outputs(orphan("0.10.10", "0.10.2"))["publish_latest"]).toBe("false");
  for (const v of [version, "invalid", ""])
    expect(orphan(v).status).not.toBe(0);
});
