import { ScanResult } from "../src/result.js";
import { writeScanOwnerSuggestions } from "../src/scan-owner-suggestions.js";
import { fakeResult } from "./cli-fixtures.js";
import { recordingCodex } from "./support/codex.js";
import { git as runGit } from "./git-fixture.js";
import { writeSource } from "./support/shell.js";
import {
  cp,
  mkdir,
  readFile,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { delimiter, join, relative } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { InvalidTargetError } from "../src/errors.js";
import type { OwnerContext } from "../src/owner-evidence.js";
import {
  suggestOwners,
  suggestOwnersFromScan,
  type OwnerFinding,
} from "../src/suggest-owners.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "owner-repository-");

const finding: OwnerFinding = {
  findingId: "finding-one",
  title: "Missing authorization",
  summary: "Check access before reading a record.",
  locations: [{ path: "handler.ts", startLine: 2, endLine: 3 }],
};

const alex = { name: "Aléx Example", email: "alex@example.test" };
const blair = { name: "Blaïr Example", email: "blair@example.test" };
const originalSource =
  "// Records\nexport function readRecord(id) {\n  return records[id];\n}\n";

async function repository() {
  const path = await temporaryDirectory();
  const git = (...args: string[]) => runGit(path, ...args);
  const write = (name: string, text: string | Buffer) =>
    writeSource(path, name, text);
  const commitAll = (subject: string, author = alex) => {
    git("add", ".");
    git(
      "-c",
      "user.name=" + author.name,
      "-c",
      "user.email=" + author.email,
      "commit",
      "--no-gpg-sign",
      "-qm",
      subject,
    );
  };
  git("init", "-q");
  write("handler.ts", originalSource);
  commitAll("Ancienne révision");
  return { path, git, write, commitAll, head: () => git("rev-parse", "HEAD") };
}

function changeComment(
  repo: Awaited<ReturnType<typeof repository>>,
  author = blair,
) {
  const source = originalSource.replace("Records", "façade");
  repo.write("handler.ts", source);
  repo.commitAll("Nouvelle révision", author);
  return source;
}

function ownerContext(prompt: string): OwnerContext {
  return JSON.parse(prompt.split("\n\n").at(-1)!);
}

function recommend(...suggestions: unknown[]) {
  return { suggestions, reason: "Ranked contributors." };
}

function ownerModel(
  decide: (context: OwnerContext) => unknown = (ctx) =>
    recommend(chooseAlex(ctx)),
) {
  return recordingCodex((_index: number, prompt: string) =>
    decide(ownerContext(prompt)),
  );
}

function chooseAlex(context: OwnerContext, email = alex.email) {
  const index = context.identities.findIndex((item) => item.email === email);
  return {
    identityIndex: index,
    reason: "Maintains the record handler.",
    evidenceIds: context.evidence
      .filter((item) => item.identityIndex === index)
      .map(({ id }) => id),
  };
}

const dirLink = process.platform === "win32" ? "junction" : "dir";
function at(path: string) {
  return { ...finding, findingId: path, locations: [{ path }] };
}

test("the restricted model sees UTF-8 committed source and contributor history under a foreign Git encoding", async () => {
  const repo = await repository();
  changeComment(repo);
  repo.git("config", "i18n.logOutputEncoding", "UTF-16LE");
  const dirty = "uncommitted source";
  repo.write("handler.ts", dirty);
  repo.write(
    ".mailmap",
    "Unknown <unknown@example.test> Aléx Example <alex@example.test>\n",
  );
  const signal = new AbortController().signal;
  const { codex, calls } = ownerModel((context) => {
    const chosen = chooseAlex(context);
    chosen.evidenceIds.push(
      context.evidence.find((item) => item.kind === "source")!.id,
    );
    return recommend(chosen);
  });
  const input = { ...structuredClone(finding), occurrenceId: "occurrence-1" };
  const report = await suggestOwners(repo.path, [input], {
    codex,
    signal,
    config: {
      codexOverrides: { model: "overridden", model_reasoning_effort: "low" },
    },
    model: "selected",
    reasoningEffort: "future-effort",
  });
  expect(report).toMatchObject({
    revision: repo.head(),
    schemaVersion: 2,
    model: "selected",
    reasoningEffort: "future-effort",
    results: [
      {
        findingId: finding.findingId,
        occurrenceId: "occurrence-1",
        status: "identified",
        owner: alex,
      },
    ],
  });
  expect(
    report.results[0]!.evidence.find((x) => x.kind === "blame"),
  ).toMatchObject({
    path: "handler.ts",
    commit: repo.head(),
    startLine: 2,
    endLine: 3,
  });
  const { prompt, thread, turn } = calls[0]!;
  const context = ownerContext(prompt);
  expect(context.identities).toContainEqual(blair);
  const citations = report.results[0]!.evidence;
  expect(citations.some((c) => c.kind === "source")).toBe(true);
  expect(JSON.stringify(citations)).not.toContain("return records[id]");
  const source = context.evidence.find((x) => x.kind === "source")!.content;
  expect(source).toContain("façade");
  expect(source).toContain("return records[id]");
  for (const subject of ["Ancienne révision", "Nouvelle révision"])
    expect(
      context.evidence.some(
        (x) => x.kind === "history" && x.content.endsWith(subject),
      ),
    ).toBe(true);
  expect(thread).toMatchObject({
    threadSource: "security_suggest_owners",
    model: "selected",
    modelReasoningEffort: "future-effort",
    sandboxMode: "read-only",
    approvalPolicy: "never",
    networkAccessEnabled: false,
    webSearchMode: "disabled",
  });
  expect(relative(repo.path, thread.workingDirectory!)).toMatch(
    /^\.\.(?:[\\/]|$)/u,
  );
  expect(turn.signal).toBe(signal);
  expect(input).toEqual({ ...finding, occurrenceId: "occurrence-1" });
  expect(await readFile(join(repo.path, "handler.ts"), "utf8")).toBe(dirty);
  expect(repo.git("config", "--get", "i18n.logOutputEncoding")).toBe(
    "UTF-16LE",
  );
});

test("a legitimate separate Git directory and a registered worktree are bound to the selected checkout", async () => {
  const repo = await repository();
  const root = await temporaryDirectory();
  const metadata = join(root, "metadata");
  repo.git("init", "--quiet", "--separate-git-dir", metadata);
  const { codex, calls } = ownerModel();
  const resolve = (path: string) => suggestOwners(path, [finding], { codex });
  await expect(resolve(repo.path)).rejects.toThrow(InvalidTargetError);
  expect(calls).toHaveLength(0);
  repo.git("config", "core.worktree", repo.path);
  expect((await resolve(repo.path)).results[0]?.owner).toEqual(alex);

  const other = await repository();
  const linked = join(root, "linked");
  other.git("worktree", "add", "--quiet", "--detach", linked);
  expect((await resolve(linked)).results[0]?.owner).toEqual(alex);
  const registered = other.git("-C", linked, "rev-parse", "--absolute-git-dir");
  const fake = join(linked, ".git");
  await rm(fake);
  await cp(registered, fake, { recursive: true });
  await writeFile(join(fake, "commondir"), join(other.path, ".git") + "\n");
  await expect(resolve(linked)).rejects.toThrow(InvalidTargetError);
  expect(calls).toHaveLength(2);
});

test("a local clone may share immutable objects but cannot borrow reference files or a nested reference directory", async () => {
  const other = await repository();
  const selected = await temporaryDirectory();
  other.git("clone", "--quiet", other.path, selected);
  const { codex, calls } = ownerModel();
  const resolve = () => suggestOwners(selected, [finding], { codex });
  expect((await resolve()).results[0]?.owner).toEqual(alex);
  const branch = other.git("symbolic-ref", "HEAD");
  for (const ref of ["refs/heads", "HEAD", "packed-refs"]) {
    if (ref === "packed-refs") other.git("pack-refs", "--all");
    const path = join(selected, ".git", ref);
    const origin = join(other.path, ".git", ref === "HEAD" ? branch : ref);
    const save = join(selected, "previous");
    await rename(path, save);
    // Git follows a symbolic HEAD only when its target starts with refs/.
    const target =
      ref === "HEAD"
        ? "refs/" + relative(join(selected, ".git", "refs"), origin)
        : origin;
    await symlink(target, path, ref === "refs/heads" ? dirLink : "file");
    await expect(resolve()).rejects.toThrow(InvalidTargetError);
    await rm(path, { recursive: true });
    await rename(save, path);
  }
  expect(calls).toHaveLength(1);
});

test("owner evidence requires all linked and recursive object stores to remain in bound Git metadata", async () => {
  const other = await repository();
  other.git("repack", "-ad");
  const selected = await temporaryDirectory();
  other.git("clone", "--quiet", "--shared", other.path, selected);
  const metadata = join(selected, ".git");
  const objects = join(metadata, "objects");
  const borrowed = join(other.path, ".git", "objects");
  const alternate = join(metadata, "other-objects");
  const alternates = (store: string) => join(store, "info", "alternates");
  const { codex, calls } = ownerModel();
  const resolve = () => suggestOwners(selected, [finding], { codex });
  const reject = () => expect(resolve()).rejects.toThrow(InvalidTargetError);
  await reject();
  await mkdir(join(alternate, "info"), { recursive: true });
  await writeFile(alternates(objects), alternate + "\n");
  await writeFile(
    alternates(alternate),
    JSON.stringify(relative(alternate, borrowed)) + "\n",
  );
  await reject();
  await rm(alternates(alternate));
  const pack = join(alternate, "pack");
  await symlink(join(borrowed, "pack"), pack, dirLink);
  await reject();
  expect(calls).toHaveLength(0);
  await rm(pack, { recursive: true });
  await cp(join(borrowed, "pack"), pack, { recursive: true });
  expect((await resolve()).results[0]?.owner).toEqual(alex);
  await rm(objects, { recursive: true });
  await symlink(borrowed, objects, dirLink);
  await reject();
  expect(calls).toHaveLength(1);
});

test("invalid owner input identifies blank fields and explains line ranges", async () => {
  await expect(
    suggestOwners(await temporaryDirectory(), [
      {
        ...finding,
        title: "  ",
        locations: [{ path: "handler.ts", startLine: 3, endLine: 2 }],
      },
    ]),
  ).rejects.toMatchObject({
    issues: [
      { path: [0, "title"], message: expect.stringContaining("blank") },
      {
        path: [0, "locations", 0, "endLine"],
        message: expect.stringContaining("startLine"),
      },
    ],
  });
});

test("absent locations, invalid ranges and non-source entries abstain before inference", async () => {
  const repo = await repository();
  repo.git(
    "update-index",
    "--add",
    "--cacheinfo",
    "120000," + repo.git("rev-parse", "HEAD:handler.ts") + ",alias.ts",
  );
  repo.write("binary", Buffer.from([0, 1]));
  repo.git("add", "binary");
  repo.git("commit", "-qm", "Add non-source entries");
  repo.write("untracked", "source");
  const inputs = [
    { ...finding, locations: [] },
    { ...finding, locations: [{ path: "handler.ts", startLine: 100 }] },
    at("alias.ts"),
    at("binary"),
    at("untracked"),
    at("../outside"),
    at(":(glob)*"),
  ];
  const { codex, calls } = ownerModel();
  const { results } = await suggestOwners(repo.path, inputs, { codex });
  expect(
    results.map(({ status, owner, limitations }) => [
      status,
      owner,
      limitations.at(-1),
    ]),
  ).toEqual(
    [
      "No source locations were supplied.",
      "Finding line is outside the committed file: handler.ts:100",
      "Not a regular file at HEAD: alias.ts",
      "Source is empty or binary: binary",
      "Not a regular file at HEAD: untracked",
      "Not a regular file at HEAD: ../outside",
      "Not a regular file at HEAD: :(glob)*",
    ].map((detail) => ["abstained", null, detail]),
  );
  expect(calls).toHaveLength(0);
});

test("Git filename comparisons distinguish replacement characters from undecodable bytes and malformed Unicode", async () => {
  const repo = await repository();
  const path = "name-�.ts";
  if (!["win32", "darwin"].includes(process.platform)) {
    const raw = Buffer.concat([
      Buffer.from(join(repo.path, "name-")),
      Buffer.from([0xff]),
      Buffer.from(".ts"),
    ]);
    await writeFile(raw, "wrong");
    repo.commitAll("Raw filename");
  }
  const { codex, calls } = ownerModel();
  const resolve = (...input: string[]) =>
    suggestOwners(repo.path, input.map(at), { codex });
  expect((await resolve(path)).results[0]!.limitations).toContain(
    "Not a regular file at HEAD: " + path,
  );
  repo.write(path, "correct");
  repo.commitAll("Replacement character");
  const { results } = await resolve(path, "name-\ud800.ts");
  expect(results.map((x) => x.status)).toEqual(["identified", "abstained"]);
  expect(calls).toHaveLength(1);
  expect(
    ownerContext(calls[0]!.prompt).evidence.find((x) => x.kind === "source")!
      .content,
  ).toBe("1: correct");
});

test("owner lookup keeps provider and integration credentials out of local Git", async () => {
  const repo = await repository();
  const trace = join(await temporaryDirectory(), "git-trace");
  const secrets = [
    "HACKERONE_API_TOKEN",
    "OPENAI_API_KEY",
    "gh_token",
    "GITHUB_ENTERPRISE_TOKEN",
    "AWS_SESSION_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "CODEX_SECURITY_LINEAR_API_KEY",
    "CX_CLIENT_SECRET",
    "CHECKMARX_PASSWORD",
  ];
  const value = "synthetic-owner-secret";
  const environment = {
    ...process.env,
    ...Object.fromEntries(secrets.map((name) => [name, value])),
    AWS_REGION: "synthetic-region",
    GIT_TRACE2_EVENT: trace,
    GIT_TRACE2_ENV_VARS: ["GIT_NO_LAZY_FETCH", "AWS_REGION", ...secrets].join(
      ",",
    ),
  };
  const { codex } = ownerModel();
  const result = await suggestOwners(repo.path, [finding], {
    environment,
    codex,
  });
  expect(result.results[0]!.status).toBe("identified");
  const traceData = await readFile(trace, "utf8");
  expect(traceData).toContain("GIT_NO_LAZY_FETCH");
  expect(traceData).toContain("synthetic-region");
  expect(traceData.includes(value)).toBe(false);
  for (const name of secrets) expect(environment).toHaveProperty(name, value);
});

test.skipIf(process.platform === "win32")(
  "byte-preserving Git reads still decode failure diagnostics as UTF-8",
  async () => {
    const repo = await repository();
    const tools = await temporaryDirectory();
    const diagnostic = "Permission denied: café/東/😀";
    await writeFile(
      join(tools, "git"),
      `#!/bin/sh
for arg; do
  if [ "$arg" = ls-tree ]; then printf '%s' "$FAILURE" >&2; exit 13; fi
done
exec "$REAL_GIT" "$@"
`,
      { mode: 0o700 },
    );
    await expect(
      suggestOwners(repo.path, [finding], {
        environment: {
          ...process.env,
          PATH: tools + delimiter + process.env["PATH"],
          FAILURE: diagnostic,
          REAL_GIT: Bun.which("git")!,
        },
      }),
    ).rejects.toThrow(diagnostic);
  },
);

test("renamed-file authors come from Git regardless of draft hints", async () => {
  const repo = await repository();
  const path = "record [1].ts";
  const email = "Alex@Example.test";
  const originalCommit = repo.head();
  const source = changeComment(repo, alex);
  const commentCommit = repo.head();
  repo.write("handler.ts", source.replace("records[id]", "records.get(id)"));
  repo.commitAll("Use a map", { ...alex, email });
  const changed = repo.head();
  repo.git("mv", "handler.ts", path);
  repo.commitAll("Rename", blair);
  const renameCommit = repo.head();
  repo.write("record 1.ts", "unrelated");
  repo.commitAll("Add decoy");
  const revision = repo.head();
  const { codex, calls } = ownerModel();
  const hint = (commit: string, email = alex.email) => ({
    email,
    commit,
    reason: "Authored this change",
  });
  const result = new ScanResult({
    ...fakeResult(["high"]),
    scanDir: await temporaryDirectory(),
  });
  Object.assign(result.manifest.scan.target, {
    kind: "git_revision",
    revision,
  });
  const original = result.findings.findings[0]!;
  result.findings.findings = [
    hint(commentCommit),
    hint(originalCommit),
    hint(changed),
    hint(renameCommit, blair.email),
    hint(revision),
    hint(originalCommit, "unobserved@example.test"),
    "invalid",
    undefined,
  ].map((ownerSuggestion, index) => ({
    ...original,
    title: finding.title,
    summary: finding.summary,
    findingId: "finding-" + index,
    occurrenceId: "occurrence-" + index,
    locations: [{ path, startLine: (index % 3) + 1 }],
    ...(ownerSuggestion && { extensions: { ownerSuggestion } }),
  }));
  const writer = {
    restore: (name: string, bytes: Uint8Array) =>
      writeFile(join(result.scanDir, name), bytes),
  };
  const options = {
    model: "recorded-model",
    reasoningEffort: "recorded-effort",
    codex,
  };
  const output = await writeScanOwnerSuggestions(
    repo.path,
    result,
    writer,
    options,
  );
  const report = JSON.parse(await readFile(output, "utf8"));
  expect(report.results).toHaveLength(result.findings.findings.length);
  for (const [index, item] of report.results.entries()) {
    const line = (index % 3) + 1;
    expect(item.status).toBe("identified");
    expect(item.suggestions).toHaveLength(1);
    expect(item.owner).toEqual(line === 3 ? { ...alex, email } : alex);
    expect(item.evidence).toMatchObject([
      { kind: "blame", path, commit: revision, startLine: line, endLine: line },
    ]);
  }
  expect(calls).toHaveLength(0);
});

test("model decisions require an observed identity and its own citations; errors stay local", async () => {
  const repo = await repository();
  changeComment(repo);
  const invalid: ((ctx: OwnerContext) => unknown)[] = [
    () => "not JSON",
    (ctx) => ({ ...chooseAlex(ctx), identityIndex: ctx.identities.length }),
    (ctx) => ({
      ...chooseAlex(ctx),
      evidenceIds: [...chooseAlex(ctx).evidenceIds, "invented"],
    }),
    (ctx) => ({
      ...chooseAlex(ctx),
      evidenceIds: chooseAlex(ctx, "blair@example.test").evidenceIds,
    }),
    (ctx) => ({ ...chooseAlex(ctx), reason: " " }),
    (ctx) => ({
      ...chooseAlex(ctx),
      owner: { email: "invented@example.test" },
    }),
  ];
  let index = 0;
  const { codex } = ownerModel((ctx) => {
    const candidate = (invalid[index++] ?? chooseAlex)(ctx);
    return typeof candidate === "string" ? candidate : recommend(candidate);
  });
  const findings = Array.from({ length: invalid.length + 1 }, (_, index) => ({
    ...finding,
    findingId: String(index),
  }));
  const report = await suggestOwners(repo.path, findings, { codex });
  expect(report.results).toMatchObject([
    ...invalid.map((_, index) => ({
      findingId: String(index),
      status: "error",
      owner: null,
      evidence: [],
    })),
    { findingId: String(invalid.length), status: "identified", owner: alex },
  ]);
});
test("ignores stale line ranges, reports shallow history, and preserves model abstentions", async () => {
  const repo = await repository();
  const stale = repo.head();
  changeComment(repo);
  await writeFile(join(repo.path, ".git", "shallow"), `${repo.head()}\n`);
  const { codex, calls } = ownerModel(() => ({
    suggestions: [],
    reason: "History is incomplete.",
  }));
  const report = await suggestOwners(
    repo.path,
    [
      {
        ...finding,
        sourceRevision: stale,
        locations: [{ path: "handler.ts", startLine: 200 }],
      },
    ],
    { codex },
  );
  expect(calls).toHaveLength(1);
  expect(report.results[0]).toMatchObject({
    status: "abstained",
    owner: null,
    reason: "History is incomplete.",
  });
  expect(report.results[0]!.limitations.join(" ")).toMatch(/shallow/u);
  expect(report.results[0]!.limitations.join(" ")).toMatch(
    /line ranges were not used/u,
  );
  expect(
    ownerContext(calls[0]!.prompt).evidence.find(
      ({ kind }) => kind === "source",
    ),
  ).toMatchObject({ startLine: 1, endLine: 4 });
});

test("propagates the caller’s cancellation reason when the model fails", async () => {
  const repo = await repository();
  const controller = new AbortController();
  const reason = new Error("Canceled by caller");
  const canceled = ownerModel(() => {
    controller.abort(reason);
    throw new Error("Model connection closed");
  });
  await expect(
    suggestOwners(repo.path, [finding], {
      codex: canceled.codex,
      signal: controller.signal,
    }),
  ).rejects.toBe(reason);
});

test("committed CODEOWNERS follows priority across revisions and ignores symlinked declarations", async () => {
  const repo = await repository();
  const github = ".github/CODEOWNERS",
    docs = "docs/CODEOWNERS";
  const { codex, calls } = ownerModel();
  const owner = async () =>
    (await suggestOwners(repo.path, [finding], { codex })).results[0]!;
  repo.write(docs, "* docs@example.test");
  repo.commitAll("Declare owners");
  expect(await owner()).toMatchObject({
    owner: { kind: "person", email: "docs@example.test" },
    evidence: [{ path: docs }],
  });
  repo.write("CODEOWNERS", "* @reviewer");
  repo.write(github, "../CODEOWNERS");
  repo.git("add", ".");
  const blob = repo.git("hash-object", "-w", github);
  repo.git("update-index", "--cacheinfo", "120000," + blob + "," + github);
  repo.git("commit", "-qm", "Ignore symlink");
  expect(await owner()).toMatchObject({
    owner: { kind: "person", provider: "github", handle: "reviewer" },
    evidence: [{ path: "CODEOWNERS" }],
  });

  const rule = "/hand*.ts @org/team @reviewer alex@example.test";
  repo.write(github, "* @default\n" + rule);
  repo.git("rm", "--cached", github);
  repo.commitAll("Declare owners");
  const revision = repo.head();
  repo.write(github, "* @uncommitted");
  expect(await owner()).toMatchObject({
    status: "identified",
    owner: { kind: "group", provider: "github", handle: "org/team" },
    suggestions: [
      { owner: { kind: "group", provider: "github", handle: "org/team" } },
      { owner: { kind: "person", provider: "github", handle: "reviewer" } },
      { owner: { kind: "person", email: "alex@example.test" } },
    ],
    evidence: [
      {
        kind: "codeowners",
        path: github,
        commit: revision,
        startLine: 2,
        endLine: 2,
        rule,
        matchedPath: "handler.ts",
      },
    ],
  });
  expect(calls).toHaveLength(0);

  repo.write(github, "* @default\n/handler.ts");
  repo.commitAll("Declare owners");
  expect((await owner()).owner).toEqual(alex);
  expect(calls).toHaveLength(1);
});

test("subdirectory lookups retain distinct root-relative names for Git inference and first-match declarations", async () => {
  const repo = await repository();
  const path = "café.ts",
    nested = "src/" + path,
    dir = join(repo.path, "src");
  repo.git("mv", "handler.ts", path);
  repo.commitAll("Rename source");
  repo.write(nested, "nested source");
  const casey = { name: "Casey", email: "casey@example.test" };
  repo.commitAll("Add nested", casey);
  const home = await temporaryDirectory();
  await writeFile(
    join(home, "review.config.toml"),
    'model="configured"\nmodel_reasoning_effort="low"\n',
  );
  const { codex, calls } = ownerModel((context) =>
    recommend(
      chooseAlex(
        context,
        context.evidence.find((e) => e.kind === "source")?.path === nested
          ? casey.email
          : alex.email,
      ),
    ),
  );
  const options = {
    codex,
    environment: { ...process.env, CODEX_HOME: undefined, codex_home: home },
    config: { codexOverrides: { profile: "review" } },
  };
  const first = await suggestOwners(dir, [at(path), at(nested)], options);
  expect(first.results.map((x) => x.owner)).toEqual([alex, casey]);
  expect(calls[0]!.thread).toMatchObject({
    model: "configured",
    modelReasoningEffort: "low",
  });
  expect(first).toMatchObject({ model: "configured", reasoningEffort: "low" });

  repo.write(
    "CODEOWNERS",
    "* @default\n/café.ts @root\n/src/café.ts @org/nested\n",
  );
  repo.commitAll("Declare owners");
  const trace = join(home, "trace");
  const locations = [{ path: "missing" }, { path: nested }, { path }];
  const second = await suggestOwners(
    dir,
    [at(path), { ...at(nested), locations }],
    { codex, environment: { ...process.env, GIT_TRACE2_EVENT: trace } },
  );
  expect(second.results).toMatchObject([
    { owner: { handle: "root" }, evidence: [{ matchedPath: path }] },
    { owner: { handle: "org/nested" }, evidence: [{ matchedPath: nested }] },
  ]);
  expect(calls).toHaveLength(2);
  const reads = (await readFile(trace, "utf8"))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line))
    .filter(
      (event) =>
        event.event === "start" &&
        event.argv?.includes(second.revision + ":CODEOWNERS"),
    );
  expect(reads).toHaveLength(1);
});

test("a declaration at GitHub's byte limit falls back to Git and a missing blob fails per finding", async () => {
  const repo = await repository();
  const source = "* @reviewer\n#é".padEnd(2_999_999, "x");
  repo.write("CODEOWNERS", source);
  repo.commitAll("Declare owners");
  const { codex, calls } = ownerModel();
  const resolve = (inputs: OwnerFinding[]) =>
    suggestOwners(repo.path, inputs, { codex });
  const owner = (await resolve([finding])).results[0]!;
  expect(owner.owner).toEqual(alex);
  expect(owner.limitations.join(" ")).toContain("3 MB");
  const blob = repo.git("rev-parse", "HEAD:CODEOWNERS");
  await rm(join(repo.path, ".git", "objects", blob.slice(0, 2), blob.slice(2)));
  expect((await resolve([])).results).toEqual([]);
  const second = { ...finding, findingId: "second" };
  expect((await resolve([finding, second])).results).toMatchObject([
    { findingId: finding.findingId, status: "error", owner: null },
    { findingId: "second", status: "error", owner: null },
  ]);
  expect(calls).toHaveLength(1);
});

test("scan owner results keep every declared owner ahead of a conflicting Git hint", async () => {
  const repo = await repository();
  await writeFile(
    join(repo.path, "CODEOWNERS"),
    "/handler.ts @first @second\n",
  );
  repo.commitAll("Declare two owners");
  const { codex, calls } = ownerModel();
  const report = await suggestOwnersFromScan(
    repo.path,
    [
      {
        ...finding,
        extensions: {
          ownerSuggestion: {
            email: "invalid@example.test",
            commit: "0".repeat(40),
            reason: "Unsupported hint",
          },
        },
      },
    ],
    { codex },
  );
  expect(report.results[0]?.suggestions).toMatchObject([
    { owner: { handle: "first" }, evidence: [{ kind: "codeowners" }] },
    { owner: { handle: "second" }, evidence: [{ kind: "codeowners" }] },
    { owner: { email: "alex@example.test" }, evidence: [{ kind: "blame" }] },
  ]);
  expect(calls).toHaveLength(0);
});

test("preserves the model's contributor ranking without CODEOWNERS", async () => {
  const repo = await repository();
  changeComment(repo);
  const { codex } = ownerModel((context) => ({
    suggestions: [
      {
        ...chooseAlex(context, "blair@example.test"),
        reason: "Blair coordinates maintenance.",
      },
      {
        ...chooseAlex(context, "alex@example.test"),
        reason: "Alex implemented the handler.",
      },
    ],
    reason: "Both contributors have relevant history.",
  }));
  const input = { ...finding, occurrenceId: "occurrence-one" };
  const report = await suggestOwners(repo.path, [input], { codex });
  const result = report.results[0]!;
  expect(result).toMatchObject({
    findingId: input.findingId,
    occurrenceId: input.occurrenceId,
    status: "identified",
    owner: { name: blair.name, email: "blair@example.test" },
  });
  expect(result.suggestions.map(({ owner }) => owner)).toEqual([
    { name: blair.name, email: "blair@example.test" },
    { name: alex.name, email: "alex@example.test" },
  ]);
  expect(result.reason).toBe(result.suggestions[0]!.reason);
  expect(result.evidence).toEqual(result.suggestions[0]!.evidence);
  expect(
    result.suggestions[0]!.evidence.every(({ kind }) => kind === "history"),
  ).toBe(true);
});

test("collects one CODEOWNERS citation per distinct affected file", async () => {
  const repo = await repository();
  await writeFile(join(repo.path, "other.ts"), "export const other = 1;\n");
  await writeFile(join(repo.path, "CODEOWNERS"), "* @example/maintainers\n");
  repo.commitAll("Declare shared ownership");
  const report = await suggestOwnersFromScan(repo.path, [
    {
      ...finding,
      locations: [
        ...finding.locations,
        { path: "./handler.ts", startLine: 4, endLine: 5 },
        { path: "other.ts" },
      ],
    },
  ]);
  const [result] = report.results;
  expect(result!.suggestions).toHaveLength(1);
  expect(result!.limitations.at(-1)).toContain("outside the committed file");
  expect(result!.evidence.map(({ matchedPath }) => matchedPath)).toEqual([
    "handler.ts",
    "other.ts",
  ]);
});

test("deduplicates citation IDs on the first model candidate", async () => {
  const repo = await repository();
  const { codex } = ownerModel((context) => {
    const suggestion = chooseAlex(context);
    suggestion.evidenceIds.push(...suggestion.evidenceIds);
    return recommend(suggestion);
  });
  const report = await suggestOwners(repo.path, [finding], { codex });
  const result = report.results[0]!;
  expect(result.status).toBe("identified");
  const ids = result.suggestions[0]!.evidence.map(({ id }) => id);
  expect(ids).toEqual([...new Set(ids)]);
  expect(result.evidence).toEqual(result.suggestions[0]!.evidence);
});

test("scan fallback ranks up to three distinct authors by committer time for ranges and file paths", async () => {
  const repo = await repository();
  const { codex, calls } = ownerModel();
  const path = "handler.ts";
  const file = join(repo.path, path);
  const base = Number(repo.git("show", "-s", "--format=%ct", "HEAD"));
  // Author dates run in the opposite direction. Repeated emails and equal
  // committer timestamps exercise deduplication and the stable tiebreaker.
  for (const [i, author] of ["zoe", "amy", "zoe", "lee"].entries()) {
    await writeFile(file, (await readFile(file, "utf8")) + author + "\n");
    execFileSync(
      "git",
      [
        "-C",
        repo.path,
        "-c",
        "user.name=" + author + i,
        "-c",
        "user.email=" + author + "@example.test",
        "commit",
        "--no-gpg-sign",
        "-qam",
        "Append source",
      ],
      {
        env: {
          ...process.env,
          GIT_AUTHOR_DATE: String(base - i - 10) + " +0000",
          GIT_COMMITTER_DATE: String(base + Math.min(i + 1, 3)) + " +0000",
        },
      },
    );
  }
  repo.write(".mailmap", "Other <other@example.test> <lee@example.test>\n");
  repo.git("config", "mailmap.file", join(repo.path, ".mailmap"));
  const inputs = [
    [{ path }],
    [{ path, startLine: 1, endLine: 8 }],
    [{ path }, { path: "missing.ts" }],
  ].map((locations, index) => ({
    ...finding,
    findingId: String(index),
    locations,
  }));
  const report = await suggestOwnersFromScan(repo.path, inputs, { codex });
  for (const [index, kind] of ["history", "blame"].entries()) {
    expect(report.results[index]!.suggestions).toMatchObject(
      ["lee3", "zoe2", "amy1"].map((name) => ({
        owner: { name, email: name.slice(0, -1) + "@example.test" },
        evidence: [{ kind, path }],
      })),
    );
  }
  expect(report.results[2]!.suggestions).toEqual([]);
  expect(calls).toHaveLength(0);
});
