import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  copyFile,
  mkdir,
  readFile,
  readdir,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { gitText } from "../scripts/git.mjs";
import type { CompactDiscoveryCandidate } from "../src/artifact-discovery.js";
import type { ArtifactContext } from "../src/artifact-io.js";
import { bundledMcpDefine, importSource } from "./import-module.ts";
import { readJsonLines } from "./support/json.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const {
  listCodexSecurityCandidates: list,
  recordCodexSecurityDiscoveryCandidates: record,
  workbenchDiscoveryCandidatesInputSchema: input,
} = await importSource("src/artifact-discovery.ts", {
  define: bundledMcpDefine("server"),
});
const { diffCandidateSources } = await importSource(
  "src/helpers/candidate-sources.ts",
  {
    define: bundledMcpDefine("helpers"),
  },
);
const { registerCompactArtifactTools } = await importSource(
  "src/server/compact-artifact-tools.ts",
  {
    define: bundledMcpDefine("server"),
    loader: { ".md": "text" },
  },
);

const windows = process.platform === "win32";
const pluginRoot = path.resolve(import.meta.dirname, "../..");

async function fixture(
  t: TestContext,
  paths = ["src/routes.ts", "src/query.ts"],
) {
  const root = await temporaryDirectory("candidate-discovery-", true);
  t.after(() => rm(root, { recursive: true, force: true, maxRetries: 10 }));
  const repo = path.join(root, "repository");
  const scan = path.join(root, "scan");
  const dir = path.join(scan, "artifacts", "02_discovery");
  const inventory = path.join(dir, "in_scope_files.txt");
  const ledger = path.join(dir, "candidate_ledger.jsonl");
  await mkdir(repo);
  await mkdir(dir, { recursive: true });
  await writeFile(inventory, paths.join("\r\n") + "\r\n");
  async function put(name: string, value: string) {
    const file = path.join(repo, name);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, value);
  }
  const context: ArtifactContext = {
    root: scan,
    repoRoot: repo,
    layout: "scan",
  };
  return { repo, context, put, ledger, inventory };
}
async function sources(t: TestContext) {
  const fixtureState = await fixture(t);
  for (const file of ["src/routes.ts", "src/query.ts", "support/helper.ts"])
    await fixtureState.put(file, "first\nsecond\nthird\n");
  return fixtureState;
}

const candidate = {
  cwe_ids: ["CWE-89"],
  locations: [
    { path: "src/routes.ts", start_line: 1, role: "entrypoint" },
    { path: "src/query.ts", start_line: 2, role: "sink" },
  ],
  summary: "Request input reaches a query",
  evidence: "The query interpolates the request parameter",
  context: "First independent review",
};

test("discovery rejects caller-assigned identities and unusable locations", () => {
  const location = candidate.locations[0];
  for (const invalid of [
    { candidate_id: "candidate-0123456789abcdef" },
    { locations: [] },
    { locations: [{ ...location, role: "invented" }] },
    { locations: [{ ...location, start_line: 0 }] },
  ])
    assert.equal(
      input.safeParse({
        scanId: "scan",
        candidates: [{ ...candidate, ...invalid }],
      }).success,
      false,
      JSON.stringify(invalid),
    );
});

test("replacement merges independent observations while preserving distinct instances and deterministic identities", async (t) => {
  const { context, ledger } = await sources(t);
  const first = { ...candidate, cwe_ids: [" cwe-089 ", "CWE-89"] };
  const peer = {
    ...candidate,
    locations: [...candidate.locations].reverse(),
    summary: "A second review confirms the query",
    evidence: "Request data reaches the same query",
    context: "Second independent review",
  };
  const distinct = { ...candidate, instance: "sort parameter" };
  const write = (...candidates: (typeof candidate)[]) =>
    record(input.parse({ scanId: "scan", candidates }), context);
  assert.deepEqual(await write(first, peer, distinct), {
    operation: "replace",
    candidatesRecorded: 2,
  });
  const bytes = await readFile(ledger, "utf8");
  const page = await list({ limit: 1 }, context);
  assert.equal(page.rows.length, 1);
  assert.ok(page.nextCursor);
  const last = await list({ limit: 1, cursor: page.nextCursor }, context);
  assert.equal(last.rows.length, 1);
  assert.equal(last.nextCursor, undefined);
  const rows: CompactDiscoveryCandidate[] = [...page.rows, ...last.rows];
  assert.deepEqual(rows, await readJsonLines(ledger));
  assert.notEqual(rows[0].candidate_id, rows[1].candidate_id);
  const locations = candidate.locations.map((loc) => ({
    ...loc,
    end_line: loc.start_line,
  }));
  for (const row of rows) {
    assert.match(row.candidate_id, /^candidate-[a-f0-9]{16}$/);
    assert.deepEqual(row.cwe_ids, ["CWE-89"]);
    assert.deepEqual(row.locations, locations);
  }
  const merged = rows.find((row) => row.instance === undefined);
  assert.ok(merged);
  assert.equal(merged.summary, peer.summary + "\n" + first.summary);
  assert.equal(merged.evidence, peer.evidence + "\n" + first.evidence);
  assert.equal(merged.context, first.context + "\n" + peer.context);
  assert.equal(
    rows.find((row) => row.instance === distinct.instance)?.evidence,
    distinct.evidence,
  );
  await write(distinct, peer, first);
  assert.equal(await readFile(ledger, "utf8"), bytes);
  await assert.rejects(list({ cursor: "3" }, context), /cursor/);
  assert.deepEqual(await write(), {
    operation: "replace",
    candidatesRecorded: 0,
  });
  assert.deepEqual(await list({}, context), { rows: [] });
  assert.equal(await readFile(ledger, "utf8"), "");
  assert.deepEqual((await readdir(path.dirname(ledger))).sort(), [
    "candidate_ledger.jsonl",
    "in_scope_files.txt",
  ]);
});

test("normalization reports the failing row and preserves the last publication", async (t) => {
  const { context, repo, ledger, inventory } = await sources(t);
  await record({ candidates: [candidate] }, context);
  const bytes = await readFile(ledger, "utf8");
  const valid = { ...candidate, summary: "An unpublished change." };
  const missing = windows
    ? "src/missing.ts"
    : "services" + repo + "/src/missing.ts";
  for (const [file, start_line, reason] of [
    [missing, 1, /(?:ENOENT|Windows filesystem error 2).*missing\.ts/],
    ["src/routes.ts", 9, /line range 9-9 exceeds src\/routes\.ts:3/],
    ["support/helper.ts", 1, /at least one in-scope file/],
    ["../outside.ts", 1, /repository-relative path without traversal/],
  ] as const) {
    const bad = {
      ...valid,
      locations: [{ path: file, start_line, role: "sink" }],
    };
    await assert.rejects(
      record({ candidates: [valid, bad] }, context),
      (error: Error) => {
        assert.match(error.message, /candidate input row 2:/);
        assert.match(error.message, reason);
        if (!windows && file === missing)
          assert.ok(
            error.message.includes(path.join(repo, file)),
            error.message,
          );
        return true;
      },
    );
    assert.equal(await readFile(ledger, "utf8"), bytes);
  }
  await writeFile(inventory, Buffer.from([0xff]));
  await assert.rejects(
    record({ candidates: [] }, context),
    windows ? /UTF-8|encoded data/ : /in-scope file row 1:.*ENOENT/,
  );
  assert.equal(await readFile(ledger, "utf8"), bytes);
});

test("reading a malformed ledger preserves the saved bytes", async (t) => {
  const { ledger, context } = await sources(t);
  const broken = "{not-valid-json}\n";
  await writeFile(ledger, broken);
  await assert.rejects(list({}, context), /JSON|schema/);
  assert.equal(await readFile(ledger, "utf8"), broken);
});

test(
  "a linked candidate ledger cannot be read or replaced",
  { skip: windows },
  async (t) => {
    const { context, repo, ledger } = await sources(t);
    const outside = path.join(repo, "outside.jsonl");
    await record({ candidates: [candidate] }, context);
    const saved = await readFile(ledger);
    await writeFile(outside, saved);
    await rm(ledger);
    await symlink(outside, ledger);
    const unsafe = /safe|regular|symbolic|symlink/;
    await assert.rejects(list({}, context), unsafe);
    await assert.rejects(record({ candidates: [] }, context), unsafe);
    assert.deepEqual(await readFile(outside), saved);
  },
);

test(
  "source reads happen outside the request thread without a Python installation",
  { skip: windows },
  async (t) => {
    const { context, repo } = await sources(t);
    const assertOutsideScan = (file: fs.PathOrFileDescriptor) => {
      const value = String(file);
      assert.ok(
        !value.startsWith(repo) && !value.startsWith(context.root),
        value,
      );
    };
    const read = fs.readFileSync;
    const realpath = fs.realpathSync.native;
    t.mock.method(fs, "readFileSync", (...args: Parameters<typeof read>) => {
      assertOutsideScan(args[0]);
      return read(...args);
    });
    t.mock.method(
      fs.realpathSync,
      "native",
      (...args: Parameters<typeof realpath>) => {
        assertOutsideScan(args[0]);
        return realpath(...args);
      },
    );
    syncBuiltinESMExports();
    try {
      assert.deepEqual(
        await record(
          { candidates: [candidate] },
          { ...context, pythonCommand: path.join(repo, "missing-python") },
        ),
        { operation: "replace", candidatesRecorded: 1 },
      );
    } finally {
      t.mock.restoreAll();
      syncBuiltinESMExports();
    }
  },
);

type Source = [path: string, lastLine: number];
type Diff = "range" | "commit" | "working_tree";

function diffCandidate(sources: Source[]) {
  return {
    ...candidate,
    locations: sources.map(([path, end_line]) => ({
      path,
      start_line: 1,
      end_line,
      role: "sink",
    })),
  };
}

async function gitFixture(t: TestContext, paths: string[]) {
  const f = await fixture(t, paths);
  const git = (...args: string[]) => gitText(args, { cwd: f.repo }).trim();
  git("init", "-q");
  git("config", "user.name", "Fixture");
  git("config", "user.email", "fixture@example.test");
  const blob = (input: string) =>
    gitText(["hash-object", "-w", "--stdin"], { cwd: f.repo, input }).trim();
  function commit(link?: string) {
    git("add", "-A");
    if (link)
      git(
        "update-index",
        "--add",
        "--cacheinfo",
        "120000," + blob("support.ts") + "," + link,
      );
    git("commit", "-qm", "sources");
    return git("rev-parse", "HEAD");
  }
  const remove = (file: string) => rm(path.join(f.repo, file));
  function select(
    kind: Diff,
    baseRevision: string,
    headRevision = baseRevision,
  ) {
    return {
      ...f.context,
      pluginRoot,
      mode: "diff",
      pythonCommand: path.join(f.repo, "missing-python"),
      targetContract: { diffTarget: { kind, baseRevision, headRevision } },
    };
  }
  const write = (context: ArtifactContext, locations: Source[]) =>
    record({ candidates: [diffCandidate(locations)] }, context);

  async function checkCompactWrite(
    context: ArtifactContext,
    sources: Source[],
    digest: string,
  ) {
    const accepted = await readFile(f.ledger);
    // Digests captured from the Python-backed writer for these synthetic fixtures.
    assert.equal(createHash("sha256").update(accepted).digest("hex"), digest);
    const fresh = await fixture(t);
    await copyFile(f.inventory, fresh.inventory);
    await recordWithCompactServer(
      { ...context, root: fresh.context.root },
      sources,
    );
    assert.deepEqual(await readFile(fresh.ledger), accepted);
  }
  async function reject(
    context: ArtifactContext,
    locations: Source[],
    reason: RegExp,
  ) {
    const before = await readFile(f.ledger);
    await assert.rejects(write(context, locations), reason);
    assert.deepEqual(await readFile(f.ledger), before);
  }
  return {
    ...f,
    git,
    commit,
    select,
    remove,
    write,
    reject,
    blob,
    checkCompactWrite,
  };
}

test("revision diffs use the selected head and deleted base blobs after the checkout changes", async (t) => {
  const {
    git,
    repo,
    commit,
    put,
    remove,
    select,
    write,
    reject,
    checkCompactWrite,
  } = await gitFixture(t, ["deleted.ts", "changed.ts", "added.ts"]);
  await put("deleted.ts", "one\rtwo\r\nthree\nfour");
  await put("changed.ts", "one\ntwo\n");
  await put("support.ts", "one\n");
  await put("empty.ts", "");
  const base = commit("base-link.ts");
  await remove("deleted.ts");
  await put("changed.ts", "one\ntwo\nthree\n");
  await put("added.ts", "one\ntwo\n");
  const head = commit("head-link.ts");
  await remove("added.ts");
  await remove("support.ts");
  await put("changed.ts", "now one line\n");
  await put("unrelated.ts", "only in the checkout\n");
  if (windows) {
    git("mv", "changed.ts", "temporary.ts");
    git("mv", "temporary.ts", "CHANGED.ts");
  }
  commit();
  const selected: Source[] = [
    ["added.ts", 2],
    ["changed.ts", 3],
    ["deleted.ts", 4],
    ["support.ts", 1],
  ];
  const range = select("range", base, head);
  for (const scan of [select("commit", base, head), range]) {
    assert.deepEqual(
      await write(
        scan,
        windows
          ? [
              ["added.ts", 2],
              ["./CHANGED.ts", 3],
              [".\\DELETED.TS", 4],
              [".//./SUPPORT.TS", 1],
            ]
          : selected,
      ),
      { operation: "replace", candidatesRecorded: 1 },
    );
    assert.deepEqual(
      (await list({}, scan)).rows[0].locations,
      selected.map(([path, end_line]) => ({
        path,
        start_line: 1,
        end_line,
        role: "sink",
      })),
    );
    await checkCompactWrite(
      scan,
      selected,
      "1950a5857ef554db33e78dc8207232f31b75b6f0a89bafc72ce28fd3f3966e2a",
    );
  }
  const changed: Source = ["changed.ts", 1];
  // Each invalid location has an eligible companion so scope rejection cannot mask it.
  for (const [bad, reason] of [
    ["base-link.ts", /no selected source|expected a regular file/],
    ["empty.ts", /line range 1-1 exceeds empty.ts:0/],
    ["head-link.ts", /no selected source|expected a regular file/],
    [windows ? "UNRELATED.TS" : "unrelated.ts", /no selected source/],
  ] as const)
    await reject(range, [changed, [bad, 1]], reason);
  for (const [file, limit] of selected) {
    await reject(range, [changed, [file, limit + 1]], /line range/);
  }
  await reject(range, [["support.ts", 1]], /at least one in-scope/);
  await reject(
    range,
    [[path.join(repo, "changed.ts"), 1]],
    /candidate input row 1: path: expected a repository-relative path without traversal/,
  );
  await reject(
    select("range", "missing-revision", head),
    [changed],
    /fatal: (?:ambiguous argument|bad revision)/,
  );
});

test("working diffs distinguish live sources from deleted, ignored and metadata paths", async (t) => {
  const files = ["changed.ts", "directory.ts", "ignored.ts"];
  const {
    repo,
    git,
    put,
    remove,
    select,
    commit,
    write,
    reject,
    checkCompactWrite,
  } = await gitFixture(t, files);
  const metadata = [".svn/entries", "nested/.svn/entries"];
  const support = ".svn-backup/support.ts";
  for (const file of [...files, ...metadata, support])
    await put(file, "original\nsource\n");
  const base = commit();
  await put(base, "revision-named file");
  await put("changed.ts", "live\n");
  await remove("directory.ts");
  await mkdir(path.join(repo, "directory.ts"));
  git("rm", "--cached", "ignored.ts");
  await put("ignored.ts", "replacement\n");
  await put(".git/info/exclude", "ignored.ts\n");
  git("rm", "--", metadata[0]!);
  await remove(metadata[1]!);
  await remove(support);
  const scan = select("working_tree", base);
  const sources: Source[] = [
    ["changed.ts", 1],
    [windows ? ".\\DIRECTORY.TS" : "directory.ts", 2],
    [windows ? "./IGNORED.ts" : "ignored.ts", 2],
    [support, 2],
  ];
  await write(scan, sources);
  await checkCompactWrite(
    scan,
    sources,
    "16310cfd1e75b2df7efc0b5d4da7435e54ef564fceb5f94bad2970530193093d",
  );
  const saved = (await list({}, scan)).rows[0].locations;
  assert.deepEqual(
    saved.map(({ path }: { path: string }) => path),
    [support, ...files],
  );
  for (const file of metadata)
    await reject(
      scan,
      [
        ["changed.ts", 1],
        [file, 1],
      ],
      /ENOENT|Windows filesystem error [23]/,
    );
  for (const [file, limit] of sources)
    await reject(
      scan,
      [
        ["changed.ts", 1],
        [file, limit + 1],
      ],
      /line range/,
    );
  // An ignored replacement can also be a link outside the repository.
  await remove("ignored.ts");
  await symlink(scan.root, path.join(repo, "ignored.ts"), "junction");
  await write(scan, sources);
  for (const fold of [false, true]) {
    const found = await diffCandidateSources(
      repo,
      scan.targetContract.diffTarget,
      [],
      ["IGNORED.TS"],
      fold,
    );
    assert.deepEqual(
      found.get("IGNORED.TS"),
      fold ? { path: "ignored.ts", lineCount: 2 } : undefined,
    );
  }
});

async function recordWithCompactServer(
  context: ArtifactContext,
  sources: Source[],
) {
  const scanId = "11111111-1111-4111-8111-111111111111";
  const identity = { name: "synthetic-diff", version: "1.0.0" };
  const server = new McpServer(identity);
  registerCompactArtifactTools(server, {
    pluginRoot,
    resolveScanRoot: async () => context.root,
    threadIdFromExtra: () => undefined,
    runWorkbench: async (args: string[]) => {
      assert.equal(args[0], "get-scan");
      return {
        scanId,
        scanDir: context.root,
        targetPath: context.repoRoot,
        contract: context.targetContract,
        status: "running",
        mode: "diff",
      };
    },
  });
  const client = new Client(identity);
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const original = process.env.CODEX_SECURITY_PYTHON_COMMAND;
  try {
    process.env.CODEX_SECURITY_PYTHON_COMMAND = context.pythonCommand!;
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    const record = (candidates: unknown[]) =>
      client.callTool({
        name: "record_codex_security_discovery_candidates",
        arguments: { scanId, candidates },
      });
    const candidate = diffCandidate(sources);
    const accepted = await record([candidate]);
    assert.notEqual(accepted.isError, true, JSON.stringify(accepted.content));
    const [path, limit] = sources[0]!;
    const rejected = await record([
      candidate,
      diffCandidate([[path, limit + 1]]),
    ]);
    assert.equal(rejected.isError, true);
    assert.match(
      JSON.stringify(rejected.content),
      /candidate input row 2: line range/,
    );
  } finally {
    if (original === undefined)
      delete process.env.CODEX_SECURITY_PYTHON_COMMAND;
    else process.env.CODEX_SECURITY_PYTHON_COMMAND = original;
    await client.close();
    await server.close();
  }
}

test("case aliases match the selected tree only when unambiguous", async (t) => {
  const { repo: repository, git, put, commit, blob } = await gitFixture(t, []);
  await put("Support.ts", "support\nsecond\n");
  git("config", "core.ignorecase", "false");
  const baseRevision = commit();
  for (const [name, mode, contents] of [
    ["Foo.ts", "100644", "upper\n"],
    ["foo.ts", "100644", "lower\nsecond\nthird\n"],
    ["folder/file.ts", "100644", "nested\n"],
    ["link.ts", "120000", "Support.ts"],
  ]) {
    git(
      "update-index",
      "--add",
      "--cacheinfo",
      `${mode},${blob(contents)},${name}`,
    );
  }
  git("commit", "-qm", "selected tree");
  const headRevision = git("rev-parse", "HEAD");
  await rm(path.join(repository, "Support.ts"));
  git("update-index", "--force-remove", "Support.ts", "Foo.ts");
  git("commit", "-qm", "later tree");
  await writeFile(path.join(repository, "foo.ts"), "later content\n");
  const target = { kind: "range", baseRevision, headRevision };
  const missing = { error: "missing" };
  for (const fold of [false, true]) {
    const requested = [
      "Foo.ts",
      "foo.ts",
      "FOO.ts",
      "SUPPORT.TS",
      "./SUPPORT.TS",
      "LINK.TS",
      "FOLDER",
    ];
    const sources = await diffCandidateSources(
      repository,
      target,
      ["folder/file.ts"],
      requested,
      fold,
    );
    assert.deepEqual(sources.get("folder/file.ts"), { path: "folder/file.ts" });
    assert.deepEqual(sources.get("Foo.ts"), { path: "Foo.ts", lineCount: 1 });
    assert.deepEqual(sources.get("foo.ts"), { path: "foo.ts", lineCount: 3 });
    assert.deepEqual(sources.get("FOO.ts"), missing);
    for (const name of ["SUPPORT.TS", "./SUPPORT.TS"])
      assert.deepEqual(
        sources.get(name),
        fold ? { path: "Support.ts", lineCount: 2 } : missing,
      );
    for (const name of ["LINK.TS", "FOLDER"])
      assert.deepEqual(
        sources.get(name),
        fold ? { error: "not_file" } : missing,
      );
  }
});

test("working diffs read the base below a replaced parent directory", async (t) => {
  const name = "nested/source.ts";
  const { repo, git, put, commit, select, write, reject } = await gitFixture(
    t,
    [name],
  );
  await put(name, "base line one\nbase line two\n");
  const base = commit();
  await put(name, "changed\n");
  const scan = select("working_tree", base, commit());
  git("update-index", "--skip-worktree", name);
  const parent = path.join(repo, "nested");
  await rm(parent, { recursive: true });
  await writeFile(path.join(scan.root, "source.ts"), "\0binary");
  await symlink(scan.root, parent, "junction");
  await write(scan, [[name, 2]]);
  await reject(scan, [[name, 3]], /line range/);
});

test("blob line counts follow Git replacement settings", async (t) => {
  const { git, put, commit, blob, select, write, reject } = await gitFixture(
    t,
    ["added.ts"],
  );
  await put("base.ts", "");
  const base = commit();
  await put("added.ts", "one\n");
  const scan = select("range", base, commit());
  git("replace", git("rev-parse", "HEAD:added.ts"), blob("\0binary\nlines\n"));
  const previous = process.env.GIT_NO_REPLACE_OBJECTS;
  try {
    delete process.env.GIT_NO_REPLACE_OBJECTS;
    await write(scan, [["added.ts", 2]]);
    await reject(scan, [["added.ts", 3]], /line range/);
    process.env.GIT_NO_REPLACE_OBJECTS = "1";
    await write(scan, [["added.ts", 1]]);
    await reject(scan, [["added.ts", 2]], /line range/);
  } finally {
    if (previous === undefined) delete process.env.GIT_NO_REPLACE_OBJECTS;
    else process.env.GIT_NO_REPLACE_OBJECTS = previous;
  }
});

test("working diffs use the deleted rename source when the destination is missing or excluded", async (t) => {
  for (const kind of ["live", "missing", "metadata"]) {
    const dest = kind === "metadata" ? ".svn/new.ts" : "new.ts";
    const { repo, git, put, remove, commit, select, write, reject } =
      await gitFixture(t, ["old.ts", dest]);
    await put("old.ts", "historical text\n");
    const scan = select("working_tree", commit());
    git("config", "diff.renames", "true");
    await mkdir(path.dirname(path.join(repo, dest)), { recursive: true });
    git("mv", "old.ts", dest);
    if (kind === "missing") {
      git("update-index", "--skip-worktree", dest);
      await remove(dest);
    }
    if (kind === "live") {
      await write(scan, [[dest, 1]]);
      await reject(scan, [["old.ts", 1]], /ENOENT/);
    } else await write(scan, [["old.ts", 1]]);
  }
});

test(
  "the Windows worker honors mixed-case Git search paths and overrides",
  { skip: !windows },
  async (t) => {
    const { put, select, commit, write, reject } = await gitFixture(t, [
      "file.ts",
    ]);
    await put("file.ts", "source\n");
    const scan = select("working_tree", commit());
    const path = process.env.PATH!;
    const saved = Object.entries(process.env).filter(([name]) =>
      /^(path|codex_security_git)$/iu.test(name),
    );
    delete process.env.PATH;
    delete process.env.CODEX_SECURITY_GIT;
    try {
      process.env.Path = path;
      await write(scan, [["file.ts", 1]]);
      process.env.Codex_Security_Git = "";
      await reject(scan, [["file.ts", 1]], /Git exited with status 127/);
    } finally {
      delete process.env.Path;
      delete process.env.Codex_Security_Git;
      for (const [key, value] of saved) process.env[key] = value;
    }
  },
);
