import assert from "node:assert/strict";
import fs from "node:fs";
import {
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
import { replaceEnvironment } from "./support/fake-codex-source.ts";
import { readJsonLines } from "./support/json.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const {
  listCodexSecurityCandidates: list,
  recordCodexSecurityDiscoveryCandidates: record,
  workbenchDiscoveryCandidatesInputSchema: input,
} = await importSource("src/artifact-discovery.ts", {
  define: bundledMcpDefine("server"),
});
const windows = process.platform === "win32";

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
  "source reads happen outside the request thread",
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
        // The bound inventory reader checks the root directory's identity.
        if (String(args[0]) !== context.root) assertOutsideScan(args[0]);
        return realpath(...args);
      },
    );
    syncBuiltinESMExports();
    try {
      assert.deepEqual(await record({ candidates: [candidate] }, context), {
        operation: "replace",
        candidatesRecorded: 1,
      });
    } finally {
      t.mock.restoreAll();
      syncBuiltinESMExports();
    }
  },
);

type Source = [path: string, lastLine: number];
type Diff = "range" | "commit" | "working_tree";

async function gitFixture(t: TestContext, paths: string[]) {
  const f = await fixture(t, paths);
  const git = (...args: string[]) => gitText(args, { cwd: f.repo }).trim();
  git("init", "-q");
  git("config", "user.name", "Fixture");
  git("config", "user.email", "fixture@example.test");
  function commit(link?: string) {
    git("add", "-A");
    if (link) {
      const blob = gitText(["hash-object", "-w", "--stdin"], {
        cwd: f.repo,
        input: "support.ts",
      }).trim();
      git(
        "update-index",
        "--add",
        "--cacheinfo",
        "120000," + blob + "," + link,
      );
    }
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
      mode: "diff",
      targetContract: { diffTarget: { kind, baseRevision, headRevision } },
    };
  }
  const write = (context: ArtifactContext, locations: Source[]) =>
    record(
      {
        candidates: [
          {
            ...candidate,
            locations: locations.map(([path, end_line]) => ({
              path,
              start_line: 1,
              end_line,
              role: "sink",
            })),
          },
        ],
      },
      context,
    );
  async function reject(
    context: ArtifactContext,
    locations: Source[],
    reason: RegExp,
  ) {
    const before = await readFile(f.ledger);
    await assert.rejects(write(context, locations), reason);
    assert.deepEqual(await readFile(f.ledger), before);
  }
  return { ...f, git, commit, select, remove, write, reject };
}

test("diff selection and normalization use the same inventory snapshot", async (t) => {
  const { put, commit, select, inventory, reject } = await gitFixture(t, [
    "selected.ts",
  ]);
  await put("selected.ts", "source\n");
  await put("other.ts", "other\n");
  const scan = select("working_tree", commit());
  const item = {
    ...candidate,
    get locations() {
      // Simulate a refresh after diff selection has read the inventory.
      fs.writeFileSync(inventory, "other.ts\n");
      return [{ path: "selected.ts", start_line: 1, role: "sink" }];
    },
  };
  await record({ candidates: [item] }, scan);
  await reject(scan, [["selected.ts", 1]], /at least one in-scope/);
});

test("revision diffs use the selected head and deleted base blobs after the checkout changes", async (t) => {
  const { git, repo, commit, put, remove, select, write, reject } =
    await gitFixture(t, ["deleted.ts", "changed.ts", "added.ts"]);
  await put("deleted.ts", "one\rtwo\r\nthree\nfour");
  await put("changed.ts", "one\ntwo\n");
  await put("support.ts", "one\n");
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
  }
  const changed: Source = ["changed.ts", 1];
  // Each invalid location has an eligible companion so scope rejection cannot mask it.
  for (const [bad, reason] of [
    ["base-link.ts", /no selected source|expected a regular file/],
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

  // A missing Git executable must not make revision scans read the checkout.
  t.after(
    replaceEnvironment({ CODEX_SECURITY_GIT: path.join(repo, "missing-git") }),
  );
  await reject(range, [changed], /Git exited with status 127/);
  const localGit = path.join(repo, windows ? "git.exe" : "git");
  await writeFile(localGit, "#!/bin/sh\nexit 1\n", { mode: 0o755 });
  process.env.CODEX_SECURITY_GIT = localGit;
  await reject(range, [changed], /must stay outside the protected repository/);
});

test("working diffs distinguish live sources from deleted, ignored and metadata paths", async (t) => {
  const files = ["changed.ts", "directory.ts", "ignored.ts"];
  const { repo, git, put, remove, select, commit, write, reject } =
    await gitFixture(t, files);
  const metadata = [".svn/entries", "nested/.svn/entries"];
  const support = ".svn-backup/support.ts";
  for (const file of [...files, ...metadata, support])
    await put(file, "original\nsource\n");
  const base = commit();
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
  const saved = (await list({}, scan)).rows[0].locations;
  assert.deepEqual(
    saved.map(({ path }: { path: string }) => path),
    [support, ...files],
  );
  const diffTarget = {
    ...scan.targetContract.diffTarget,
    kind: ["working_tree"],
  };
  await reject(
    { ...scan, targetContract: { diffTarget } },
    [["changed.ts", 1]],
    /discovery candidates: the diff scan has an invalid authoritative change set/,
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
});
