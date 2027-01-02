/** Exercise source-scope capture and preview against an isolated Git repository. */
import { gitFixtureEnv } from "./support/git-fixture.mjs";
import assert from "node:assert/strict";
import childProcess, { execFileSync, spawnSync } from "node:child_process";
import { hash, randomUUID } from "node:crypto";
import {
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { beforeEach, test } from "node:test";
import {
  workbenchArgs,
  type WorkbenchFields,
} from "../src/workbench-arguments.ts";
import { importSource, syncBuiltinMocks } from "./import-module.ts";
import { replaceEnvironment } from "./support/environment.ts";
import { workbenchPath } from "./support/commands.ts";
import {
  applyMigrations,
  migrationsThrough,
} from "./workbench-database-fixture.ts";

const { captureSourceScopes } = (await importSource(
  "src/workbench/source-scopes.ts",
)) as typeof import("../src/workbench/source-scopes.ts");
const { cleanWorktreeDigest, scanSource } = (await importSource(
  "src/workbench/scan-source.ts",
)) as typeof import("../src/workbench/scan-source.ts");
type Scan = Parameters<typeof scanSource>[0];

// The tests run serially because Git reads process-wide settings.
let root: string;
let repo: string;
beforeEach((t) => {
  if (!("after" in t)) return;
  root = realpathSync(mkdtempSync(join(tmpdir(), "source-scopes-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  // Git for Windows requires an actual file for the isolated global config.
  const config = join(root, "global.gitconfig");
  writeFileSync(config, "", { flag: "wx" });
  t.after(
    replaceEnvironment({
      GIT_CONFIG_GLOBAL: config,
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_NO_REPLACE_OBJECTS: undefined,
      GIT_REPLACE_REF_BASE: undefined,
    }),
  );
  repo = join(root, "repository");
  mkdirSync(repo);
  git("init", "--quiet");
});

const git = (...args: string[]) => runGit(args);
function runGit(args: string[], input?: string) {
  return execFileSync(
    "git",
    [
      "-c",
      "user.name=Example",
      "-c",
      "user.email=example@example.invalid",
      "-c",
      "commit.gpgsign=false",
      ...args,
    ],
    {
      cwd: repo,
      input,
      encoding: "utf8",
      stdio: "pipe",
      env: {
        ...gitFixtureEnv(),
        GIT_CONFIG_GLOBAL: process.env.GIT_CONFIG_GLOBAL,
        GIT_REPLACE_REF_BASE: process.env.GIT_REPLACE_REF_BASE,
      },
    },
  ).trim();
}
function write(name: string, content: string) {
  const path = join(repo, name);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
}
function commit() {
  git("add", "--all");
  git("commit", "--quiet", "-m", "Synthetic fixture");
  return git("rev-parse", "HEAD");
}

function scan(
  revision: string,
  paths: string[],
  target = repo,
  root = repo,
): Scan {
  const scopes = captureSourceScopes("git", root, target, revision, paths);
  return {
    revision,
    path: target,
    scope: paths.length === 1 ? paths[0] : ".",
    generation: null,
    snapshot: cleanWorktreeDigest,
    mode: "standard",
    diff: null,
    scopes: JSON.stringify(scopes),
    recipe: JSON.stringify({ target: { kind: "paths", paths } }),
  };
}
const legacy = (record: Scan) => ({ ...record, scopes: null });
const records = (record: Scan) => JSON.parse(record.scopes!).scopes;
const source = (scan: Scan, root = repo) =>
  scanSource(scan, () => ({ git: "git", root }));
const location = (path: string, role: string | null = null) => ({
  path,
  startLine: 1,
  endLine: 1,
  role,
});
const excerpt = (scan: Scan, path: string, root = repo) =>
  source(scan, root).excerpt([location(path)]);

function command(
  name: string,
  fields: WorkbenchFields,
  options: { fail?: boolean; env?: NodeJS.ProcessEnv } = {},
) {
  const args = workbenchArgs(name, fields);
  const result = spawnSync(process.execPath, [workbenchPath, ...args], {
    encoding: "utf8",
    env: {
      ...process.env,
      ...options.env,
      CODEX_HOME: join(root, "codex-home"),
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
    },
  });
  if (result.error) throw result.error;
  if (options.fail) {
    assert.notEqual(result.status, 0);
    return result.stderr;
  }
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

function savedScan(id: string | null = null) {
  const db = new DatabaseSync(join(root, "state", "workbench.sqlite3"));
  try {
    const rows = db
      .prepare(
        `SELECT id, target_revision AS revision, target_path AS path,
      scope, repository_generation AS generation, target_snapshot_digest AS snapshot,
      mode,diff_target_kind AS diff, source_scopes_json AS scopes, recipe_json AS recipe
      FROM scans WHERE ? IS NULL OR id=?`,
      )
      .all(id, id);
    assert.equal(rows.length, 1);
    return rows[0] as unknown as Scan & { id: string };
  } finally {
    db.close();
  }
}

function register(
  target: object,
  extra: object = {},
  env: NodeJS.ProcessEnv = {},
) {
  const recipe = { config: {}, mode: "standard", repository: repo, target };
  const result = command(
    "register-cli-scan",
    {
      repository: repo,
      scanDir: mkdtempSync(join(root, "cli-scan-")),
      recipeJson: JSON.stringify({ ...recipe, ...extra }),
    },
    { env },
  );
  const record = savedScan(result.scanId);
  return { record, result, recipe };
}

test("source-scope upgrade rolls back conflicting history and preserves version-42 scans", () => {
  const path = join(root, "workbench.sqlite3");
  function migrate(run = applyMigrations) {
    const writer = new DatabaseSync(path);
    try {
      run(writer);
      writer.exec("BEGIN; ROLLBACK");
    } finally {
      writer.close();
    }
  }

  migrate((db) => applyMigrations(db, migrationsThrough(42)));
  const db = new DatabaseSync(path, { enableForeignKeyConstraints: false });
  try {
    const timestamp = "2026-08-01T00:00:00Z";
    db.prepare(
      `INSERT INTO scans (id, workspace_id, target_path, target_revision, scope, mode, scan_dir,
                       status, phase, started_at, created_at, updated_at)
     VALUES ('synthetic-scan', 'synthetic-workspace', 'synthetic-target', 'synthetic-revision',
             '.', 'standard', 'synthetic-output', 'complete', 'reporting', ?, ?, ?)`,
    ).run(timestamp, timestamp, timestamp);
    const snapshot = () => ({
      history: db
        .prepare("SELECT * FROM schema_migrations ORDER BY version")
        .all(),
      scans: db.prepare("SELECT * FROM scans").all(),
      schema: db
        .prepare("SELECT name, sql FROM sqlite_schema ORDER BY name")
        .all(),
    });

    const original = snapshot();
    assert.equal(original.history.at(-1)?.version, 42);
    db.prepare(
      "INSERT INTO schema_migrations VALUES (43, 'unrelated migration', ?)",
    ).run(timestamp);
    const conflicting = snapshot();
    migrate((writer) =>
      assert.throws(
        () => applyMigrations(writer),
        /unsupported source-scope migration history/,
      ),
    );
    assert.deepEqual(snapshot(), conflicting);
    db.exec("DELETE FROM schema_migrations WHERE version = 43");
    assert.deepEqual(snapshot(), original);

    migrate();
    const upgraded = snapshot();
    assert.deepEqual(
      upgraded.history.slice(0, original.history.length),
      original.history,
    );
    const names = new Map(
      upgraded.history.map((row) => [row.version, row.name]),
    );
    assert.equal(names.get(43), "preserve severity assessments per scan");
    assert.equal(names.get(50), "persist authorized source excerpt scopes");
    assert.equal(upgraded.scans.length, 1);
    assert.partialDeepStrictEqual(upgraded.scans[0], {
      ...original.scans[0],
      target_id:
        "target_sha256_" + hash("sha256", "local-workspace\0synthetic-target"),
      source_scopes_json: null,
    });
    migrate();
    assert.deepEqual(snapshot(), upgraded);
  } finally {
    db.close();
  }
});

test("reads only the immutable source objects selected for the scan", (t) => {
  for (const [path, content] of Object.entries({
    "src/public.ts": "public source",
    "src/support.ts": "support source",
    "src/nested/child.ts": "nested source",
    "private/secret.ts": "private source",
    "selected.ts": "selected file",
  }))
    write(path, content + "\n");
  const revision = commit();
  const selected = scan(revision, ["src"]);
  const multiple = scan(revision, ["src", "selected.ts"]);
  const old = legacy(multiple);
  const kinds = (paths: string[]) => ({
    ...old,
    recipe: JSON.stringify({
      ...JSON.parse(old.recipe!),
      _codexSecurityFileScopes: paths,
    }),
  });
  for (const record of [
    selected,
    legacy(selected),
    multiple,
    kinds(["selected.ts"]),
  ]) {
    assert.equal(excerpt(record, "src/public.ts"), "1  public source");
    assert.equal(excerpt(record, "private/secret.ts"), null);
  }
  for (const record of [multiple, old, kinds(["selected.ts"])]) {
    assert.equal(excerpt(record, "selected.ts"), "1  selected file");
    assert.equal(excerpt(record, "selected.ts/private.ts"), null);
  }
  assert.equal(
    excerpt({ ...old, recipe: null, snapshot: null }, "private/secret.ts"),
    "1  private source",
  );
  assert.equal(
    excerpt({ ...multiple, recipe: selected.recipe }, "selected.ts"),
    null,
  );
  for (const path of ["src/public.ts", "selected.ts"])
    assert.equal(excerpt(kinds(["src"]), path), null);
  for (const path of ["src/../src/public.ts", join(repo, "src/public.ts")])
    assert.equal(excerpt(selected, path), null);
  for (const record of [scan(revision, []), { ...selected, snapshot: "dirty" }])
    assert.equal(excerpt(record, "src/public.ts"), null);
  assert.equal(
    source(selected).excerpt([
      location("private/secret.ts", "root_control"),
      location("src/support.ts", "evidence:root_control"),
      location("src/public.ts", "root_control"),
    ]),
    "1  public source",
  );

  unlinkSync(join(repo, "selected.ts"));
  write("selected.ts/private.ts", "replacement private source\n");
  assert.equal(excerpt(multiple, "selected.ts"), "1  selected file");
  assert.equal(excerpt(multiple, "selected.ts/private.ts"), null);
  rmSync(join(repo, "src/nested"), { recursive: true });
  symlinkSync(root, join(repo, "src/nested"), "junction");
  assert.equal(excerpt(selected, "src/nested/child.ts"), null);
  rmSync(join(repo, "src"), { recursive: true });
  assert.equal(excerpt(selected, "src/nested/child.ts"), "1  nested source");

  const spy = t.mock.method(childProcess, "execFileSync");
  syncBuiltinMocks(t);
  assert.equal(excerpt(selected, "src/public.ts"), "1  public source");
  for (const operation of ["ls-tree", "cat-file"]) {
    const reads = spy.mock.calls.filter(
      ({ arguments: [, args] }) =>
        Array.isArray(args) && args.includes(operation),
    );
    assert.ok(reads.length, operation);
    for (const {
      arguments: [, , options],
    } of reads) {
      const env = (options as { env: NodeJS.ProcessEnv }).env;
      assert.equal(env.GIT_NO_LAZY_FETCH, "1");
      assert.equal(env.GIT_ALLOW_PROTOCOL, "");
      assert.equal(env.GIT_NO_REPLACE_OBJECTS, "1");
    }
  }
  spy.mock.mockImplementation(() => {
    throw Error("Unavailable object");
  });
  assert.equal(excerpt(selected, "src/public.ts"), null);
});

test("reads saved objects after replacement refs change", () => {
  for (const group of ["selected", "private"]) {
    write(group + ".ts", group + " source\n");
    write(group + "/public.ts", group + " directory\n");
  }
  const revision = commit();
  const files = scan(revision, ["selected.ts"]),
    dirs = scan(revision, ["selected"]);
  for (const suffix of [".ts", ""]) {
    git(
      "replace",
      git("rev-parse", "HEAD:selected" + suffix),
      git("rev-parse", "HEAD:private" + suffix),
    );
  }
  assert.equal(excerpt(files, "selected.ts"), "1  selected source");
  assert.equal(excerpt(dirs, "selected/public.ts"), "1  selected directory");
  assert.deepEqual(records(scan(revision, ["selected.ts", "selected"])), []);
});

test("avoids working-tree filters when registering a committed-ref scan", () => {
  write("tracked.ts", "synthetic source\n");
  write(".gitattributes", "tracked.ts filter=scope_probe\n");
  const revision = commit();
  const blob = (text: string) => runGit(["hash-object", "-w", "--stdin"], text);
  git("replace", blob("first"), blob("second"));
  const marker = join(root, "filter-executed");
  const helper = join(root, "filter.mjs");
  writeFileSync(
    helper,
    `import {writeFileSync} from "node:fs";
    writeFileSync(process.env.SYNTHETIC_FILTER_MARKER,process.env.GIT_CONFIG_VALUE_0 ?? "");
    process.stdin.pipe(process.stdout);`,
  );
  git(
    "config",
    "filter.scope_probe.clean",
    `node "${helper.replaceAll("\\", "/")}"`,
  );
  utimesSync(join(repo, "tracked.ts"), 0, 0);
  const { record, recipe } = register(
    { kind: "refs", paths: [], base: revision, head: revision },
    {},
    {
      GIT_CONFIG_COUNT: "1",
      GIT_CONFIG_KEY_0: "http.extraHeader",
      GIT_CONFIG_VALUE_0: "SYNTHETIC_GIT_CREDENTIAL",
      SYNTHETIC_FILTER_MARKER: marker,
    },
  );
  assert.equal(existsSync(marker), false);
  assert.deepEqual(records(record), []);
  assert.deepEqual(JSON.parse(record.recipe!), {
    ...recipe,
    _codexSecurityHostedScanId: null,
  });
  assert.deepEqual(
    command("get-scan-recipe", { scanId: record.id }).recipe,
    recipe,
  );
});

test("omits source authority when replacement refs changed the scanned tree", () => {
  write("src/public.ts", "historical source\n");
  write("src/removed.ts", "historical-only source\n");
  const historical = commit();
  write("src/public.ts", "scanned source\n");
  unlinkSync(join(repo, "src/removed.ts"));
  const replacement = commit();
  git("reset", "--hard", historical);
  for (const ref of ["refs/replace/", "refs/synthetic-replacements/"]) {
    process.env.GIT_REPLACE_REF_BASE = ref;
    git("replace", historical, replacement);
    git("reset", "--hard", historical);
    assert.equal(git("status", "--porcelain"), "");
    assert.equal(existsSync(join(repo, "src/removed.ts")), false);
    const record = scan(historical, ["src"]);
    assert.deepEqual(records(record), []);
    assert.equal(excerpt(record, "src/removed.ts"), null);
    assert.equal(excerpt(legacy(record), "src/removed.ts"), null);
    git("replace", "--delete", historical);
  }
});

test("indexes Git names once for large explicit scope lists", (t) => {
  const selected = Array.from({ length: 256 }, (_, i) => "source-" + i + ".ts");
  for (const name of selected) write(name, "synthetic source\n");
  const revision = commit();
  const spy = t.mock.method(childProcess, "execFileSync");
  syncBuiltinMocks(t);
  assert.equal(records(scan(revision, selected)).length, selected.length);
  const indexes = spy.mock.calls.filter(
    ({ arguments: [, args] }) =>
      Array.isArray(args) && args.includes("ls-tree"),
  );
  assert.equal(indexes.length, 1);
});

test("selects source excerpts from the displayed finding locations", async () => {
  const { previewLocations, locationLimit } = (await importSource(
    "src/workbench/finding-result.ts",
  )) as typeof import("../src/workbench/finding-result.ts");
  const paths = Array.from(
    { length: 9 },
    (_, i) => "selected/location" + i + ".ts",
  );
  paths.forEach((path, i) => write(path, "source " + i + "\n"));
  const record = scan(commit(), ["selected"]);
  const sites = paths.map((path, i) =>
    location(path, i === 8 ? "evidence:root_control" : "evidence"),
  );
  const result = previewLocations(
    source(record),
    sites.slice(0, locationLimit),
  )!;
  assert.deepEqual(
    result.locations.map((item) => item.path),
    paths.slice(0, 8),
  );
  assert.equal(result.sourceExcerpt, "1  source 0");
});

test("rejects source scope through a selected directory link", () => {
  write(".gitignore", "/selected/link\n");
  write("selected/public.ts", "selected source\n");
  write("private/secret.ts", "private source\n");
  const revision = commit();
  symlinkSync(join(repo, "private"), join(repo, "selected/link"), "junction");
  assert.equal(git("status", "--porcelain"), "");
  const paths = ["selected/link"];
  const { record, result, recipe } = register({ kind: "paths", paths });
  assert.deepEqual(result.contract.scope.requiredIncludePaths, paths);
  assert.equal(record.snapshot, cleanWorktreeDigest);
  assert.deepEqual(JSON.parse(record.recipe!), recipe);
  for (const selected of [
    record,
    scan(revision, ["selected/link/secret.ts"]),
  ]) {
    assert.deepEqual(records(selected), []);
    assert.equal(excerpt(selected, "private/secret.ts"), null);
  }
  assert.equal(
    excerpt(scan(revision, ["private"]), "private/secret.ts"),
    "1  private source",
  );
});

test("omits stale committed excerpts for working-tree diff scans", () => {
  write("source.ts", "old committed source\n");
  const revision = commit();
  write("source.ts", "new working-tree source\n");
  const target = {
    kind: "working_tree",
    paths: [],
    base: revision,
    head: revision,
  };
  const { record } = register(target);
  assert.deepEqual(records(record), []);
  assert.equal(excerpt(record, "source.ts"), null);
  assert.equal(excerpt(legacy(record), "source.ts"), null);
  const range = register({ ...target, kind: "refs" }).record;
  assert.equal(excerpt(range, "source.ts"), "1  old committed source");
});

test("rejects unsafe finding locations before invoking Git", () => {
  write("source.ts", "selected source\n");
  const record = scan(commit(), ["."]);
  write("../outside/source.ts", "outside source\n");
  symlinkSync(join(root, "outside"), join(repo, "escaped"), "junction");
  let reads = 0;
  const selected = scanSource(record, () => {
    reads++;
    return { git: "git", root: repo };
  });
  for (const path of [
    "../outside/source.ts",
    join(root, "outside/source.ts"),
    "escaped/source.ts",
  ]) {
    assert.equal(selected.excerpt([location(path)]), null);
  }
  assert.equal(
    selected.excerpt([
      { ...location("source.ts"), startLine: "invalid" as unknown as number },
    ]),
    null,
  );
  assert.equal(reads, 0);
});

function collisionRevision(
  revision: string,
  names: string[],
  contents: string,
) {
  const blob = runGit(["hash-object", "-w", "--stdin"], contents);
  for (const name of names)
    git("update-index", "--add", "--cacheinfo", "100644," + blob + "," + name);
  return runGit(
    ["commit-tree", git("write-tree"), "-p", revision],
    "Synthetic collision\n",
  );
}

test("keeps captured filesystem aliases usable after their source paths disappear", () => {
  const composed = "café",
    decomposed = composed.normalize("NFD");
  const cases = [
    ["SRC/NESTED", "src/nested", "historical source"],
    [decomposed, composed, "unicode source"],
    ["ä", "Ä", "non-ASCII source"],
  ];
  for (const [, canonical, content] of cases)
    write(canonical + "/public.ts", content + "\n");
  const revision = commit();
  git("config", "core.precomposeunicode", "true");
  for (const [requested, canonical, content] of cases) {
    const parent = join(repo, canonical);
    const record = scan(revision, [requested]);
    if (
      statSync(join(repo, requested), { throwIfNoEntry: false })?.ino ===
      statSync(parent).ino
    ) {
      assert.equal(records(record).length, 1);
      const moved = join(repo, "moved");
      renameSync(parent, moved);
      for (const name of [requested, canonical])
        assert.equal(excerpt(record, name + "/public.ts"), "1  " + content);
      renameSync(moved, parent);
    } else assert.deepEqual(records(record), []);
  }
  const collision = collisionRevision(
    revision,
    ["SRC/hidden.ts"],
    "colliding source\n",
  );
  const upper = join(repo, "SRC");
  const distinct = !existsSync(upper);
  if (distinct) write("SRC/hidden.ts", "colliding source\n");
  const record = scan(collision, ["src"]);
  assert.equal(records(record).length, distinct ? 1 : 0);
  assert.equal(excerpt(record, "SRC/hidden.ts"), null);
  assert.equal(excerpt(legacy(record), "src/nested/public.ts"), null);
  if (distinct) {
    rmSync(upper, { recursive: true });
    assert.deepEqual(records(scan(collision, ["src"])), []);
  }
});

test("requires distinct filesystem witnesses for colliding descendants", () => {
  const pairs = [
    ["foo.ts", "FOO.ts"],
    ["nested/public.ts", "NESTED/public.ts"],
  ];
  for (const [lower] of pairs) write("selected/" + lower, "lower source\n");
  const revision = collisionRevision(
    commit(),
    pairs.map(([, upper]) => "selected/" + upper),
    "upper source\n",
  );
  const selected = join(repo, "selected");
  for (const [, upper] of pairs)
    if (!existsSync(join(selected, upper)))
      write("selected/" + upper, "upper source\n");
  const record = scan(revision, ["selected"]);
  assert.equal(records(record).length, 1);
  for (const [lower, upper] of pairs) {
    const aliases =
      statSync(join(selected, lower)).ino ===
      statSync(join(selected, upper)).ino;
    for (const saved of [record, legacy(record)]) {
      for (const [path, label] of [
        [lower, "lower"],
        [upper, "upper"],
      ]) {
        assert.equal(
          excerpt(saved, "selected/" + path),
          aliases ? null : "1  " + label + " source",
        );
      }
    }
  }
  rmSync(selected, { recursive: true });
  for (const path of pairs.flat())
    assert.equal(excerpt(record, "selected/" + path), null);
});

test("rejects links and reparse points as filesystem alias evidence", () => {
  write("secret.ts", "synthetic source\n");
  write("src/entry.ts", "synthetic source\n");
  const revision = commit();
  const alias = join(repo, "SECRET.ts");
  if (!existsSync(alias)) {
    linkSync(join(repo, "secret.ts"), alias);
    assert.deepEqual(records(scan(revision, ["SECRET.ts"])), []);
    unlinkSync(alias);
    symlinkSync(join(repo, "secret.ts"), alias);
    assert.deepEqual(records(scan(revision, ["SECRET.ts"])), []);
  }
  renameSync(join(repo, "src"), join(repo, "real"));
  symlinkSync(join(repo, "real"), join(repo, "src"), "junction");
  assert.deepEqual(records(scan(revision, ["src/entry.ts"])), []);
});

test("keeps subdirectory and linked-worktree targets bound to their selected tree", () => {
  write("nested/src/public.ts", "nested target source\n");
  write("private.ts", "outside target source\n");
  const revision = commit();
  const record = scan(revision, ["src"], join(repo, "nested"));
  assert.equal(excerpt(record, "src/public.ts"), "1  nested target source");
  assert.equal(excerpt(record, "../private.ts"), null);
  const linked = join(root, "linked-worktree");
  git("worktree", "add", "--quiet", "--detach", linked, revision);
  const path = join(linked, "nested");
  for (const saved of [
    { ...record, path },
    scan(revision, ["."], path, linked),
  ]) {
    assert.equal(
      excerpt(saved, "src/public.ts", linked),
      "1  nested target source",
    );
    assert.equal(excerpt(saved, "private.ts", linked), null);
  }
});

function writer(kind: string) {
  const scanRoot = join(root, "scans");
  write("src/public.ts", "public source\n");
  write("selected.ts", "selected file\n");
  const revision = commit();
  const threadId = "synthetic-" + kind;
  const options = { threadId, targetPath: repo, scanRoot };
  if (kind === "workspace") {
    const workspaceId = randomUUID();
    command("create-workspace", { workspaceId, threadId });
    command("save-workspace", {
      workspaceId,
      targetPath: repo,
      scope: "src",
      mode: "standard",
    });
    command("start-scan", { workspaceId, scanRoot });
  } else if (kind === "prompt") {
    command("start-prompt-only-scan", {
      ...options,
      scope: "src",
      mode: "standard",
    });
  } else if (kind === "headless") {
    command("start-headless-standard-scan", { ...options, scope: "src" });
  } else if (kind === "deep") {
    command("begin-deep-scan", options);
  } else if (kind === "cli") {
    const { result, recipe } = register(
      { kind: "paths", paths: ["src", "selected.ts"] },
      { _codexSecurityFileScopes: ["other.ts"] },
    );
    assert.deepEqual(
      command("get-scan-recipe", { scanId: result.scanId }).recipe,
      { ...recipe, scopeFilePaths: ["selected.ts"] },
    );
  } else throw Error("Unknown scan writer: " + kind);

  const row = savedScan();
  const metadata = JSON.parse(row.scopes!);
  assert.equal(metadata.revision, revision);
  const expected =
    kind === "cli" ? ["src", "selected.ts"] : kind === "deep" ? ["."] : ["src"];
  assert.deepEqual(
    new Set(metadata.scopes.map((scope: { path: string }) => scope.path)),
    new Set(expected),
  );
  assert.equal(excerpt(legacy(row), "src/public.ts"), "1  public source");
  if (kind === "cli")
    assert.equal(excerpt(legacy(row), "selected.ts"), "1  selected file");
  else {
    assert.equal(row.recipe, null);
    assert.match(
      command("get-scan-recipe", { scanId: row.id }, { fail: true }),
      /does not have a saved launch recipe/,
    );
  }
  if (kind === "deep") {
    git("commit", "--amend", "--quiet", "-m", "Rewritten synthetic fixture");
    git("reflog", "expire", "--expire=now", "--all");
    git("gc", "--prune=now");
    assert.throws(() => git("cat-file", "-e", revision));
    assert.equal(excerpt(row, "selected.ts"), "1  selected file");
  }
}

for (const kind of ["workspace", "prompt", "headless", "deep", "cli"])
  test(`records source authority through the ${kind} scan-start path`, () =>
    writer(kind));
