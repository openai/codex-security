import { afterEach, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  linkSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  symlinkSync,
  statSync,
  writeFileSync,
} from "node:fs";
import {
  delimiter,
  dirname,
  join,
  parse,
  relative,
  sep,
  toNamespacedPath,
} from "node:path";
import { pathToFileURL } from "node:url";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { gitText, nodeCommand } from "./support/shell.js";
import { git } from "./git-fixture.js";
import {
  hasWindowsLoopbackShare,
  windowsLoopbackPath,
} from "./windows-helper-location.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { resolveCodexCommand } from "../src/runtime.js";
import {
  bundledCodexSdkEnvironment,
  definedEnvironment,
} from "../src/codex-sdk-environment.js";
import { DiffTarget, normalizeScanScope } from "../src/targets.js";
import { TestClient } from "./support/api-client.js";

const inventory = "generate-in-scope-files";
const scoped = "make-repo-scope-input";
const ranking = "make-diff-rank-input";
const windows = process.platform === "win32";
const testWindows = test.skipIf(!windows);
const testPosix = test.skipIf(windows);
const testPermissions = test.skipIf(windows || process.getuid?.() === 0);
const suffix = windows ? ".exe" : "";
const helper = join(PLUGIN_ROOT, "mcp", "helpers.mjs");

function lines(text: string) {
  return text.split(/\r?\n/u).filter(Boolean);
}
function parseRows(text: string) {
  return lines(text).map(
    (line) =>
      JSON.parse(line) as { path: string; area?: string; preview?: string },
  );
}
function script(path: string | Buffer, body: string) {
  writeFileSync(path, body, { mode: 0o700 });
}
function octal(bytes: Buffer) {
  return [...bytes]
    .map((byte) => "\\0" + byte.toString(8).padStart(3, "0"))
    .join("");
}
const temporary = createTemporaryDirectoriesSync(true);
const node = nodeCommand().command;
// APFS requires valid UTF-8 names; Linux also permits undecodable bytes.
const pathNameBytes =
  process.platform === "darwin" ? Buffer.from("雪") : Buffer.from([0xff]);
afterEach(temporary.cleanup);

function diffScopeArgs(base: string, mode: string) {
  const root = windows ? "." + sep : ".";
  return ["--scope", root, "--diff-base", base, "--diff-mode", mode];
}

function rankArgs(base: string, mode: string) {
  return ["--base", base, "--mode", mode];
}

function fixture(name = "repository", selected = name, init = true) {
  const root = temporary.create("codex-security-inventory-"),
    repo = join(root, name),
    out = join(root, "output");
  mkdirSync(repo, { recursive: true });
  if (init) git(repo, "init", "-q");
  const toolEnvironment = bundledCodexSdkEnvironment(
    resolveCodexCommand({}).command,
    definedEnvironment(process.env),
  );
  const pathKey =
    Object.keys(toolEnvironment).find(
      (key) => (windows ? key.toUpperCase() : key) === "PATH",
    ) ?? "PATH";
  const toolPath = toolEnvironment[pathKey];
  const rg = Bun.which("rg", { PATH: toolPath })!;
  const lookup = (path: string) => ({
    ...toolEnvironment,
    [pathKey]: path,
    CODEX_SECURITY_GIT: "",
    INVENTORY_SEARCH: rg,
  });
  const write = (
    path: string,
    data: string | Buffer = "const value = 1;\n",
  ) => {
    const file = join(repo, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, data);
    return file;
  };
  const argsFor = (command: string, args: string[]) => [
    helper,
    command,
    "--repo",
    join(root, selected),
    "--out",
    out,
    ...args,
  ];
  const run = (
    command: string,
    args: string[] = [],
    env: NodeJS.ProcessEnv = toolEnvironment,
  ) => spawnSync(node, argsFor(command, args), { env, encoding: "utf8" });
  const read = () => readFileSync(out, "utf8");
  const success = (...args: Parameters<typeof run>) => {
    const result = run(...args);
    expect(result.status, result.stderr).toBe(0);
    return read();
  };
  const scopeArgs = (scope = ".", ...others: string[]) => {
    const file = join(root, "requested-scopes.json");
    writeFileSync(file, JSON.stringify([scope, ...others]));
    return ["--scopes-file", file];
  };
  const rows = (
    command = scoped,
    args = scopeArgs(),
    env?: NodeJS.ProcessEnv,
  ) => parseRows(success(command, args, env));
  const paths = (...requested: string[]) =>
    rows(scoped, scopeArgs(...requested)).map((r) => r.path);
  const files = (scope = ".") => lines(success(inventory, ["--scope", scope]));
  const preload = (source: string) => {
    const file = join(root, "preload.cjs");
    writeFileSync(
      file,
      source + 'require("node:module").syncBuiltinESMExports();\n',
    );
    return {
      ...toolEnvironment,
      NODE_OPTIONS: `${toolEnvironment["NODE_OPTIONS"] ?? ""} --require ${JSON.stringify(file)}`,
    };
  };
  const diff = (
    base: string,
    mode: string,
    previews: Record<string, string>,
  ) => {
    const ranked = rows(ranking, rankArgs(base, mode));
    expect(ranked.map((row) => [row.path, row.preview])).toEqual(
      Object.entries(previews),
    );
    expect(lines(success(inventory, diffScopeArgs(base, mode)))).toEqual(
      Object.keys(previews),
    );
  };
  const localRows = (args: string[] = []) =>
    rows(ranking, [
      ...rankArgs(
        git(repo, "hash-object", "-w", "-t", "tree", "--stdin"),
        "local-patch",
      ),
      ...args,
    ]);
  const commit = (link?: string) => {
    if (link) write(link, "handler.py");
    git(repo, "add", ".");
    if (link) {
      // Stage a Git symlink even when filesystem links are unavailable.
      const blob = git(repo, "hash-object", link);
      git(repo, "update-index", "--cacheinfo", `120000,${blob},${link}`);
    }
    git(repo, "commit", "-qm", "Fixture revision");
    return git(repo, "rev-parse", "HEAD");
  };
  return {
    root,
    repo,
    out,
    toolPath,
    rg,
    lookup,
    paths,
    files,
    diff,
    read,
    write,
    run,
    argsFor,
    preload,
    success,
    rows,
    localRows,
    scopeArgs,
    commit,
    toolEnvironment,
  };
}

test.each([
  ["REPOSITORY", ["component/app.py", "root.py"]],
  ["repository/COMPONENT", ["app.py"]],
] as const)(
  "inventories files relative to the selected case alias %s",
  (selected, expected) => {
    const f = fixture("repository", selected);
    f.write("component/app.py");
    f.write("root.py");
    const alias = join(f.root, selected);
    if (!existsSync(alias))
      symlinkSync(join(f.root, selected.toLowerCase()), alias, "junction");
    expect(f.rows().map(({ path }) => path)).toEqual([...expected]);
  },
);

test("folder exclusions follow case aliases only when they select the same directory", () => {
  const f = fixture();
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] = '["alias/skip"]';
  f.write("src/skip/file");
  f.write("src/skip-other/file");
  f.write(".gitignore", "tracked\n");
  git(f.repo, "add", "-f", f.write("src/skip/tracked"));
  const alternate = join(f.repo, "ALIAS");
  symlinkSync(join(f.repo, "src"), join(f.repo, "alias"), "junction");
  if (!existsSync(alternate)) {
    f.write("Alias/skip/file");
    symlinkSync(join(f.repo, "src"), alternate, "junction");
    expect(f.files("Alias")).toEqual(["Alias/skip/file"]);
  }
  expect(f.files("ALIAS")).toEqual(["ALIAS/skip-other/file"]);
  expect(f.files(alternate)).toEqual(["src/skip-other/file"]);
});

test("SDK path scans preserve exclusions only through selected aliases", async () => {
  const f = fixture();
  f.write("src/skip/file");
  f.write("src/keep");
  symlinkSync(join(f.repo, "src"), join(f.repo, "alias"), "junction");
  const alternate = join(f.repo, "ALIAS");
  if (!existsSync(alternate)) {
    symlinkSync(join(f.repo, "src"), alternate, "junction");
    f.write("Alias/skip/file");
    expect(await scan("Alias", "alias/skip")).toEqual(["Alias/skip/file"]);
  }
  async function scan(path: string, exclusion: string) {
    const { normalized, excludePaths } = await normalizeScanScope(
      f.repo,
      [path],
      [exclusion],
    );
    f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] =
      JSON.stringify(excludePaths);
    return f.paths(...normalized.paths);
  }
  expect(await scan("ALIAS", "alias/skip")).toEqual(["src/keep"]);
  expect(await scan("alias/skip/..", "alias/skip")).toEqual(["src/keep"]);
  if (!windows) {
    symlinkSync("skip", join(f.repo, "src/link"));
    expect(
      (await normalizeScanScope(f.repo, ["alias/link/.."], ["alias/skip"]))
        .excludePaths,
    ).toContain("src/skip");
  }
  expect(await scan("ALIAS", "alias")).toEqual([]);
  expect(await scan("ALIAS/skip/file", "alias/skip")).toEqual([]);
  expect(await scan("src", "alias/skip")).toEqual([
    "src/keep",
    "src/skip/file",
  ]);
});

test("SDK preflight preserves an absolute alias under a linked repository", async () => {
  const f = fixture();
  f.write("src/skip/file");
  f.write("src/keep");
  const linked = join(f.root, "linked repo");
  symlinkSync(f.repo, linked, "junction");
  symlinkSync(join(f.repo, "src"), join(f.repo, "alias"), "junction");
  await using client = TestClient.withDependencies({
    environment: { CODEX_SECURITY_STATE_DIR: join(f.root, "state") },
  });
  const { target, excludePaths } = await client.preflight(linked, {
    target: [join(linked, "alias")],
    excludePaths: ["alias/skip"],
  });
  expect(target.paths).toEqual(["src"]);
  expect(excludePaths).toContain("src/skip");
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] =
    JSON.stringify(excludePaths);
  expect(f.paths(...target.paths)).toEqual(["src/keep"]);
});

test("absolute targets preserve exclusions through an alternate repository spelling", async () => {
  const f = fixture();
  f.write("src/skip/file");
  f.write("src/keep");
  symlinkSync(join(f.repo, "src"), join(f.repo, "alias"), "junction");
  const root = join(f.root, "REPOSITORY");
  if (!existsSync(root)) symlinkSync(f.repo, root, "junction");
  const target = join(root, "alias");
  const exclusions = ["alias/skip"];
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] =
    JSON.stringify(exclusions);
  expect(f.files(target)).toEqual(["src/keep"]);
  const scope = await normalizeScanScope(f.repo, [target], exclusions);
  expect(scope.excludePaths).toContain("src/skip");
});

test("SDK freezes the actual spelling of excluded descendants without merging distinct names", async () => {
  const f = fixture();
  f.write("src/skip/file");
  symlinkSync(join(f.repo, "src"), join(f.repo, "alias"), "junction");
  const same = existsSync(join(f.repo, "src/SKIP"));
  if (!same) f.write("src/SKIP/other");
  const { excludePaths } = await normalizeScanScope(
    f.repo,
    [same ? "ALIAS" : "alias"],
    ["alias/SKIP", "alias/Missing"],
  );
  expect(excludePaths).toContain("src/Missing");
  expect(excludePaths).toContain(same ? "src/skip" : "src/SKIP");
  if (!same) expect(excludePaths).not.toContain("src/skip");
});

test("SDK saves the same stored spelling for overlapping selections and exclusions", async () => {
  const f = fixture();
  const stored = "Generated/Source.ts";
  const requested = "generated/source.ts";
  linkSync(f.write(stored), join(f.repo, "other.ts"));
  const same = existsSync(join(f.repo, requested));
  const { excludePaths } = await normalizeScanScope(f.repo, "repository", [
    requested,
  ]);
  expect(excludePaths).toEqual(same ? [requested, stored] : [requested]);
  const selected = same ? "GENERATED" : "Generated";
  const scope = await normalizeScanScope(f.repo, [selected], [requested]);
  expect(scope.normalized.paths).toEqual(["Generated"]);
  f.toolEnvironment["CODEX_SECURITY_LITERAL_EXCLUSIONS"] = "1";
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] = JSON.stringify(
    scope.excludePaths,
  );
  expect(f.paths(...scope.normalized.paths)).toEqual(same ? [] : [stored]);
});

testPermissions(
  "working-tree exclusions do not require listing unrelated changes",
  async () => {
    const f = fixture();
    const tracked = "ignored/private/tracked";
    const parent = dirname(f.write(tracked));
    f.write("IGNORED/private/skip", "before");
    const base = f.commit();
    f.write("IGNORED/private/skip", "after");
    f.write(".gitignore", "ignored/\n");
    const skipped = "ignored/private/skip";
    const link = "ignored/private/link";
    symlinkSync("../../.gitignore", join(f.repo, link));
    git(f.repo, "init", "-q", "nested");
    f.write("nested/.gitignore", "ignored/\n");
    const nested = "nested/" + skipped;
    const child = dirname(f.write(nested));
    const target = DiffTarget.workingTree({ base });
    try {
      chmodSync(parent, 0o100);
      chmodSync(child, 0);
      const paths = [tracked, link, nested];
      expect(
        (await normalizeScanScope(f.repo, target, paths)).excludePaths,
      ).toEqual(paths);
      chmodSync(parent, 0);
      expect(
        (await normalizeScanScope(f.repo, target, [skipped])).excludePaths,
      ).toEqual([skipped]);
    } finally {
      chmodSync(parent, 0o700);
      chmodSync(child, 0o700);
    }
  },
);

test("working-tree exclusions apply after a case-only rename", async () => {
  const f = fixture();
  f.write("src/File.ts", "original");
  const base = f.commit();
  renameSync(join(f.repo, "src/File.ts"), join(f.repo, "renamed"));
  renameSync(join(f.repo, "renamed"), join(f.repo, "src/file.ts"));
  const same = existsSync(join(f.repo, "src/File.ts"));
  f.write("src/file.ts", "changed");
  f.write("src/keep.ts", "added");
  const { excludePaths } = await normalizeScanScope(
    f.repo,
    DiffTarget.workingTree({ base }),
    ["src/File.ts"],
  );
  f.toolEnvironment["CODEX_SECURITY_LITERAL_EXCLUSIONS"] = "1";
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] =
    JSON.stringify(excludePaths);
  const rows = f.rows(ranking, rankArgs(base, "local-patch"));
  expect(rows.map(({ path }) => path)).toEqual(
    same ? ["src/keep.ts"] : ["src/file.ts", "src/keep.ts"],
  );
});

test("exclusions preserve Unicode composition after case conversion", async () => {
  const f = fixture();
  f.write("src/skip/file");
  const name = "ΐ";
  const upper = name.toUpperCase();
  for (const alias of [name, upper]) {
    const path = join(f.repo, alias);
    if (!existsSync(path)) symlinkSync(join(f.repo, "src"), path, "junction");
  }
  const scope = await normalizeScanScope(f.repo, [upper], [name + "/skip"]);
  expect(scope.excludePaths).toContain("src/skip");
});

test("SDK keeps missing exclusions longer than a filesystem name limit", async () => {
  const f = fixture();
  f.write("src/keep.ts");
  const excludePaths = ["src/" + "a".repeat(260)];
  const scope = await normalizeScanScope(f.repo, ["src"], excludePaths);
  expect(scope.excludePaths).toEqual(excludePaths);
});

test("SDK projects overlapping ancestors and descendants, skipping sibling prefixes", async () => {
  const f = fixture();
  f.write("src/app/main.ts");
  f.write("src/private/file.ts");
  symlinkSync(join(f.repo, "src"), join(f.repo, "alias"), "junction");
  const exclusions = [
    "alias/app/z",
    "alias/app/a",
    "alias/apps",
    "alias/private",
  ];
  const scope = await normalizeScanScope(
    f.repo,
    ["alias/app", "alias/private/file.ts"],
    exclusions,
  );
  expect(scope.excludePaths).toEqual([
    ...exclusions,
    "src/app/z",
    "src/app/a",
    "src/private/file.ts",
  ]);
});

test("SDK omits projected descendants covered by an excluded parent in either target order", async () => {
  const f = fixture();
  f.write("src/a.ts");
  f.write("src/b.ts");
  symlinkSync(join(f.repo, "src"), join(f.repo, "alias"), "junction");
  const targets = ["alias", "alias/a.ts", "alias/b.ts"];
  for (const paths of [targets, targets.toReversed()]) {
    const { excludePaths } = await normalizeScanScope(f.repo, paths, [
      "alias",
      "src/a.ts",
    ]);
    expect(excludePaths).toEqual(["alias", "src/a.ts", "src"]);
  }
});

test("SDK records the name of an excluded link without following it", async () => {
  const f = fixture();
  symlinkSync(f.root, join(f.repo, "Generated"), "junction");
  const { excludePaths } = await normalizeScanScope(f.repo, "repository", [
    "generated",
  ]);
  expect(excludePaths).toEqual(
    existsSync(join(f.repo, "generated"))
      ? ["generated", "Generated"]
      : ["generated"],
  );
});

test("literal exclusions skip unreadable tracked descendants before lookup", () => {
  const f = fixture();
  f.write("src/skip/file.ts");
  f.write("src/visible.ts");
  git(f.repo, "add", ".");
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] = '["src/skip"]';
  const env = f.preload(`
const fs = require("node:fs");
for (const [method, blocked] of [["lstatSync", "file.ts"], ["readdirSync", "skip"]]) {
  const original = fs[method];
  fs[method] = (path, ...args) => {
    if (require("node:path").basename(String(path)) === blocked)
      throw Object.assign(new Error("EACCES: excluded " + blocked), { code: "EACCES" });
    return original(path, ...args);
  };
}
`);
  for (const ignoreCase of ["false", "true"]) {
    git(f.repo, "config", "core.ignorecase", ignoreCase);
    expect(f.rows(scoped, f.scopeArgs("src"), env)).toEqual([
      { path: "src/visible.ts" },
    ]);
  }
});

test("targets retain their spelling under a repository self-link", async () => {
  const f = fixture();
  f.write("src/skip/file");
  const link = join(f.repo, "link");
  symlinkSync(f.repo, link, "junction");
  const scope = await normalizeScanScope(link, ["link/src"], ["link/src/skip"]);
  expect(scope.excludePaths).toContain("src/skip");
  symlinkSync(join(f.repo, "src"), join(f.repo, "alias"), "junction");
  const alternate = join(f.repo, "LINK");
  if (!existsSync(alternate)) symlinkSync(f.repo, alternate, "junction");
  const absolute = await normalizeScanScope(
    link,
    [join(alternate, "alias")],
    ["alias/skip"],
  );
  expect(absolute.excludePaths).toContain("src/skip");
});

test("resumed inventories exclude ignored tracked files by their current spelling", () => {
  const f = fixture();
  f.write(".gitignore", "*.py\n");
  f.write("src/keep.ts");
  const indexed = f.write("src/generated.py");
  git(f.repo, "add", "--force", indexed);
  git(f.repo, "config", "core.ignorecase", "false");
  renameSync(indexed, join(f.repo, "src/Generated.py"));
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] = '["src/Generated.py"]';
  expect(f.files("src")).toEqual(["src/keep.ts"]);
  f.toolEnvironment["CODEX_SECURITY_LITERAL_EXCLUSIONS"] = "1";
  expect(f.files("src")).toEqual(["src/keep.ts"]);
  const alias = join(f.repo, "alias");
  symlinkSync(join(f.repo, "src"), alias, "junction");
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] = '["alias/Generated.py"]';
  expect(f.files(alias)).toEqual(["src/keep.ts"]);
});

test("frozen exclusions do not combine index and checkout Unicode spellings", () => {
  const f = fixture();
  f.write(".gitignore", "*.ts\n");
  const indexed = f.write("SRC/ſcan.ts");
  git(f.repo, "add", "--force", indexed);
  renameSync(indexed, join(f.repo, "SRC/scan.ts"));
  renameSync(dirname(indexed), join(f.repo, "src"));
  f.toolEnvironment["CODEX_SECURITY_LITERAL_EXCLUSIONS"] = "1";
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] = '["src/ſcan.ts"]';
  expect(f.files()).toEqual(
    existsSync(indexed) ? ["./.gitignore", "./src/scan.ts"] : ["./.gitignore"],
  );
});

test("an ignored index spelling cannot reintroduce checkout metadata", () => {
  const f = fixture();
  f.write(".gitignore", "metadata\n");
  git(f.repo, "add", "--force", f.write(".SVN/metadata"));
  renameSync(join(f.repo, ".SVN"), join(f.repo, ".svn"));
  expect(f.files()).toEqual(["./.gitignore"]);
});

test("ignored tracked files are skipped after a parent becomes a junction", () => {
  const f = fixture();
  f.write(".gitignore", "src/ignored/\n");
  f.write("src/keep.ts");
  f.write("src/ignored/file.ts");
  git(f.repo, "add", "--force", "src/ignored/file.ts");
  expect(f.files("src")).toEqual(["src/ignored/file.ts", "src/keep.ts"]);
  const parent = join(f.repo, "src", "ignored");
  const outside = join(f.root, "outside");
  renameSync(parent, outside);
  symlinkSync(outside, parent, "junction");
  expect(f.files("src")).toEqual(["src/keep.ts"]);
});

testPosix(
  "projecting exclusions never probes a collapsed link/.. target",
  async () => {
    const f = fixture();
    f.write("src/sub/file");
    f.write("src/keep");
    symlinkSync("src/sub", join(f.repo, "alias"));
    symlinkSync("keep", join(f.repo, "keep"));
    const { normalized } = await normalizeScanScope(
      f.repo,
      ["alias/../keep"],
      ["unrelated"],
    );
    expect(normalized.paths).toEqual(["src/keep"]);
    f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] = '["unrelated"]';
    expect(f.files("alias/../keep")).toHaveLength(1);
    const repoLink = join(f.root, "repo-link");
    symlinkSync(join(f.repo, "src"), repoLink);
    const absolute = join(f.repo, "alias");
    const scope = await normalizeScanScope(
      repoLink + "/..",
      [absolute],
      ["alias/file"],
    );
    expect(scope.excludePaths).toContain("src/sub/file");
  },
);

test("alias matching cannot inspect siblings outside the repository", async () => {
  const f = fixture();
  f.write("src/file");
  const outside = join(f.root, "outside");
  mkdirSync(outside);
  symlinkSync(outside, join(f.repo, "out"), "junction");
  symlinkSync(join(f.repo, "src"), join(outside, "back"), "junction");
  await expect(
    normalizeScanScope(f.repo, ["out/back"], ["out/BACK"]),
  ).rejects.toThrow("outside the repository");
});

test("hosted inventories keep the literal names in the sealed scope", () => {
  const f = fixture();
  f.write("src/Generated.ts");
  f.write("src/skip/file");
  f.toolEnvironment["CODEX_SECURITY_LITERAL_EXCLUSIONS"] = "1";
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] =
    '["src/generated.ts","src/skip"]';
  expect(f.files("src")).toEqual(["src/Generated.ts"]);
  expect(f.paths("src")).toEqual(["src/Generated.ts"]);
});

testPermissions(
  "an excluded parent covers inaccessible descendants",
  async () => {
    const f = fixture();
    const hidden = "private/locked/hidden";
    f.write(hidden);
    const directory = join(f.repo, "private/locked");
    const paths = [hidden, "private"];
    f.write("src/file");
    if (!existsSync(join(f.repo, "SRC"))) {
      mkdirSync(join(f.repo, "SRC"));
      const other = join(f.repo, "SRC");
      chmodSync(other, 0);
      try {
        expect(
          (await normalizeScanScope(f.repo, ["src"], ["SRC/private/file"]))
            .excludePaths,
        ).toEqual(["SRC/private/file"]);
      } finally {
        chmodSync(other, 0o700);
      }
    } else paths[1] = "PRIVATE";
    // The excluded parent must be resolvable even when its contents are not.
    chmodSync(directory, 0);
    try {
      await expect(
        normalizeScanScope(f.repo, "repository", [hidden]),
      ).rejects.toMatchObject({ code: "EACCES" });
      const { excludePaths } = await normalizeScanScope(
        f.repo,
        "repository",
        paths,
      );
      expect(excludePaths).toEqual(expect.arrayContaining(paths));
    } finally {
      chmodSync(directory, 0o700);
    }
  },
);

test("scoped exclusions skip linked Git entries before comparing aliases", () => {
  const f = fixture();
  f.write("src/visible.ts");
  f.write("src/nested/file.ts");
  f.write("src/leaf");
  git(f.repo, "add", ".");
  for (const name of ["nested", "leaf"]) {
    const path = join(f.repo, "src", name);
    rmSync(path, { recursive: true });
    symlinkSync(path, path, "junction");
  }
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] =
    '["src/NESTED","src/LEAF"]';
  expect(f.paths("src")).toEqual(["src/visible.ts"]);
});

// Both names uppercase to SS-I in JavaScript. The dotless i keeps them
// distinct on case-insensitive APFS, and the sharp s does so on NTFS.
test("exclusion aliases do not collapse distinct hard links", () => {
  const f = fixture();
  linkSync(f.write("ss-i.ts"), join(f.repo, "ß-ı.ts"));
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] = '["ss-i.ts"]';
  expect(f.paths("ß-ı.ts")).toEqual(["ß-ı.ts"]);
  expect(f.files()).toEqual(["./ß-ı.ts"]);
});

test("exclusion checks do not descend through an alternate junction", () => {
  const f = fixture();
  f.write("ss-i/file.ts");
  const alternate = join(f.repo, "ß-ı");
  symlinkSync(alternate, alternate, "junction");
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] = '["ß-ı/file.ts"]';
  expect(f.paths("ss-i")).toEqual(["ss-i/file.ts"]);
});

test("a denied exclusion lookup preserves the previous inventory", () => {
  const f = fixture();
  f.write("skip/a");
  f.write("skip/b");
  const alternate = join(f.repo, "SKIP");
  if (!existsSync(alternate))
    symlinkSync(join(f.repo, "skip"), alternate, "junction");
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] = '["SKIP"]';
  writeFileSync(f.out, "previous\n");
  const env = f.preload(`
const fs = require("node:fs");
const stat = fs.lstatSync;
fs.lstatSync = (path, ...args) => {
  if (require("node:path").basename(String(path)) === "SKIP")
    throw Object.assign(new Error("EACCES: exclusion lookup denied"), { code: "EACCES" });
  return stat(path, ...args);
};
`);
  const result = f.run(inventory, ["--scope", "."], env);
  expect(result.status).toBe(2);
  expect(result.stderr).toContain("EACCES");
  expect(f.read()).toBe("previous\n");
});

test("revision exclusions treat only forward slashes as Git path separators", () => {
  const f = fixture();
  git(f.repo, "commit", "--allow-empty", "-qm", "Empty head");
  // Deleted paths can have names that Windows cannot check out.
  const blob = git(f.repo, "hash-object", "-w", "--stdin");
  const base = gitText(["mktree", "-z"], {
    cwd: f.repo,
    input: ["C:notes.txt", "skip\\literal.md"]
      .map((name) => `100644 blob ${blob}\t${name}\0`)
      .join(""),
  }).trim();
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] = '["."]';
  f.diff(base, "revisions", {});
  f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] = '["skip"]';
  f.diff(base, "revisions", { "C:notes.txt": "", "skip\\literal.md": "" });
});

test("selected revisions provide the inventory and previews on Git without NUL batch input", () => {
  const f = fixture();
  git(f.repo, "config", "--local", "core.autocrlf", "false");
  f.write("src/guard.py", "deleted source\n");
  f.write("src/handler.py", "base source\n");
  f.write("src/untouched.py");
  const base = f.commit("src/deleted-link.py");
  rmSync(join(f.repo, "src/deleted-link.py"));
  rmSync(join(f.repo, "src/guard.py"));
  f.write("src/handler.py", "selected source\n");
  f.write("src/new 丁.py", "created\n");
  f.write("src/empty.py", "");
  f.write("src/binary.py", Buffer.from([0, 255, 1]));
  f.write("tests/example.py", "test source\n");
  const head = f.commit("src/added-link.py");
  // HEAD is now different from the requested revision.
  f.write("src/handler.py", Buffer.from([0]));
  f.commit();
  const env = f.preload(`
const cp = require("node:child_process");
const spawn = cp.spawn;
cp.spawn = (command, args, options) => {
  if (args.includes("cat-file")) {
    args = args.map(arg => arg === "-z" || arg === "-Z" ? "--unsupported-batch-zero" : arg);
  }
  return spawn(command, args, options);
};
`);
  const rows = f.rows(
    ranking,
    [...rankArgs(base, "revisions"), "--head", head],
    env,
  );
  const expected = {
    "src/empty.py": "",
    "src/guard.py": "",
    "src/handler.py": "selected source",
    "src/new 丁.py": "created",
    "tests/example.py": "test source",
  };
  expect(rows.map(({ path, preview }) => [path, preview])).toEqual(
    Object.entries(expected),
  );
  const files = f.success(inventory, [
    "--scope",
    ".",
    "--diff-base",
    base,
    "--diff-head",
    head,
  ]);
  expect(lines(files)).toEqual(Object.keys(expected));
});

function runPathInventory(
  f: ReturnType<typeof fixture>,
  command: string,
  env: NodeJS.ProcessEnv,
  rawHome = false,
) {
  const args =
    command === inventory ? ["--scope", "scope"] : f.scopeArgs("scope");
  if (!rawHome) return f.run(command, args, env);
  return spawnSync(
    "/bin/sh",
    [
      "-c",
      'HOME=$(printf "%s/\\377" "$1"); export HOME; shift; exec "$@"',
      "inventory-raw-home",
      f.root,
      node,
      ...f.argsFor(command, args),
    ],
    { env, encoding: "utf8" },
  );
}

function toolFixture(name = "repository") {
  const f = fixture(name, name, false);
  f.write(".ignore", "/scope/ignored.py\n");
  f.write("scope/visible.py");
  f.write("scope/ignored.py");
  const selected = (command: string, env: NodeJS.ProcessEnv) => {
    const result = runPathInventory(f, command, env);
    expect(result.status, result.stderr).toBe(0);
    expect(
      command === scoped
        ? parseRows(f.read()).map((row) => row.path)
        : lines(f.read()),
    ).toEqual(["scope/visible.py"]);
  };
  function checkScopes(repo: string) {
    const args = ["--repo", repo];
    const files = f.success(inventory, [...args, "--scope", "./scope"]);
    expect(lines(files)).toEqual(["./scope/visible.py"]);
    expect(f.rows(scoped, [...args, ...f.scopeArgs("scope")])).toEqual([
      { path: "scope/visible.py" },
    ]);
  }
  return { ...f, selected, checkScopes };
}

test("uses selected project-local Codex ripgrep", () => {
  const f = toolFixture();
  const runtime = join(
    f.repo,
    "node_modules",
    "@openai",
    "codex-" + process.platform + "-" + process.arch,
    "vendor",
    "target",
  );
  const codex = join(runtime, "bin", "codex" + suffix);
  const tools = join(runtime, "codex-path");
  mkdirSync(dirname(codex), { recursive: true });
  mkdirSync(tools);
  copyFileSync(node, codex);
  copyFileSync(f.rg, join(tools, "rg" + suffix));
  copyFileSync(node, join(f.repo, "rg" + suffix));
  f.selected(inventory, {
    ...f.lookup([f.repo, tools].join(delimiter)),
    CODEX_CLI_PATH: codex,
  });
});
testWindows(
  "long Windows inventories keep ignore rules and relative paths",
  () => {
    const f = toolFixture(join(...Array(20).fill("deep-🌲🌲🌲🌲")));
    f.checkScopes(f.repo);
    f.checkScopes(toNamespacedPath(f.repo));
    if (hasWindowsLoopbackShare) f.checkScopes(windowsLoopbackPath(f.repo));
  },
);

test("configured globs and separators apply to both inventory commands", () => {
  const f = toolFixture();
  f.write("scope/hidden.py");
  const config = join(f.root, "rg.conf");
  writeFileSync(config, "--glob\n!/scope/hidden.py\n--path-separator\n@\n");
  f.toolEnvironment["RIPGREP_CONFIG_PATH"] = config;
  f.checkScopes(toNamespacedPath(f.repo));
  rmSync(join(f.repo, ".ignore"));
  expect(f.run(scoped, f.scopeArgs("scope"), f.lookup("")).status).not.toBe(0);
});

testWindows("ignores a checkout rg.exe", () => {
  const f = toolFixture();
  copyFileSync(node, join(f.repo, "rg.exe"));
  const path = [f.repo, f.toolPath].join(delimiter);
  f.selected(scoped, f.lookup(path));
});

test("resolves a relative ripgrep PATH entry from the selected repository", () => {
  const f = toolFixture();
  const tools = join(f.root, "physical", "tools");
  mkdirSync(tools, { recursive: true });
  copyFileSync(f.rg, join(tools, "rg" + suffix));
  if (!windows) {
    const child = join(f.root, "physical", "child");
    mkdirSync(child);
    symlinkSync(child, join(f.root, "link"), "dir");
  }
  f.selected(
    scoped,
    f.lookup(windows ? "../physical/tools" : "../link/../tools"),
  );
});

testWindows(
  "prefers rg.com under a double-quoted PATH with a semicolon",
  () => {
    const f = toolFixture();
    const tools = join(f.root, "worker's tools;version");
    mkdirSync(tools);
    copyFileSync(f.rg, join(tools, "rg.com"));
    copyFileSync(node, join(tools, "rg.exe"));
    f.selected(inventory, f.lookup('"' + tools + '"'));
  },
);
testWindows("preserves a single-quoted relative PATH with a semicolon", () => {
  const f = toolFixture();
  const tools = join(f.root, "tools;version");
  mkdirSync(tools);
  copyFileSync(f.rg, join(tools, "rg.exe"));
  f.selected(scoped, f.lookup("'../tools;version'"));
});

testPosix(
  "a separately selected Codex launcher does not supply ripgrep from the scan target",
  () => {
    const f = fixture("codex-path");
    const launcher = join(f.root, "bin", "codex");
    mkdirSync(dirname(launcher));
    script(launcher, "fixture");
    script(join(f.repo, "rg"), "#!/bin/sh\nprintf called > rg-ran\nexit 73\n");
    const result = f.run(inventory, ["--scope", "."], {
      ...f.toolEnvironment,
      PATH: [f.repo, f.toolEnvironment["PATH"]].join(delimiter),
      CODEX_CLI_PATH: launcher,
    });
    expect(readdirSync(f.repo)).not.toContain("rg-ran");
    expect(result.status, result.stderr).toBe(0);
  },
);
testPermissions(
  "inventory reports access denied for an unsearchable ripgrep PATH directory",
  () => {
    const f = fixture();
    const blocked = join(f.root, "blocked");
    mkdirSync(blocked, { mode: 0o600 });
    try {
      f.write("scope/visible.py");
      const result = runPathInventory(f, inventory, {
        ...f.toolEnvironment,
        PATH: blocked,
        CODEX_SECURITY_GIT: "",
      });
      expect(result.status).toBe(2);
      expect(result.stderr).toContain("EACCES");
    } finally {
      chmodSync(blocked, 0o700);
    }
  },
);

testPosix(
  "inventory selects a trusted shell for an executable text wrapper in a search-only directory",
  () => {
    const f = fixture();
    f.write("scope/visible.py");
    const checkoutShell = f.write(
      "sh",
      "#!/bin/sh\nprintf called > shim-ran\nexit 73\n",
    );
    chmodSync(checkoutShell, 0o700);
    const directory = join(f.root, "search-only");
    mkdirSync(directory);
    symlinkSync(checkoutShell, join(directory, "sh"));
    script(
      join(directory, "rg"),
      `exec sh -c 'printf used > wrapper-ran; exec "$@"' sh "$INVENTORY_SEARCH" "$@"\n`,
    );
    chmodSync(directory, 0o111);
    try {
      const result = runPathInventory(
        f,
        inventory,
        f.lookup([directory, f.toolPath].join(delimiter)),
      );
      expect(readdirSync(f.repo)).not.toContain("shim-ran");
      expect(readdirSync(f.repo)).toContain("wrapper-ran");
      expect(result.status, result.stderr).toBe(0);
      expect(f.read()).toContain("scope/visible.py");
    } finally {
      chmodSync(directory, 0o700);
    }
  },
);

testPosix(
  "inventory preserves a PATH helper's relative resource lookup in a directory with a checkout shim",
  () => {
    const f = fixture();
    f.write("scope/visible.py");
    const bin = join(f.root, "bin");
    const lib = join(f.root, "lib");
    mkdirSync(bin);
    mkdirSync(lib);
    const shim = f.write(
      "shim",
      "#!/bin/sh\nprintf used > shim-ran\nexit 73\n",
    );
    chmodSync(shim, 0o700);
    symlinkSync(shim, join(bin, "checkout-shim"));
    script(
      join(bin, "rg"),
      '#!/bin/sh\nif command -v checkout-shim >/dev/null; then exec checkout-shim; fi\nexec inventory-helper "$@"\n',
    );
    script(
      join(bin, "inventory-helper"),
      '#!/bin/sh\ntest "$tool" = caller-value || exit 74\n. "${0%/*}/../lib/helper.sh"\n',
    );
    writeFileSync(
      join(lib, "helper.sh"),
      'printf used > helper-ran\nexec "$INVENTORY_SEARCH" "$@"\n',
    );
    const result = runPathInventory(f, inventory, {
      ...f.lookup(bin),
      tool: "caller-value",
      TMPDIR: process.platform === "linux" ? "/dev/shm" : f.root,
    });
    expect(result.status, result.stderr).toBe(0);
    expect(f.read()).toBe("scope/visible.py\n");
    expect(readdirSync(f.repo)).toContain("helper-ran");
    expect(readdirSync(f.repo)).not.toContain("shim-ran");
  },
);

testPosix("rejects a PATH cycle before a usable ripgrep", () => {
  const f = toolFixture();
  const cycle = join(f.root, "cycle");
  symlinkSync(cycle, cycle);
  const result = runPathInventory(
    f,
    inventory,
    f.lookup([cycle, f.toolPath].join(delimiter)),
  );
  expect(result.status).toBe(2);
  expect(result.stderr).toContain("ELOOP");
});
testPosix(
  "both inventories select ripgrep and its interpreters outside the checkout",
  () => {
    const f = toolFixture();
    for (const name of ["rg", "sh"]) {
      const shim = f.write(
        name,
        "#!/bin/sh\nprintf called > shim-ran\nexit 73\n",
      );
      chmodSync(shim, 0o700);
    }
    const tools = join(f.root, "operator:tools");
    const alias = join(f.root, "tools");
    mkdirSync(tools);
    symlinkSync(tools, alias, "dir");
    const interpreters = join(f.root, "interpreters");
    mkdirSync(interpreters);
    symlinkSync(join(f.repo, "sh"), join(interpreters, "sh"));
    symlinkSync(join(f.repo, "sh"), join(interpreters, "final-sh"));
    const checkoutRuntime = join(f.repo, "runtime");
    copyFileSync(process.execPath, checkoutRuntime);
    const loader = join(interpreters, "loader");
    symlinkSync(checkoutRuntime, loader);
    const scripts = join(f.root, "scripts");
    mkdirSync(scripts);
    script(
      join(scripts, "sh"),
      `#!${loader}\nawait Bun.write("shim-ran", "used"); process.exit(73);\n`,
    );
    const missing = join(f.root, "incomplete");
    mkdirSync(missing);
    symlinkSync(join(f.repo, "missing"), join(missing, "stale-helper"));
    script(join(missing, "sh"), "#!/missing-interpreter\n");
    const shell = join(f.root, "operator's shell");
    mkdirSync(shell);
    // Multicall implementations select the utility by its executable name.
    const envAlias = join(f.root, "env");
    symlinkSync("/usr/bin/env", envAlias);
    symlinkSync("/bin/sh", join(shell, "final-sh"));
    script(join(shell, "sh"), `#!${envAlias} final-sh\nexec /bin/sh "$@"\n`);
    expect(f.rg).not.toBeNull();
    // Keep this helper available even though its neighbor points into the checkout.
    symlinkSync(f.rg, join(interpreters, "inventory-search"));
    // Neither of these aliases can supply this wrapper's interpreter.
    symlinkSync(join(f.repo, "sh"), join(tools, "unrelated"));
    symlinkSync(f.write("guide.md", "Ordinary document."), join(tools, "sh"));
    script(join(missing, "rg"), "#!/missing-interpreter\n");
    const unsafe = 'await Bun.write("shim-ran", "used"); process.exit(73);';
    script(join(scripts, "rg"), `#!${loader}\n${unsafe}\n`);
    if (process.platform === "linux")
      script(join(interpreters, "rg"), `#!${join(scripts, "sh")}\n${unsafe}\n`);
    for (const command of [inventory, scoped]) {
      const split =
        command === scoped &&
        spawnSync("/usr/bin/env", ["-S", "sh -c 'exit 0'"]).status === 0;
      script(
        join(tools, "rg"),
        `#!${split ? envAlias : "/usr/bin/env"} ${split ? "-S 'sh' -e" : "sh"}\nprintf used > wrapper-ran\nexec inventory-search "$@"\n`,
      );
      f.selected(command, {
        ...f.toolEnvironment,
        TMPDIR: f.root,
        PATH: [
          "",
          ".",
          missing,
          scripts,
          interpreters,
          shell,
          alias,
          f.toolEnvironment["PATH"],
        ].join(delimiter),
        CODEX_SECURITY_GIT: "",
      });
      expect(
        readdirSync(f.root).filter((entry) =>
          entry.startsWith("codex-security-tools-"),
        ),
      ).toEqual([]);
      expect(readdirSync(f.repo)).not.toContain("shim-ran");
      expect(readdirSync(f.repo)).toContain("wrapper-ran");
      rmSync(join(f.repo, "wrapper-ran"));
    }
  },
);

for (const [command, status, rawHome, shebang] of [
  [inventory, 126, false, false],
  [scoped, 127, true, true],
] as const) {
  testPosix(
    `${command} preserves a launched ripgrep wrapper's exit ${status}${rawHome ? " with raw HOME" : ""}${shebang ? "" : " without a shebang"}`,
    () => {
      const f = fixture();
      rmSync(join(f.repo, ".git"), { recursive: true });
      f.write("scope/visible.py");
      const first = join(f.root, "first");
      mkdirSync(first);
      script(
        join(first, "rg"),
        `${shebang ? "#!/bin/sh\n" : ""}printf "synthetic tool failure\\n\\00000000000-0000-4000-8000-000000000000\\000127\\000\\n" >&2\nexit ${status}\n`,
      );
      writeFileSync(f.out, "previous\n");
      const result = runPathInventory(
        f,
        command,
        {
          ...f.toolEnvironment,
          PATH: `${first}${delimiter}${f.toolEnvironment["PATH"] ?? ""}`,
          CODEX_SECURITY_GIT: "",
        },
        rawHome,
      );
      expect(result.status).toBe(command === inventory ? 2 : 1);
      expect(result.stderr).toContain("synthetic tool failure");
      expect(result.stderr).toContain(
        "\u000000000000-0000-4000-8000-000000000000\u0000127\u0000",
      );
      expect(f.read()).toBe("previous\n");
    },
  );
}

for (const [tool, rawHome] of [
  ["git", false],
  ["rg", true],
] as const)
  testPosix(
    `inventory does not pass its startup pipe to ${tool} wrappers${rawHome ? " with raw HOME" : ""}`,
    () => {
      const f = fixture();
      f.write("scope/visible.py");
      if (tool === "rg") rmSync(join(f.repo, ".git"), { recursive: true });
      const executable = Bun.which(tool, { PATH: f.toolEnvironment["PATH"] });
      expect(executable).not.toBeNull();
      const tools = join(f.root, "tools");
      mkdirSync(tools);
      const wrapper = join(tools, tool);
      const descriptor = join(f.root, "startup-pipe");
      script(
        wrapper,
        `#!/bin/sh
state=closed
for fd in /dev/fd/*; do
  case "$fd" in /dev/fd/0|/dev/fd/1|/dev/fd/2) continue;; esac
  if [ -p "$fd" ] || [ -S "$fd" ]; then state=inherited; fi
done
printf '%s' "$state" > '${descriptor.replaceAll("'", "'\\''")}'
exec '${executable!.replaceAll("'", "'\\''")}' "$@"
`,
      );
      const result = runPathInventory(
        f,
        scoped,
        {
          ...f.toolEnvironment,
          PATH: `${tools}${delimiter}${f.toolEnvironment["PATH"] ?? ""}`,
          CODEX_SECURITY_GIT: tool === "git" ? wrapper : "",
        },
        rawHome,
      );
      expect(result.status, result.stderr).toBe(0);
      expect(JSON.parse(f.read()).path).toBe("scope/visible.py");
      expect(readFileSync(descriptor, "utf8")).toBe("closed");
    },
  );

testWindows("rejects existing NTFS streams in both scope inventories", () => {
  const f = fixture();
  const stream = "source.ts:hidden";
  f.write("source.ts");
  f.write(stream);
  for (const [command, args, status] of [
    [inventory, ["--scope", stream], 2],
    [scoped, f.scopeArgs(stream), 1],
  ] as const) {
    const result = f.run(command, [...args]);
    expect(result.status).toBe(status);
    expect(result.stderr).toContain("NTFS alternate data stream");
    expect(existsSync(f.out)).toBe(false);
  }
});

test("path inventory preserves scope prefixes, hidden and ignored tracked files in byte order", () => {
  const f = fixture();
  const names = [
    "src/alpha.py",
    "src/binary",
    ...(windows ? [] : ["src/literal:colon\\backslash.py"]),
    "src/résumé.py",
  ];
  for (const path of names) f.write(path);
  f.write("src/binary", Buffer.from([0]));
  f.write(".hidden/source.py");
  f.write(".gitignore", "ignored/\n.svn/\n");
  f.write("ignored/untracked.py");
  for (const path of ["ignored/tracked.py", ".svn/metadata", "src/.svn/file"]) {
    f.write(path);
    git(f.repo, "add", "--force", path);
  }
  const prefixed = names.map((name) => "./" + name);
  expect(f.files()).toEqual([
    "./.gitignore",
    "./.hidden/source.py",
    "./ignored/tracked.py",
    ...prefixed,
  ]);
  expect(f.files("./src")).toEqual(prefixed);
  expect(f.files("src/résumé.py")).toEqual(["src/résumé.py"]);
  expect(f.files("src/.svn/file")).toEqual([]);
  expect(f.paths("src", "src/.svn/file")).toEqual(names);
});

function registeredInventory() {
  const f = fixture();
  f.write("source");
  const args = f.scopeArgs("source");
  const scanDir = join(f.root, "scan");
  mkdirSync(scanDir);
  const output = join(scanDir, "scoped-source-input.jsonl");
  const receipt = join(scanDir, "scoped-source-input.receipt.json");
  const scanId = randomUUID();
  const env = {
    ...f.toolEnvironment,
    CODEX_SECURITY_SCAN_DIR: scanDir,
    CODEX_SECURITY_SCAN_ID: scanId,
    CODEX_SECURITY_REPOSITORY: f.repo + sep + ".",
    CODEX_SECURITY_TARGET_PATHS_FILE: args[1]!,
  };
  const generate = (overrides: NodeJS.ProcessEnv = {}, out = output) =>
    f.run(scoped, [...args, "--out", out], { ...env, ...overrides });
  return { f, output, receipt, scanId, generate, scopes: args[1]! };
}

test("make-repo-scope-input reports the count for its registered inventory", () => {
  const { f, output, receipt, scanId, generate, scopes } =
    registeredInventory();
  const otherScopes = join(f.root, "alternate.json");
  copyFileSync(scopes, otherScopes);
  const run = (overrides: NodeJS.ProcessEnv = {}, out = output) => {
    const result = generate(overrides, out);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout.trimEnd()).toBe(`Wrote 1 scoped paths to ${out}`);
  };
  for (const mismatch of [
    { CODEX_SECURITY_SCAN_ID: "" },
    { CODEX_SECURITY_REPOSITORY: f.root },
    { CODEX_SECURITY_TARGET_PATHS_FILE: otherScopes },
    { CODEX_SECURITY_SCAN_DIR: f.root },
  ]) {
    run(mismatch);
    expect(existsSync(receipt)).toBe(false);
  }
  const custom = join(f.root, "出力.jsonl");
  run({}, custom);
  expect(parseRows(readFileSync(custom, "utf8"))).toMatchObject([
    { path: "source" },
  ]);
  expect(existsSync(receipt)).toBe(false);

  const existing = statSync(output, { bigint: true });
  run();
  const inventory = readFileSync(output);
  const written = statSync(output, { bigint: true });
  expect(written.ino).toBe(existing.ino);
  expect(written.mode).toBe(existing.mode);
  if (process.platform !== "win32") {
    expect(statSync(receipt).mode & 0o777).toBe(0o600);
  }
  expect(JSON.parse(readFileSync(receipt, "utf8"))).toEqual({
    scanId,
    repository: f.repo,
    count: 1,
  });
  rmSync(receipt);
  mkdirSync(receipt);
  run();
  expect(readFileSync(output)).toEqual(inventory);
});

test.skipIf(process.getuid?.() === 0)(
  "registered scope inventory preserves read-only output and reports the write failure",
  () => {
    const { output, receipt, generate } = registeredInventory();
    writeFileSync(output, "existing inventory");
    chmodSync(output, 0o444);
    try {
      const result = generate();
      expect(result.status).toBe(1);
      expect(result.stdout).toBe("");
      expect(readFileSync(output, "utf8")).toBe("existing inventory");
      expect(existsSync(receipt)).toBe(false);
    } finally {
      chmodSync(output, 0o600);
    }
  },
);

test("mixed file and directory scopes keep explicit and ignored tracked files without widening the directory", () => {
  const f = fixture();
  f.write(".gitignore", ".env\nvendor/\n");
  f.write("outside.py");
  f.write("src/.env");
  f.write("src/Dockerfile");
  f.write("src/vendor/untracked.py");
  f.write("src/vendor/asset.png", Buffer.from([0]));
  f.write("direct.bin", Buffer.from([0]));
  git(f.repo, "add", "--force", "src/vendor/asset.png");
  expect(f.paths("src", "direct.bin", "src/Dockerfile")).toEqual([
    "direct.bin",
    "src/Dockerfile",
    "src/vendor/asset.png",
  ]);
  expect(f.paths("src/vendor", "src/.env")).toEqual([
    "src/.env",
    "src/vendor/asset.png",
  ]);
});

test("both diff modes select changed sources and preview text without including binary tails", () => {
  const f = fixture();
  f.write("changed.py", "old\n");
  f.write("deleted.py", "delete\n");
  f.write("renamed.py", "rename\n");
  f.commit();
  git(f.repo, "branch", "changed.py");
  rmSync(join(f.repo, "deleted.py"));
  git(f.repo, "mv", "renamed.py", "moved.py");
  f.write("staged", "index\n");
  git(f.repo, "add", ".");
  f.write("changed.py", "unstaged\n");
  f.write("untracked", "local\n");
  f.write("binary", Buffer.from([0]));
  const source = "    text = 'café 😀\t  �\u0085a separator'  ";
  const body = "\n \t\n" + source + "\r\n    return text  \r\n\n";
  const preview = source + "\n    return text  ";
  f.write("empty", "");
  f.write("incomplete", Buffer.from([0xff, 0xfe, 0]));
  for (const [prefix, bytes] of [
    ["ok", body],
    ["binary", "x".repeat(96 * 1024) + "\0"],
  ]) {
    f.write(prefix + "8", bytes);
    const utf16 = Buffer.from("\ufeff" + bytes, "utf16le");
    f.write(prefix + "LE", utf16);
    f.write(prefix + "BE", utf16.swap16());
  }
  f.write(
    "late-bom",
    Buffer.concat([
      Buffer.alloc(64 * 1024, 120),
      Buffer.from([0xff, 0xfe, 104, 0, 105, 0]),
    ]),
  );
  f.write(
    "window",
    "\n".repeat(64_000) + "kept\n" + "\n".repeat(16_000) + "outside_window\n",
  );
  const expected = {
    "changed.py": "unstaged",
    "deleted.py": "",
    empty: "",
    incomplete: "",
    "moved.py": "rename",
    ok8: preview,
    okBE: preview,
    okLE: preview,
    "renamed.py": "",
    staged: "index",
    untracked: "local",
    window: "kept",
  };
  f.diff("changed.py", "local-patch", expected);
  f.commit();
  f.write("changed.py", "wrong source\n");
  f.write("extra");
  f.diff("changed.py", "revisions", expected);
});
for (const budget of [0, -1, 30, 220]) {
  test(`preview budget ${budget} preserves source and complete UTF-8 units`, () => {
    const f = fixture(),
      source = Array.from(
        { length: 40 },
        (_, index) =>
          `line_${String(index).padStart(2, "0")} ${"😀".repeat(20)}`,
      ).join("\n");
    f.write("source", source);
    const preview = f.localRows(["--preview-bytes", String(budget)])[0]!
      .preview!;
    expect(Buffer.byteLength(preview)).toBeLessThanOrEqual(Math.max(0, budget));
    expect(preview).not.toContain("\ufffd");
    if (budget <= 0) expect(preview).toBe("");
    else if (budget === 30) expect(preview).toBe("line_00 " + "😀".repeat(5));
    else {
      expect(preview).toContain("line_39");
      expect(preview).toContain("...");
    }
  });
}

test("explicit scope names are literal and JSONL escapes Unicode separators", () => {
  const f = fixture();
  const name = "audit\u0085line\u2028paragraph\u2029.py";
  f.write(name);
  f.write("~literal/file");
  const text = f.success(scoped, f.scopeArgs(name, "~literal"));
  expect(text).not.toMatch(/[\u0085\u2028\u2029]/u);
  expect(parseRows(text).map((row) => row.path)).toEqual([
    name,
    "~literal/file",
  ]);
});

test("selected revisions list deleted and renamed files in a partial clone", () => {
  const f = fixture("source", "partial");
  git(f.repo, "config", "uploadpack.allowFilter", "true");
  const original = "print(1)\n".repeat(10);
  f.write("deleted blob", "delete\n");
  f.write("renamed.py", original);
  const base = f.commit();
  git(f.repo, "rm", "deleted blob");
  git(f.repo, "mv", "renamed.py", "moved.py");
  const edited = original + "print(2)";
  f.write("moved.py", edited);
  f.commit();

  const source = pathToFileURL(f.repo).href;
  git(f.root, "clone", "--filter=blob:none", source, "partial");
  f.diff(base, "revisions", {
    "deleted blob": "",
    "moved.py": edited,
    "renamed.py": "",
  });
  const clone = join(f.root, "partial");
  const missing = git(clone, "rev-list", "--objects", "--missing=print", base);
  expect(missing.match(/^\?/gmu)).toHaveLength(2);
});

test("local diff retains the historical text when a rename destination cannot be reviewed", () => {
  const f = fixture();
  f.write("moved.py", "still selectable\n");
  f.write("removed.py", "destination missing\n");
  f.write("excluded.py", "destination excluded\n");
  f.write("linked.py", "destination replaced by link\n");
  f.write("binary", Buffer.from("\0historical binary"));
  const base = f.commit();
  git(f.repo, "config", "diff.renames", "true");
  mkdirSync(join(f.repo, ".svn"));
  for (const [source, destination] of [
    ["moved.py", "live.py"],
    ["removed.py", "missing.py"],
    ["excluded.py", ".svn/file.py"],
    ["linked.py", "link"],
    ["binary", "missing.bin"],
  ] as const) {
    git(f.repo, "mv", source, destination);
  }
  git(f.repo, "update-index", "--skip-worktree", "missing.py", "missing.bin");
  rmSync(join(f.repo, "missing.py"));
  rmSync(join(f.repo, "missing.bin"));
  rmSync(join(f.repo, "link"));
  const outside = join(f.root, "outside");
  mkdirSync(outside);
  symlinkSync(outside, join(f.repo, "link"), "junction");

  f.diff(base, "local-patch", {
    "excluded.py": "",
    "linked.py": "",
    "live.py": "still selectable",
    "moved.py": "",
    "removed.py": "",
  });
});

for (const mode of ["revisions", "local-patch"]) {
  test(mode + " reviews replaced files from the base", () => {
    const f = fixture();
    git(f.repo, "config", "--local", "core.symlinks", "true");
    const file = join(f.repo, "to-file");
    const undone = join(f.repo, "undone");
    const link = (path: string) => symlinkSync("README.md", path, "file");
    f.write("README.md");
    link(file);
    link(undone);
    const submodule = f.write("to-submodule", "module\n");
    const symbolic = f.write("to-link", "link\n");
    const base = f.commit();
    for (const path of [file, undone, symbolic, submodule]) rmSync(path);
    link(symbolic);
    writeFileSync(file, "source\n");
    writeFileSync(undone, "temporary\n");
    git(f.repo, "add", ".");
    mkdirSync(submodule);
    git(
      f.repo,
      "update-index",
      "--add",
      "--cacheinfo",
      "160000," + base + ",to-submodule",
    );
    rmSync(undone);
    link(undone);
    if (mode === "revisions") {
      git(f.repo, "add", "undone");
      git(f.repo, "commit", "-qm", "type changes");
    }
    f.diff(base, mode, {
      "to-file": "source",
      "to-link": "",
      "to-submodule": "",
    });
  });
}

testPosix(
  "local patch follows the working tree after staging a type change",
  () => {
    const f = fixture();
    const file = f.write("rule.conf", "original\n");
    const base = f.commit();
    rmSync(file);
    symlinkSync("replacement", file);
    git(f.repo, "add", "rule.conf");
    f.diff(base, "local-patch", { "rule.conf": "" });
    rmSync(file);
    writeFileSync(file, "original\n");
    f.diff(base, "local-patch", {});
    writeFileSync(file, "revised\n");
    f.diff(base, "local-patch", { "rule.conf": "revised" });
  },
);

test("local patch keeps deletions and skips additions beneath linked directories", () => {
  const f = fixture();
  const inside = join(f.repo, "target");
  const outside = join(f.root, "repository-extra");
  mkdirSync(outside);
  f.write(".gitignore", "target/\n");
  f.write("target/source", "unrelated\n");
  f.write("renamed.py", "moved\n");
  writeFileSync(join(outside, "source"), "private\n");
  writeFileSync(join(outside, "changed"), Buffer.from([0]));
  f.write("outside/changed", "before\n");
  const base = f.commit();
  f.write("outside/changed", "after\n");
  f.commit();
  git(f.repo, "update-index", "--skip-worktree", "outside/changed");
  mkdirSync(join(f.repo, "inside"));
  git(f.repo, "mv", "renamed.py", "inside/source");
  f.write("outside/source", "staged\n");
  git(f.repo, "add", "outside/source");
  for (const [name, target] of [
    ["inside", inside],
    ["outside", outside],
  ] as const) {
    rmSync(join(f.repo, name), { recursive: true });
    symlinkSync(target, join(f.repo, name), "junction");
  }
  const guarded = [join(f.repo, "outside"), outside].flatMap((dir) => [
    join(dir, "source"),
    join(dir, "changed"),
  ]);
  const marker = join(f.root, "read-attempt");
  writeFileSync(marker, "untouched");
  const env = f.preload(`
const fs = require("node:fs");
const open = fs.openSync;
fs.openSync = (path, ...args) => {
  if (${JSON.stringify(guarded)}.includes(String(path))) {
    fs.writeFileSync(${JSON.stringify(marker)}, "opened");
    throw new Error("Synthetic outside-file read tripwire");
  }
  return open(path, ...args);
};
`);
  const ranked = f.rows(ranking, rankArgs(base, "local-patch"), env);
  expect(ranked.map(({ path, preview }) => [path, preview])).toEqual([
    ["outside/changed", ""],
    ["renamed.py", ""],
  ]);
  const files = f.success(inventory, diffScopeArgs(base, "local-patch"), env);
  expect(lines(files)).toEqual(["outside/changed", "renamed.py"]);
  expect(readFileSync(marker, "utf8")).toBe("untouched");
});

testPermissions("local diff skips unreadable samples", () => {
  const f = fixture();
  f.write("base");
  const base = f.commit();
  f.write("readable", "yes");
  chmodSync(f.write("unreadable"), 0);
  f.diff(base, "local-patch", { readable: "yes" });
});
testPermissions(
  "ignored tracked access errors preserve the existing inventory",
  () => {
    const f = fixture();
    f.write(".gitignore", "ignored/\n");
    f.write("ignored/tracked.py");
    f.write("visible.py");
    git(f.repo, "add", "--force", "ignored/tracked.py");
    writeFileSync(f.out, "previous\n");
    const directory = join(f.repo, "ignored");
    chmodSync(directory, 0);
    try {
      const result = f.run(inventory, ["--scope", "."]);
      expect(result.status).toBe(2);
      expect(result.stderr).toMatch(/EACCES|permission denied/iu);
      expect(f.read()).toBe("previous\n");
    } finally {
      chmodSync(directory, 0o700);
    }
  },
);

testPermissions(
  "inventories ignored tracked files in search-only directories",
  () => {
    const f = fixture();
    f.write(".gitignore", "ignored/\n");
    git(f.repo, "add", "--force", f.write("ignored/source.ts"));
    const directory = join(f.repo, "ignored");
    const alias = join(f.repo, "alias");
    symlinkSync(f.repo, alias, "dir");
    chmodSync(directory, 0o111);
    try {
      expect(f.files()).toContain("./ignored/source.ts");
      f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] =
        '["ignored/other.ts"]';
      expect(f.files()).toContain("./ignored/source.ts");
      expect(f.files(alias)).toContain("./ignored/source.ts");
      f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] = '["IGNORED"]';
      expect(f.files().includes("./ignored/source.ts")).toBe(
        !existsSync(join(f.repo, "IGNORED")),
      );
      f.toolEnvironment["CODEX_SECURITY_LITERAL_EXCLUSIONS"] = "1";
      expect(f.files(alias)).toContain("./ignored/source.ts");
      f.toolEnvironment["CODEX_SECURITY_EXCLUDE_PATHS"] =
        '["alias/ignored/source.ts"]';
      expect(f.files(alias)).not.toContain("./ignored/source.ts");
    } finally {
      chmodSync(directory, 0o700);
    }
  },
);

testPosix(
  "make-repo-scope-input skips candidates that become inaccessible after enumeration",
  () => {
    const f = fixture();
    const blocked = f.write("blocked.py");
    f.write("visible.py");
    git(f.repo, "add", ".");
    const env = f.preload(`const fs = require("node:fs");
const original = fs.lstatSync;
let enumerated = false;
fs.lstatSync = (path, ...args) => {
  if (String(path) === ${JSON.stringify(blocked)}) {
    if (enumerated) throw Object.assign(new Error("Synthetic access denial"), {code: "EACCES"});
    enumerated = true;
  }
  return original(path, ...args);
};
`);
    expect(f.rows(scoped, f.scopeArgs(), env).map((r) => r.path)).toEqual([
      "visible.py",
    ]);
  },
);

test("diff ranking retains Git diagnostics and escapes terminal controls", () => {
  const f = fixture();
  f.write("source");
  f.commit();
  const revision = "missing-café-\u009b\u2028\u2029";
  const result = f.run(ranking, ["--base", revision]);
  expect(result.status).toBe(1);
  expect(result.stderr).toContain("Git diff failed with exit code");
  expect(result.stderr).toContain("missing-café-\\u009b\\u2028\\u2029");
  expect(result.stderr).not.toContain(revision);
});

test("failed inventory generation preserves the existing file", () => {
  const f = fixture();
  f.write("source");
  writeFileSync(f.out, "previous\n");
  for (const args of [
    ["--scope", "missing"],
    ["--scope", ".."],
    ["--scope", ".", "--diff-base", "missing-revision"],
    diffScopeArgs("missing-revision", "local-patch"),
  ]) {
    expect(f.run(inventory, args).status).toBe(2);
    expect(f.read()).toBe("previous\n");
  }
  const absent = f.run(inventory, ["--scope", "."], {
    ...process.env,
    PATH: f.root,
  });
  expect(absent.status).toBe(2);
  expect(f.read()).toBe("previous\n");
});

test("make-repo-scope-input ignores tracked descendants replaced by symlinks", () => {
  const f = fixture();
  f.write("src/nested/source");
  f.commit();
  rmSync(join(f.repo, "src", "nested"), { recursive: true });
  const outside = join(f.root, "outside");
  mkdirSync(outside);
  writeFileSync(join(outside, "source"), "external\n");
  symlinkSync(outside, join(f.repo, "src", "nested"), "junction");
  expect(f.rows(scoped, f.scopeArgs("src"))).toEqual([]);
});

testPosix("line-breaking paths fail without replacing inventory", () => {
  for (const [name, scope, diff] of [
    ["ignored/bad\rname", ".", false],
    ["app/bad\nname", "./app", false],
    ["app/bad\r\nname", "app/bad\r\nname", false],
    ["app/bad\nname", ".", true],
  ] as const) {
    const f = fixture();
    f.write(".gitignore", "ignored/\n");
    const base = f.commit();
    f.write(name);
    if (name.startsWith("ignored/")) git(f.repo, "add", "--force", "--", name);
    writeFileSync(f.out, "previous\n");
    const result = f.run(inventory, [
      "--scope",
      scope,
      ...(diff ? ["--diff-base", base, "--diff-mode", "local-patch"] : []),
    ]);
    expect(result.status, result.stderr).toBe(2);
    expect(f.read()).toBe("previous\n");
  }
});

for (const mode of ["revisions", "local-patch"]) {
  test.skipIf(process.platform !== "linux")(
    `${mode} diff inventory preserves raw POSIX filename bytes`,
    () => {
      const f = fixture();
      f.write("source");
      const base = f.commit();
      const name = Buffer.from([0x63, 0x61, 0x66, 0xe9, 0x2e, 0x70, 0x79]);
      writeFileSync(Buffer.concat([Buffer.from(f.repo + "/"), name]), "text\n");
      if (mode === "revisions") f.commit();
      const result = f.run(inventory, diffScopeArgs(base, mode));
      expect(result.status, result.stderr).toBe(0);
      expect(readFileSync(f.out)).toEqual(
        Buffer.concat([name, Buffer.from("\n")]),
      );
    },
  );
}
test("inventory excludes nested Git metadata and handles long destination names", () => {
  const f = fixture();
  f.write("nested/source");
  git(join(f.repo, "nested"), "init", "-q");
  const out = join(f.root, "文".repeat(85));
  const result = f.run(inventory, ["--scope", ".", "--out", out]);
  expect(result.status, result.stderr).toBe(0);
  expect(readFileSync(out, "utf8")).toBe("./nested/source\n");
});

test("an absolute scope cannot enter through a sibling junction and ..", () => {
  const f = fixture("repo");
  f.write("source");
  f.write("repo/source"); // A blind prefix slice would check this unrelated file.
  const link = join(f.root, "x");
  symlinkSync(f.repo, link, "junction");
  const scope = [link, "..", "repo", "source"].join(sep);
  expect(f.run(scoped, f.scopeArgs(scope)).status).toBe(1);
});

test("scope inventory rejects escaping paths and symbolic links before lexical traversal", () => {
  const f = fixture();
  const source = f.write("src/source");
  const escaped = f.run(scoped, f.scopeArgs("../requested-scopes.json"));
  expect(escaped.status).toBe(1);
  symlinkSync(join(f.repo, "src"), join(f.repo, "alias"), "junction");
  const scopes = [
    "alias/source",
    "alias/../src/source",
    `${f.root}${sep}.${sep}repository${sep}alias${sep}..${sep}src${sep}source`,
  ];
  if (windows) {
    expect(f.paths(toNamespacedPath(source))).toEqual(["src/source"]);
    scopes.push(toNamespacedPath(f.repo) + "\\alias\\..\\src\\source");
  } else {
    symlinkSync(source, join(f.repo, "src", "alias"));
    scopes.push("src/alias");
  }
  for (const scope of scopes) {
    const result = f.run(scoped, f.scopeArgs(scope));
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("symbolic links");
  }
});

testPosix(
  "path inventory refuses output symlinks and creates private replacement files",
  () => {
    const f = fixture();
    f.write("source");
    const target = join(f.root, "existing");
    writeFileSync(target, "untouched\n");
    symlinkSync(target, f.out);
    const rejected = f.run(inventory, ["--scope", "."]);
    expect(rejected.status).toBe(2);
    expect(rejected.stderr).toContain("symbolic link");
    expect(readFileSync(target, "utf8")).toBe("untouched\n");
    rmSync(f.out);
    f.success(inventory, ["--scope", "."]);
    expect(statSync(f.out).mode & 0o777).toBe(0o600);
  },
);

const ending = "\r\n";
testPosix(
  `launchers preserve POSIX roots ending ${JSON.stringify(ending)} and scoped names through Git and ripgrep`,
  () => {
    const f = fixture();
    f.write("source", "selected revision\n");
    const base = f.commit();
    f.write("source", "current revision\n");
    f.commit();
    const rawRoot = Buffer.concat([
      Buffer.from(f.root + "/raw-"),
      pathNameBytes,
      Buffer.from("'`$" + ending),
    ]);
    renameSync(f.repo, rawRoot);
    const rawScope = Buffer.concat([
      Buffer.from("scope-"),
      pathNameBytes,
      Buffer.from("'`$"),
    ]);
    mkdirSync(Buffer.concat([rawRoot, Buffer.from("/"), rawScope]));
    writeFileSync(
      Buffer.concat([
        rawRoot,
        Buffer.from("/"),
        rawScope,
        Buffer.from("/entry"),
      ]),
      "scoped source\n",
    );

    const launcher = join(PLUGIN_ROOT, "scripts", "launch_codex_security_mcp");
    const run = (command: string) =>
      spawnSync(
        "/bin/sh",
        [
          "-c",
          [
            `repository=$(printf '%b.' '${octal(rawRoot)}'); repository=\${repository%.}`,
            `scope=$(printf '%b.' '${octal(rawScope)}'); scope=\${scope%.}`,
            `exec "$1" --helper "$2" --repo "$repository" --out "$3" ${command === inventory ? '--scope "$scope"' : '--base "$4" --head HEAD'}`,
          ].join("\n"),
          "inventory-fixture",
          launcher,
          command,
          f.out,
          base,
        ],
        { encoding: "utf8", env: f.toolEnvironment },
      );
    const diff = run(ranking);
    expect(diff.status, diff.stderr).toBe(0);
    expect(JSON.parse(f.read()).preview).toBe("current revision");
    const files = run(inventory);
    expect(files.status, files.stderr).toBe(0);
    expect(readFileSync(f.out)).toEqual(
      Buffer.concat([rawScope, Buffer.from("/entry\n")]),
    );
  },
);

test("Git inventory clears inherited repository selection and keeps forced tracked files", () => {
  const f = fixture();
  f.write(".gitignore", "tracked.py\n");
  f.write("tracked.py");
  git(f.repo, "add", "--force", "tracked.py");
  const env = {
    ...process.env,
    [process.platform === "win32" ? "gIt_DiR" : "GIT_DIR"]: join(
      f.root,
      "missing-git",
    ),
    [process.platform === "win32" ? "gIt_WoRk_TrEe" : "GIT_WORK_TREE"]: f.root,
  };
  expect(f.rows(scoped, f.scopeArgs(), env)).toEqual([
    { path: ".gitignore" },
    { path: "tracked.py" },
  ]);
});

testPosix("path inventories exceed the default execFile output buffer", () => {
  const f = fixture(),
    bin = join(f.root, "bin");
  mkdirSync(bin);
  const command = join(bin, "rg"),
    count = 20_000,
    prefix = "source-".repeat(15);
  script(
    command,
    `#!${node}\nfor(let index=0;index<${count};index++) process.stdout.write(${JSON.stringify(prefix)}+String(index).padStart(5,'0')+'\\0');\n`,
  );
  const result = f.run(inventory, ["--scope", "."], {
    ...process.env,
    PATH: bin,
    CODEX_SECURITY_GIT: "",
  });
  expect(result.status, result.stderr).toBe(0);
  const rows = f.read().trimEnd().split("\n");
  expect(rows.length).toBe(count);
  expect(rows[0]).toBe(prefix + "00000");
  expect(rows.at(-1)).toBe(prefix + "19999");
});

test("explicit scopes preserve literal glob, tilde and colon filenames", () => {
  const f = fixture();
  const files =
    process.platform === "win32"
      ? ["src/[slug]/page.tsx", "~/example.ts"]
      : [
          "src/[slug]/page.tsx",
          "src/star*file.ts",
          "src/question?file.ts",
          "~/example.ts",
          "module:handler.ts",
        ];
  for (const path of [
    ...files,
    "src/s/page.tsx",
    "src/l/page.tsx",
    "src/starOtherfile.ts",
    "src/questionXfile.ts",
  ])
    f.write(path);
  f.commit();
  expect(f.paths("src/[slug]", ...files.slice(1))).toEqual([...files].sort());
});

for (const tool of ["rg", "git"]) {
  testPosix(
    tool + " children receive raw inherited paths and loader settings",
    () => {
      const f = fixture();
      f.write("visible.py");
      f.write("hidden.py");
      const raw = Buffer.concat([Buffer.from(f.root + "/raw-"), pathNameBytes]);
      mkdirSync(raw);
      const file = (name: string) =>
        Buffer.concat([raw, Buffer.from("/" + name)]);
      const bin = file(tool);
      script(file("env-child"), '#!/bin/sh\nprintf ran > "$HOME/marker"\n');
      writeFileSync(file(".gitignore_global"), "hidden.py\n");
      writeFileSync(
        file(".gitconfig"),
        "[core]\nexcludesFile = ~/.gitignore_global\n",
      );
      writeFileSync(file("rgconfig"), "--glob\n!hidden.py\n");
      const keys =
        tool === "git"
          ? [
              "XDG_CONFIG_HOME",
              "GIT_CONFIG_SYSTEM",
              "GIT_CONFIG_GLOBAL",
              "GIT_CONFIG_PARAMETERS",
              "GIT_CONFIG_KEY_0",
              "GIT_CONFIG_VALUE_0",
            ]
          : [];
      const config =
        "config=$(printf '%b.' '" +
        octal(Buffer.concat([raw, Buffer.from("' $literal\n")])) +
        "'); config=${config%.}";
      script(
        bin,
        [
          "#!/bin/sh",
          "set -e",
          config,
          'test "$LD_LIBRARY_PATH" = "$config"',
          'test "$LD_PROFILE_OUTPUT" = "$config"',
          'test "${LD_PROFILE+x}" = x && test -z "$LD_PROFILE"',
          'test -z "${LD_PRELOAD+x}"',
          ...keys.map((key) => 'test "$' + key + '" = "$config"'),
          ...(tool === "git"
            ? [
                "unset " + keys.join(" "),
                'test -z "${GIT_DIR+x}"',
                'test "$GIT_LITERAL_PATHSPECS" = 1',
              ]
            : []),
          "env-child",
          'exec "$INVENTORY_EXECUTABLE" "$@"',
          "",
        ].join("\n"),
      );
      if (tool === "rg") rmSync(join(f.repo, ".git"), { recursive: true });
      const command = tool === "git" ? scoped : inventory;
      const args = tool === "git" ? f.scopeArgs() : ["--scope", "."];
      const shell = [
        "directory=$(printf '%b' '" + octal(raw) + "')",
        'export HOME="$directory" PATH="$directory"',
        config,
        ...["LD_LIBRARY_PATH", "LD_PROFILE_OUTPUT", ...keys].map(
          (key) => "export " + key + '="$config"',
        ),
        tool === "git"
          ? 'export CODEX_SECURITY_GIT="$directory/git"'
          : 'export RIPGREP_CONFIG_PATH="$directory/rgconfig"',
        'exec "$@"',
      ].join("\n");
      const result = spawnSync(
        "/bin/sh",
        ["-c", shell, "raw-environment", node, ...f.argsFor(command, args)],
        {
          encoding: "utf8",
          env: {
            ...f.toolEnvironment,
            CODEX_SECURITY_GIT: "",
            GIT_DIR: join(f.root, "wrong-git"),
            GIT_CONFIG_NOSYSTEM: "1",
            GIT_CONFIG_COUNT: undefined,
            GIT_LITERAL_PATHSPECS: "0",
            LD_PROFILE: "",
            LD_PRELOAD: undefined,
            INVENTORY_EXECUTABLE: tool === "git" ? Bun.which("git")! : f.rg,
          },
        },
      );
      expect(result.status, result.stderr).toBe(0);
      expect(readFileSync(file("marker"), "utf8")).toBe("ran");
      if (tool === "git")
        expect(parseRows(f.read())).toEqual([{ path: "visible.py" }]);
      else expect(lines(f.read())).toEqual(["./visible.py"]);
    },
  );
}
testPosix("Git discovery distinguishes absent and empty PATH", () => {
  const f = fixture();
  f.write(".gitignore", "retained.txt\n");
  f.write("retained.txt");
  git(f.repo, "add", "--force", "retained.txt");
  const env = {
    ...process.env,
    CODEX_SECURITY_GIT: undefined,
    PATH: undefined,
  };
  expect(f.rows(scoped, f.scopeArgs(), env).map((r) => r.path)).toContain(
    "retained.txt",
  );
  expect(f.run(scoped, f.scopeArgs(), { ...env, PATH: "" }).status).not.toBe(0);
});
test("absolute file scopes work when the repository is a filesystem root", () => {
  const f = fixture();
  const source = f.write("source.py");
  const root = parse(f.repo).root;
  const rows = f.rows(scoped, ["--repo", root, ...f.scopeArgs(source)]);
  expect(rows).toEqual([{ path: relative(root, source).split(sep).join("/") }]);
});
testWindows("drive-relative scopes stay anchored to the repository", () => {
  const f = fixture();
  f.write("src/source.py");
  expect(f.paths(parse(f.repo).root.slice(0, 2) + "src")).toEqual([
    "src/source.py",
  ]);
});
testPermissions(
  "tracked files replaced by directories prune metadata and skip unreadable descendants",
  () => {
    const f = fixture();
    f.write("replacement");
    f.commit();
    rmSync(join(f.repo, "replacement"));
    f.write("replacement/readable");
    f.write("replacement/blocked/secret");
    f.write("replacement/.git/private");
    const blocked = join(f.repo, "replacement/blocked");
    chmodSync(blocked, 0);
    try {
      expect(f.paths()).toEqual(["replacement/readable"]);
    } finally {
      chmodSync(blocked, 0o700);
    }
  },
);
test("inventory skips stale tracked entries after deletion and directory replacement", () => {
  const f = fixture();
  f.write("deleted.py");
  f.write("replaced/source.py");
  git(f.repo, "add", ".");
  rmSync(join(f.repo, "deleted.py"));
  rmSync(join(f.repo, "replaced"), { recursive: true });
  f.write("replaced");
  expect(f.rows().map((row) => row.path)).toEqual(["replaced"]);
});

testWindows(
  "skips indexed files replaced by a junction back to the repository",
  () => {
    const f = fixture();
    const junction = f.write("cycle");
    f.write("visible");
    f.commit();
    rmSync(junction);
    symlinkSync(f.repo, junction, "junction");
    try {
      expect(f.paths()).toEqual(["visible"]);
    } finally {
      rmSync(junction, { recursive: true, force: true });
    }
  },
);
test("normalizes redundant components under a dotted-I repository", () => {
  const f = fixture("İrepository");
  f.write("src/source.py");
  expect(
    f.paths(f.root + sep + "." + sep + sep + "İrepository" + sep + "src"),
  ).toEqual(["src/source.py"]);
});
test("diff inventory expands a home-relative repository scope", () => {
  const f = fixture();
  f.write("source.py", "before\n");
  const base = f.commit();
  f.write("source.py", "after\n");
  const result = f.run(
    inventory,
    [
      "--scope",
      "~/repository",
      "--diff-base",
      base,
      "--diff-mode",
      "local-patch",
    ],
    { ...process.env, HOME: f.root, USERPROFILE: f.root },
  );
  expect(result.status, result.stderr).toBe(0);
  expect(f.read()).toBe("source.py\n");
});

for (const rawHome of [false, true])
  testPosix(
    `inventory falls back to ripgrep when selected Git's interpreter is missing${rawHome ? " with raw HOME" : ""}`,
    () => {
      const f = fixture();
      f.write("scope/source.py");
      const selectedGit = join(f.root, "git");
      script(selectedGit, `#!${join(f.root, "missing-interpreter")}\n`);
      const result = runPathInventory(
        f,
        scoped,
        {
          ...f.toolEnvironment,
          CODEX_SECURITY_GIT: selectedGit,
        },
        rawHome,
      );
      expect(result.status, result.stderr).toBe(0);
      expect(JSON.parse(f.read()).path).toBe("scope/source.py");
    },
  );
for (const raw of [false, true])
  testPosix(
    `make-repo-scope-input safely falls back with ${raw ? "non-executable ripgrep and raw" : "missing ripgrep and ordinary"} paths`,
    () => {
      const f = fixture();
      rmSync(join(f.repo, ".git"), { recursive: true });
      f.write("scope/visible.py", "source\n");
      f.write("outside.py");
      const repo = raw
        ? Buffer.concat([Buffer.from(f.root + "/repo-"), pathNameBytes])
        : Buffer.from(f.repo);
      if (raw) renameSync(f.repo, repo);
      const home = Buffer.concat([
        Buffer.from(f.root + "/home-"),
        raw ? Buffer.from([0xff]) : Buffer.from("plain"),
      ]);
      const bin = join(f.root, "bin");
      mkdirSync(bin);
      if (raw)
        writeFileSync(join(bin, "rg"), "#!/bin/sh\nexit 0\n", {
          mode: 0o600,
        });
      const path = Buffer.concat([
        Buffer.from(bin),
        raw ? Buffer.from([58, 47, 0xff]) : Buffer.alloc(0),
      ]);
      const scopes = join(f.root, "scopes.json");
      writeFileSync(scopes, '["scope"]');

      const script = [
        `HOME=$(printf '%b' '${octal(home)}'); export HOME`,
        `PATH=$(printf '%b' '${octal(path)}'); export PATH`,
        'exec "$1" "$2" --helper 3<&0 0</dev/null',
      ].join("\n");
      const input = Buffer.concat([
        Buffer.from("1\0"),
        home,
        Buffer.from("\0make-repo-scope-input\0--repo\0"),
        repo,
        Buffer.from(`\0--out\0${f.out}\0--scopes-file\0${scopes}\0`),
      ]).toString("hex");
      const run = () =>
        spawnSync("/bin/sh", ["-c", script, "inventory-env", node, helper], {
          encoding: "utf8",
          input,
          env: { ...process.env, CODEX_SECURITY_GIT: "" },
        });
      const result = run();
      expect(result.status, result.stderr).toBe(0);
      expect(JSON.parse(f.read())).toEqual({
        path: "scope/visible.py",
      });
      writeFileSync(
        Buffer.concat([repo, Buffer.from("/scope/.ignore")]),
        "visible.py\n",
      );
      writeFileSync(f.out, "previous\n");
      const ignored = run();
      expect(ignored.status).toBe(1);
      expect(ignored.stderr).toContain("without Git or ripgrep");
      expect(f.read()).toBe("previous\n");
    },
  );

testPermissions(
  "missing-tool fallback retains readable files beside unreadable directories",
  () => {
    const f = fixture();
    rmSync(join(f.repo, ".git"), { recursive: true });
    f.write("readable.py");
    f.write("blocked/private.py");
    const blocked = join(f.repo, "blocked");
    chmodSync(blocked, 0);
    try {
      const result = f.run(scoped, f.scopeArgs(), {
        ...process.env,
        CODEX_SECURITY_GIT: "",
        PATH: f.root,
      });
      expect(result.status, result.stderr).toBe(0);
      expect(JSON.parse(f.read())).toEqual({
        path: "readable.py",
      });
    } finally {
      chmodSync(blocked, 0o700);
    }
  },
);
for (const name of [
  ".git",
  ".gitignore",
  "nested/.ignore",
  "nested/.rgignore",
]) {
  testPosix(
    "missing tools must not bypass " + name + " in a selected tree",
    () => {
      const f = fixture();
      const selected = "scope";
      if (name !== ".git") rmSync(join(f.repo, ".git"), { recursive: true });
      f.write("scope/nested/source.py");
      const rules = join(f.root, "rules");
      writeFileSync(rules, "source.py\n");
      if (name !== ".git")
        symlinkSync(
          rules,
          join(f.repo, name.includes("/") ? selected : "", name),
        );
      const blocked = join(f.repo, "scope", "nested", "!blocked");
      mkdirSync(blocked, { mode: 0 });
      writeFileSync(f.out, "previous\n");
      try {
        const result = f.run(scoped, f.scopeArgs(selected), f.lookup(f.root));
        expect(result.status).toBe(1);
        expect(result.stderr).toContain("without Git or ripgrep");
        expect(f.read()).toBe("previous\n");
      } finally {
        chmodSync(blocked, 0o700);
      }
    },
  );
}
for (const [command, signal] of [
  [inventory, "TERM"],
  [scoped, "KILL"],
] as const)
  testPosix(
    `${command} preserves output when ripgrep is terminated by SIG${signal}`,
    () => {
      const f = fixture();
      f.write("partial.py");
      f.write("omitted.py");
      const bin = join(f.root, "bin");
      mkdirSync(bin);
      script(
        join(bin, "rg"),
        `#!/bin/sh\nprintf './partial.py\\0'\nkill -${signal} $$\n`,
      );
      writeFileSync(f.out, "previous\n");
      const result = f.run(
        command,
        command === scoped ? f.scopeArgs() : ["--scope", "."],
        { ...process.env, CODEX_SECURITY_GIT: "", PATH: bin },
      );
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain(`SIG${signal}`);
      expect(f.read()).toBe("previous\n");
    },
  );

test("retains ignored tracked paths within a component of a linked worktree", () => {
  const f = fixture();
  f.write(".gitignore", "ignored/\n");
  f.commit();
  const worktree = join(f.root, "worktree");
  git(f.repo, "worktree", "add", "-q", "--detach", worktree, "HEAD");
  const selected = join(worktree, "component");
  mkdirSync(join(selected, "ignored"), { recursive: true });
  for (const path of ["tracked", "untracked"])
    writeFileSync(join(selected, "ignored", path), path);
  git(selected, "add", "--force", "ignored/tracked");
  expect(
    lines(f.success(inventory, ["--repo", selected, "--scope", "."])),
  ).toEqual(["./ignored/tracked"]);
});

test("local diffs skip paths that resolve to metadata", () => {
  const f = fixture();
  f.write("keep.ts");
  const base = f.commit();
  const stored = f.write(".svn/config");
  const distinct = !existsSync(join(f.repo, ".SVN/config"));
  const alias = f.write(".SVN/config");
  const env = f.preload(`
const fs = require("node:fs");
const native = fs.realpathSync.native;
fs.realpathSync.native = (path, options) =>
  native(String(path) === ${JSON.stringify(alias)} ? ${JSON.stringify(stored)} : path, options);
`);
  const args = rankArgs(base, "local-patch");
  if (distinct)
    expect(f.rows(ranking, args).map(({ path }) => path)).toEqual([
      ".SVN/config",
    ]);
  expect(f.rows(ranking, args, env)).toEqual([]);
});

test("local diffs exclude SVN metadata and revision diffs retain it", () => {
  const f = fixture();
  const paths = (state: string) => [
    state + ".py",
    "vendor/.svn-" + state + ".py",
    ".svn/" + state,
    "vendor/.svn/" + state,
  ];
  const states = ["staged", "unstaged", "untracked", "deleted"];
  for (const state of ["staged", "unstaged", "deleted"]) {
    for (const name of paths(state)) f.write(name, name + ": before\n");
  }
  const base = f.commit();
  for (const state of ["staged", "unstaged", "untracked"]) {
    for (const name of paths(state)) f.write(name, name + ": after\n");
  }
  git(f.repo, "add", "--", ...paths("staged"));
  for (const name of paths("deleted")) rmSync(join(f.repo, name));
  for (const mode of ["local-patch", "revisions"]) {
    if (mode === "revisions") f.commit();
    const expected = states
      .flatMap((state) =>
        mode === "revisions" ? paths(state) : paths(state).slice(0, 2),
      )
      .sort();
    const ranked = f.rows(ranking, rankArgs(base, mode));
    expect(ranked.map((row) => row.path)).toEqual(expected);
    const files = f.success(inventory, diffScopeArgs(base, mode));
    expect(files.trim().split("\n")).toEqual(expected);
  }
});

test("inventory helpers print their usage without a repository", () => {
  for (const command of [inventory, scoped, ranking]) {
    const result = spawnSync(node, [helper, command, "--help"], {
      encoding: "utf8",
    });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain(`--helper ${command}`);
  }
});

test("keeps the retired repository-ranking helper unavailable", () => {
  const result = fixture().run("make-repo-rank-input", ["--help"]);
  expect(result.status).toBe(2);
  expect(result.stderr).not.toContain("make-repo-rank-input");
});
