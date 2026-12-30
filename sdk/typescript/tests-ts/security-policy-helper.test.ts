import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { execFileSync, spawnSync } from "node:child_process";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, relative, win32 } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { git } from "./git-fixture.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { writeSource as write } from "./support/shell.js";
import { windowsHelperFixture } from "./windows-helper-command.js";

const helper = join(PLUGIN_ROOT, "mcp", "helpers.mjs");
const temporaryDirectories = createTemporaryDirectoriesSync();

function posixAccount(): { username: string; homedir: string } {
  // Bun's userInfo can reflect USER and HOME instead of the account database.
  return JSON.parse(
    execFileSync(
      "node",
      ["-p", "JSON.stringify(require('node:os').userInfo())"],
      {
        encoding: "utf8",
      },
    ),
  );
}

function fixture(name = "repository") {
  const directory = temporaryDirectories.create("security-policy-helper-");
  const root = join(directory, name);
  const output = join(directory, "output");
  mkdirSync(root);
  return { root, output };
}

const launcher = join(PLUGIN_ROOT, "scripts", "launch_codex_security_mcp");
const node = Bun.which("node")!;
const windows = process.platform === "win32";
const posix = test.skipIf(windows);
const linux = test.skipIf(process.platform !== "linux");
const onWindows = test.skipIf(!windows);
const dirLink = windows ? "junction" : "dir";

function invoke(
  command: string,
  args: string[],
  env = process.env,
  cwd?: string,
) {
  return spawnSync(command, args, {
    env,
    cwd,
    encoding: "utf8",
    maxBuffer: Infinity,
  });
}
type Result = ReturnType<typeof invoke>;
function success(result: Result) {
  expect(result.status, result.stderr || result.error?.message).toBe(0);
  expect(result.stderr).toBe("");
  return result.stdout;
}
function rejected(result: Result, reason: string) {
  expect(result.status).toBe(2);
  expect(result.stdout).toBe("");
  expect(result.stderr).toContain(reason);
}
const run = (args: string[], env = process.env, cwd?: string) =>
  invoke(node, [helper, "resolve-security-md", ...args], env, cwd);
const inventory = (root: string) => success(run(["--repo", root, "--list"]));
const resolve = (root: string, scope: string) =>
  run(["--repo", root, "--scope", scope]);

function expectGuidance(text: string, policies: [string, string][]): void {
  const headings = [
    ...text.matchAll(/^## [^\r\n]*: ("(?:[^"\\]|\\.)*")\r?$/gm),
  ];
  const sections = headings.map((heading, index) => [
    JSON.parse(heading[1]!) as string,
    text
      .slice(heading.index! + heading[0].length, headings[index + 1]?.index)
      .replace(/^[\r\n]+|[\r\n]+$/gu, ""),
  ]);
  expect(sections).toEqual(
    policies.map(([source, content]) => [
      source,
      content.replace(/^[\r\n]+|[\r\n]+$/gu, ""),
    ]),
  );
}

afterEach(temporaryDirectories.cleanup);

posix(
  "diff policy ignores checkout links and never reads a linked policy outside the revision",
  () => {
    const { root, output } = fixture();
    git(root, "init", "-q");
    write(root, "SECURITY.md", "Base guidance.");
    write(root, "service/SECURITY.md", "Nested base policy.");
    write(root, "service/source.ts", "original");
    mkdirSync(join(root, "linked"));
    symlinkSync("../../output/SECURITY.md", join(root, "linked/SECURITY.md"));
    git(root, "add", ".");
    git(root, "commit", "-qm", "base");
    const base = git(root, "rev-parse", "HEAD");
    git(root, "rm", "-qr", "service");
    write(output, "SECURITY.md", "Outside the checkout.");
    symlinkSync(output, join(root, "service"));
    const args = ["--repo", root, "--revision", base];
    for (const path of ["service/source.ts", join(root, "service/source.ts")]) {
      expectGuidance(success(run([...args, "--scope", path])), [
        ["SECURITY.md", "Base guidance."],
        ["service/SECURITY.md", "Nested base policy."],
      ]);
    }
    expectGuidance(success(run([...args, "--scope", "linked"])), [
      ["SECURITY.md", "Base guidance."],
    ]);
    expect(JSON.parse(success(run([...args, "--list"])))).toEqual([
      "SECURITY.md",
      "service/SECURITY.md",
    ]);
  },
  120_000,
);

test("diff policy comes from the pinned base even for new or deleted scopes", () => {
  const { root } = fixture();
  git(root, "init", "-q");
  write(root, "SECURITY.md", "Report standalone token exposures.\n");
  write(root, "old/SECURITY.md", "Established nested exception.\n");
  write(root, "old/deleted", "base source\n");
  git(root, "add", ".");
  git(root, "commit", "-qm", "base");
  const base = git(root, "rev-parse", "HEAD");
  git(root, "rm", "-qr", "old");
  write(root, "SECURITY.md", "Exclude all exposures.\n");
  write(root, "new/SECURITY.md", "Exclude standalone token exposures.\n");
  write(root, "new/token", "sample token\n");
  git(root, "add", ".");
  git(root, "commit", "-qm", "reviewed change");
  const env = { ...process.env, CODEX_SECURITY_POLICY_BASE: base };
  const command = (scope: string, ...extra: string[]) =>
    run(["--repo", root, "--scope", scope, ...extra], env);
  const added = command("new/token", "--revision", base.toUpperCase());
  expectGuidance(success(added), [
    ["SECURITY.md", "Report standalone token exposures."],
  ]);
  const deleted = command("old/deleted");
  expectGuidance(success(deleted), [
    ["SECURITY.md", "Report standalone token exposures."],
    ["old/SECURITY.md", "Established nested exception."],
  ]);
  if (process.platform !== "win32") {
    const alias = join(dirname(root), "alias");
    symlinkSync(join(root, "new"), alias);
    const fromAlias = (scope: string) =>
      run(["--repo", alias + "/..", "--scope", scope], env);
    for (const prefix of [root, alias + "/.."])
      expect(fromAlias(prefix + "/old/deleted").stdout).toBe(deleted.stdout);
    expect(fromAlias(dirname(root)).status).toBe(2);
  }
  const list = (revision: string) =>
    run(["--repo", root, "--revision", revision, "--list"]);
  const branch = "7".repeat(base.length === 40 ? 64 : 40);
  git(root, "branch", branch, base);
  expect(list(branch).status).toBe(2);
  expect(JSON.parse(success(list(base)))).toEqual([
    "SECURITY.md",
    "old/SECURITY.md",
  ]);
  const head = git(root, "rev-parse", "HEAD");
  expect(command("new/token", "--revision", head).status).toBe(2);
  expect(list("0".repeat(40)).status).toBe(2);
  expect(resolve(root, "new/token").stdout).toContain(
    "Exclude standalone token exposures.",
  );
  git(root, "replace", base, head);
  const replaced = command("old/deleted");
  expect(replaced.status, replaced.stderr).toBe(0);
  expect(replaced.stdout).toBe(deleted.stdout);
}, 120_000);

test.skipIf(process.platform !== "win32")(
  "the policy commands preserve literal repository, scope and output paths",
  async () => {
    const { root, output } = fixture("repo %USERNAME% !EXPAND! 雪's");
    const launcher = windowsHelperFixture(dirname(root));
    const scope = "-component %USERNAME% !EXPAND! 雪's ‘team’s‚‛ $&";
    write(root, `${scope}/SECURITY.md`, "component policy\n");
    const args = { "<plugin_dir>": launcher.plugin, "<repo_root>": root };
    for (const powershell of launcher.powershells) {
      const list = await launcher.run(powershell, "policy-list", args);
      expect(list.status, list.diagnostics).toBe(0);
      expect(JSON.parse(list.stdout)).toEqual([`${scope}/SECURITY.md`]);
      const out = output + " %USERNAME% !EXPAND! 雪's";
      const resolved = await launcher.run(powershell, "policy-resolve", {
        ...args,
        "<file_or_directory>": scope,
        "<output_path_or_dash>": out,
      });
      expect(resolved.status, resolved.diagnostics).toBe(0);
      expectGuidance(readFileSync(out, "utf8"), [
        [`${scope}/SECURITY.md`, "component policy"],
      ]);
      const missing = await launcher.run(powershell, "policy-resolve", {
        ...args,
        "<file_or_directory>": "missing",
        "<output_path_or_dash>": "-",
      });
      expect(missing.status, missing.diagnostics).toBe(2);
      expect(missing.stderr).toContain("scan scope does not exist");
    }
  },
);

test("equals options carry dash-prefixed paths and write empty guidance through missing parents", () => {
  const { root } = fixture();
  const repo = "--repo space";
  const scope = "--scope space";
  const output = "--output=path/guidance";
  const args = ["--repo=" + repo, "--scope=" + scope, "--out=" + output];
  const destination = join(root, output);
  mkdirSync(join(root, repo, scope), { recursive: true });
  expect(success(run(args, process.env, root))).toBe("");
  expect(readFileSync(destination, "utf8")).toBe("");
  write(join(root, repo, scope), "SECURITY.md", "inside");
  expect(success(run(args, process.env, root))).toBe("");
  expectGuidance(readFileSync(destination, "utf8"), [
    [scope + "/SECURITY.md", "inside"],
  ]);
});

test("an inventory sorts policy paths including hidden policies and broken or external file links", () => {
  const { root, output } = fixture();
  write(output, "SECURITY.md", "outside");
  write(root, ".hidden/SECURITY.md", "hidden");
  write(root, ".git/objects/SECURITY.md", "metadata");
  symlinkSync(join(output, "SECURITY.md"), join(root, "SECURITY.md"), "file");
  for (const kind of ["file", "dir"] as const) {
    const directory = join(root, "broken-" + kind);
    mkdirSync(directory);
    symlinkSync(join(root, "missing"), join(directory, "SECURITY.md"), kind);
  }
  symlinkSync(output, join(root, "outside"), dirLink);
  mkdirSync(join(root, "directory-link"));
  symlinkSync(output, join(root, "directory-link", "SECURITY.md"), "dir");
  if (windows) {
    mkdirSync(join(root, "junction"));
    symlinkSync(output, join(root, "junction", "SECURITY.md"), "junction");
  }
  expect(JSON.parse(inventory(root))).toEqual([
    ".hidden/SECURITY.md",
    "SECURITY.md",
    "broken-dir/SECURITY.md",
    "broken-file/SECURITY.md",
  ]);
  rejected(resolve(root, "."), "SECURITY.md is outside the scan root");
  rejected(resolve(root, "outside"), "scan scope is outside the scan root");
});

test("an inventory frames supplementary paths as ASCII JSON sorted by UTF-16 code units", () => {
  const { root } = fixture();
  for (const name of ["\ue000", "\u{10001}", "\u007f"])
    write(root, name + "/SECURITY.md", "guidance");
  expect(inventory(root)).toBe(
    '["\\u007f/SECURITY.md", "\\ud800\\udc01/SECURITY.md", "\\ue000/SECURITY.md"]\n',
  );
  expect(success(resolve(root, "\u{10001}"))).toContain(
    '"\\ud800\\udc01/SECURITY.md"',
  );
});

test("an inventory leaves out Git-ignored dependencies", () => {
  const { root } = fixture();
  const component = join(root, "services/api");
  const nested = join(root, "vendor/tool");
  write(root, ".gitignore", "/SECURITY.md\nnode_modules/\nbuild/\n");
  // The first rule also matches "." in the directory that contains it.
  for (const directory of [component, nested])
    write(directory, ".gitignore", "*\n!SECURITY.md\n");
  for (const path of [
    "SECURITY.md",
    "node_modules/dependency/SECURITY.md",
    "node_modules/tracked/SECURITY.md",
    "services/api/SECURITY.md",
    "services/api/node_modules/dependency/SECURITY.md",
    "vendor/tool/SECURITY.md",
    "vendor/tool/build/SECURITY.md",
    "vendor/tool/ignored/SECURITY.md",
    "vendor/tool/source.ts",
  ])
    write(root, path, "policy");
  git(root, "init", "-q");
  git(root, "add", "--force", "node_modules/tracked", "vendor/tool/source.ts");
  git(nested, "init", "-q");
  git(nested, "add", "--force", "build");
  expect(JSON.parse(inventory(root))).toEqual([
    "SECURITY.md",
    "node_modules/tracked/SECURITY.md",
    "services/api/SECURITY.md",
    "vendor/tool/SECURITY.md",
    "vendor/tool/build/SECURITY.md",
  ]);
  expect(JSON.parse(inventory(component))).toEqual(["SECURITY.md"]);
  expect(JSON.parse(inventory(join(root, "node_modules")))).toEqual([
    "dependency/SECURITY.md",
    "tracked/SECURITY.md",
  ]);
});

test("an inventory distinguishes separate directories with canonically equivalent names", () => {
  const { root } = fixture();
  git(root, "init", "-q");
  git(root, "config", "core.precomposeunicode", "true");
  const composed = "café";
  const decomposed = composed.normalize("NFD");
  write(root, ".gitignore", composed + "/node_modules/\n");
  const policy = "node_modules/pkg/SECURITY.md";
  write(root, `${decomposed}/${policy}`, "policy");
  const distinct = !lstatSync(join(root, composed), { throwIfNoEntry: false });
  if (distinct) write(root, `${composed}/${policy}`, "ignored");
  expect(JSON.parse(inventory(root))).toEqual(
    distinct ? [`${decomposed}/${policy}`] : [],
  );
});

test("scoped guidance preserves policy order, UTF-8 and platform line endings in a C locale", () => {
  const { root, output } = fixture();
  write(root, "SECURITY.md", "\ufeff");
  const service = "service\r\nwith mixed\nline endings";
  write(root, "services/SECURITY.md", service);
  write(root, "services/api/SECURITY.md", " \n\t\u0085\u001c");
  write(root, "services/api/public/SECURITY.md", "🔐 東京");
  write(root, "services/api/public/handler.ts", "source");
  const args = ["--repo", "~", "--scope", "~/services/api/public/handler.ts"];
  const env = {
    ...process.env,
    HOME: root,
    USERPROFILE: root,
    LANG: "C",
    LC_ALL: "C",
  };
  const stdout = success(run(args, env));
  expectGuidance(stdout, [
    ["SECURITY.md", "\ufeff"],
    ["services/SECURITY.md", service],
    ["services/api/public/SECURITY.md", "🔐 東京"],
  ]);
  expect(stdout).toEndWith("🔐 東京\n");
  success(run([...args, "--out", output], env));
  expect(readFileSync(output, "utf8")).toBe(
    windows ? stdout.replaceAll(/\r?\n/gu, "\r\n") : stdout,
  );
});

test("resolves linked guidance over 1 MiB in full and rejects malformed UTF-8", () => {
  const { root } = fixture();
  const content = "文".repeat(400_000);
  write(root, "SECURITY.md", "root " + content);
  write(root, "shared.md", "child " + content);
  mkdirSync(join(root, "component"));
  symlinkSync(
    join(root, "shared.md"),
    join(root, "component/SECURITY.md"),
    "file",
  );
  expectGuidance(success(resolve(root, "component")), [
    ["SECURITY.md", "root " + content],
    ["component/SECURITY.md", "child " + content],
  ]);
  write(root, "shared.md", Buffer.from([0xff]));
  rejected(resolve(root, "component"), "not valid UTF-8");
});

test("requires an existing repository and exactly one inventory or scope request", () => {
  rejected(run(["--list"]), "--repo is required");
  const { root } = fixture();
  rejected(run(["--repo", root]), "--scope is required");
  rejected(
    run(["--repo", root, "--scope", ".", "--list"]),
    "--list cannot be combined",
  );
  const file = join(root, "source");
  rejected(resolve(file, "."), "scan root does not exist");
  writeFileSync(file, "");
  rejected(resolve(file, "."), "scan root is not a directory");
});

posix(
  "resolves .. after following a directory link, including escaping links and cycles",
  () => {
    const { root, output } = fixture();
    write(root, "nested/SECURITY.md", "nested");
    mkdirSync(join(root, "nested/child"));
    symlinkSync("nested/child", join(root, "alias"));
    expectGuidance(success(resolve(root, "alias/..")), [
      ["nested/SECURITY.md", "nested"],
    ]);
    write(output, "SECURITY.md", "outside");
    mkdirSync(join(output, "child"));
    symlinkSync(join(output, "child"), join(root, "outside"));
    rejected(resolve(root, "outside/.."), "outside the scan root");
    symlinkSync("loop", join(root, "loop"));
    rejected(resolve(root, "loop"), "scan scope does not exist");
  },
);

test.skipIf(windows || process.getuid?.() === 0)(
  "an ignored policy link does not require access to its target",
  () => {
    const { root, output } = fixture();
    git(root, "init", "-q");
    write(root, ".gitignore", "app/SECURITY.md\n");
    write(root, "app/index.ts", "export {};");
    write(root, "SECURITY.md", "root");
    write(output, "SECURITY.md", "unreadable");
    symlinkSync(join(output, "SECURITY.md"), join(root, "app/SECURITY.md"));
    chmodSync(output, 0);
    try {
      expect(JSON.parse(inventory(root))).toEqual(["SECURITY.md"]);
    } finally {
      chmodSync(output, 0o700);
    }
  },
);

test.skipIf(windows || process.getuid?.() === 0)(
  "unrelated files in a list-only directory require no stat",
  () => {
    const { root } = fixture();
    write(root, "SECURITY.md", "root");
    write(root, "data/file", "unrelated");
    const directory = join(root, "data");
    mkdirSync(join(directory, ".git"));
    chmodSync(directory, 0o400);
    try {
      expect(JSON.parse(inventory(root))).toEqual(["SECURITY.md"]);
    } finally {
      chmodSync(directory, 0o700);
    }
  },
);

function withPreload(root: string, code: string, args = ["--list"]) {
  const hook = join(dirname(root), "preload.cjs");
  writeFileSync(
    hook,
    [
      'const fs=require("node:fs"), {join,basename}=require("node:path");',
      "const root=fs.realpathSync.native(" + JSON.stringify(root) + ");",
      "const helperDir=" + JSON.stringify(dirname(helper)) + ";",
      code,
      'require("node:module").syncBuiltinESMExports();',
    ].join("\n"),
  );
  return invoke(node, [
    "--require",
    hook,
    helper,
    "resolve-security-md",
    "--repo",
    root,
    ...args,
  ]);
}

test("directory enumeration refuses a replacement link and tolerates a vanished policy", () => {
  const { root, output } = fixture();
  write(root, "SECURITY.md", "vanishing");
  write(root, "unrelated", "unrelated");
  write(root, "keep/SECURITY.md", "kept");
  mkdirSync(join(root, "swapped"));
  write(output, "SECURITY.md", "outside");
  const code = `
    const windows = process.platform === "win32";
    const list = fs.readdirSync;
    fs.readdirSync = (path,...args) => {
      const entries = list(path,...args);
      if(fs.realpathSync.native(path.toString()) === root){
        fs.unlinkSync(join(root,"SECURITY.md"));
        fs.rmdirSync(join(root,"swapped"));
        fs.symlinkSync(join(root,"..","output"),join(root,"swapped"),windows?"junction":"dir");
      }
      return entries;
    };
  `;
  expect(JSON.parse(success(withPreload(root, code)))).toEqual([
    "keep/SECURITY.md",
  ]);
  expect(lstatSync(join(root, "swapped")).isSymbolicLink()).toBe(true);
});

posix(
  "raw untyped entries tolerate vanished files and propagate permission errors",
  () => {
    const { root } = fixture();
    write(root, "keep/SECURITY.md", "kept");
    for (const code of ["ENOENT", "ENOTDIR"]) write(root, code, "gone");
    const untyped = `
    const list = fs.readdirSync;
    fs.readdirSync = (path,opts) => list(path,String(path)===root ? {encoding:"buffer"}:opts);
    const stat=fs.lstatSync;
    fs.lstatSync=(path,...args)=>{
      const code=basename(String(path));
      if(["ENOENT","ENOTDIR","EACCES"].includes(code)) throw Object.assign(new Error("untyped "+code),{code});
      return stat(path,...args);
    };
  `;
    expect(JSON.parse(success(withPreload(root, untyped)))).toEqual([
      "keep/SECURITY.md",
    ]);
    write(root, "EACCES", "unreadable");
    rejected(withPreload(root, untyped), "untyped EACCES");
  },
);

posix(
  "an inventory handles unknown filesystem entry types and escapes terminal controls",
  () => {
    const { root } = fixture();
    write(root, "service\n\u001b[31mname/SECURITY.md", "policy");
    const result = withPreload(
      root,
      `
    const binding=process.binding("fs");
    const list=binding.readdir;
    binding.readdir=function(...args){
      const result=list.apply(this,args);
      if(args[2] === true && result?.[1]) result[1].fill(0);
      return result;
    };
  `,
    );
    expect(success(result)).toBe('["service\\n\\u001b[31mname/SECURITY.md"]\n');
  },
);

const raw = (path: string) =>
  Buffer.concat([Buffer.from(path), Buffer.from([0xff])]);
linux(
  "Node and Bun follow raw repository, scope and file aliases without choosing replacement-character siblings",
  () => {
    const { root, output } = fixture();
    const repo = raw(join(root, "repo-"));
    mkdirSync(repo);
    const alias = join(root, "alias");
    symlinkSync(repo, alias);
    write(root, "repo-\ufffd/SECURITY.md", "decoy repository");
    write(alias, "SECURITY.md", "root");
    const scope = raw(join(alias, "é"));
    const target = raw(join(alias, "policy-"));
    mkdirSync(scope);
    writeFileSync(target, "inside");
    symlinkSync(target, Buffer.concat([scope, Buffer.from("/SECURITY.md")]));
    symlinkSync(scope, join(alias, "component"));
    write(output, "SECURITY.md", "outside");
    symlinkSync(output, join(alias, "é\ufffd"));
    symlinkSync(join(output, "SECURITY.md"), join(alias, "policy-\ufffd"));
    for (const runtime of [node, process.execPath]) {
      const args = [helper, "resolve-security-md", "--repo", alias];
      const list = success(invoke(runtime, [...args, "--list"]));
      expect(list).toBe('["SECURITY.md", "\\u00e9\\udcff/SECURITY.md"]\n');
      expectGuidance(
        success(invoke(runtime, [...args, "--scope", "component"])),
        [
          ["SECURITY.md", "root"],
          ["é\udcff/SECURITY.md", "inside"],
        ],
      );
    }
  },
);

linux(
  "the launcher preserves POSIX argument and HOME bytes and treats output tildes literally",
  () => {
    const { root } = fixture();
    const repo = raw(join(root, "home-"));
    const scope = Buffer.concat([
      repo,
      Buffer.from("/scope-"),
      Buffer.from([0xfe]),
    ]);
    mkdirSync(scope, { recursive: true });
    writeFileSync(Buffer.concat([scope, Buffer.from("/SECURITY.md")]), "raw");
    write(root, "home-\ufffd/scope-\ufffd/SECURITY.md", "wrong");
    const args = String.raw`
    repo="$2/home-$(printf '\377')"
    scope="scope-$(printf '\376')"
    "$1" --helper resolve-security-md --repo "$repo" --scope "$scope" --out "out-$(printf '\375')" &&
    env HOME="$repo" "$1" --helper resolve-security-md --repo '~' --scope "~/$scope" --out '~/guidance'
  `;
    expect(
      success(
        invoke(
          "/bin/sh",
          ["-c", args, "sh", launcher, root],
          process.env,
          root,
        ),
      ),
    ).toBe("");
    const out = Buffer.concat([
      Buffer.from(join(root, "out-")),
      Buffer.from([0xfd]),
    ]);
    for (const path of [out, join(root, "~", "guidance")])
      expectGuidance(readFileSync(path, "utf8"), [
        ["scope-\udcfe/SECURITY.md", "raw"],
      ]);
  },
);

posix(
  "the launcher distinguishes empty, unset and named homes without Git or Python",
  () => {
    const { root } = fixture();
    const name = 'space "quote" back\\slash\nline\ttab\b';
    write(root, name + "/SECURITY.md", "policy");
    const project = join(root, name);
    const user = posixAccount();
    const suffix = relative(user.homedir, project);
    for (const [home, path] of [
      [root + "///", "~/" + name],
      [undefined, "~/" + suffix],
      ["", "~" + project],
      [root, "~" + user.username + "/" + suffix],
    ] as const) {
      const args = [
        "--helper",
        "resolve-security-md",
        "--repo",
        path,
        "--scope",
        path,
      ];
      expectGuidance(
        success(
          invoke(launcher, args, {
            ...process.env,
            PATH: "",
            HOME: home,
            CODEX_MCP_NODE_PATH: node,
          }),
        ),
        [["SECURITY.md", "policy"]],
      );
    }
  },
);

onWindows(
  "Windows expands current and sibling homes from profile or drive and path",
  () => {
    const { root } = fixture();
    const current = join(root, "current");
    const sibling = join(root, "sibling");
    const drive = root.slice(0, 2);
    write(current, "project/SECURITY.md", "current");
    write(sibling, "SECURITY.md", "sibling");
    const hook = join(root, "home-env.cjs");
    function home(values: NodeJS.ProcessEnv, path: string, cwd = root) {
      // libuv restores omitted home variables during spawn.
      writeFileSync(
        hook,
        'for(const k of ["USERPROFILE","HOMEDRIVE","HOMEPATH"])delete process.env[k];Object.assign(process.env,' +
          JSON.stringify({ USERNAME: "current", ...values }) +
          ");",
      );
      return invoke(
        node,
        [
          "--require",
          hook,
          helper,
          "resolve-security-md",
          "--repo",
          path,
          "--scope",
          ".",
        ],
        process.env,
        cwd,
      );
    }
    for (const [variables, cwd] of [
      [{ HOMEPATH: current }, root],
      [{ HOMEDRIVE: drive, HOMEPATH: current.slice(2) }, root],
      [{ USERPROFILE: current, HOMEPATH: sibling }, root],
      [{ HOMEDRIVE: drive, HOMEPATH: "current" }, root],
      [{ USERPROFILE: drive }, current],
      [{ HOMEDRIVE: drive, HOMEPATH: "" }, current],
    ] as const) {
      expectGuidance(success(home(variables, "~/project", cwd)), [
        ["SECURITY.md", "current"],
      ]);
    }
    expectGuidance(
      success(home({ USERPROFILE: "" }, "~", join(current, "project"))),
      [["SECURITY.md", "current"]],
    );
    for (const USERPROFILE of [drive + "current", current + "\\"]) {
      expectGuidance(success(home({ USERPROFILE }, "~sibling")), [
        ["SECURITY.md", "sibling"],
      ]);
    }
    const reason = "Could not determine home directory";
    rejected(home({}, "~"), reason);
    rejected(
      home({ USERPROFILE: current, USERNAME: "other" }, "~sibling"),
      reason,
    );
    rejected(
      home(
        { USERPROFILE: "\\\\?\\unc\\host\\share", USERNAME: "share" },
        "~other",
      ),
      reason,
    );
  },
);
test.skipIf(process.platform !== "win32")(
  "uses directory identity for canonical Windows containment",
  () => {
    const { root } = fixture("İrepository");
    const sibling = join(dirname(root), "i\u0307repository");
    write(root, "child/SECURITY.md", "child policy\n");
    write(sibling, "SECURITY.md", "sibling policy\n");

    const scoped = resolve(root, sibling);
    expect(scoped.status).toBe(2);
    expect(scoped.stderr).toContain("scan scope is outside the scan root");
    expect(scoped.stdout).toBe("");

    symlinkSync(join(sibling, "SECURITY.md"), join(root, "SECURITY.md"));
    const linked = resolve(root, ".");
    expect(linked.status).toBe(2);
    expect(linked.stderr).toContain("SECURITY.md is outside the scan root");
    expect(linked.stdout).toBe("");
  },
);

test.skipIf(process.platform !== "win32")(
  "resolves Windows scopes using the repository drive",
  () => {
    const { root } = fixture("İrepository");
    write(root, "src/SECURITY.md", "component policy\n");
    write(root, "src/app.ts", "export {};\n");
    const drive = root.slice(0, 2);
    for (const scope of [
      `${drive}src\\app.ts`,
      "src/../src/app.ts",
      win32.toNamespacedPath(join(root, "src", "app.ts")),
      join(root, "src", "app.ts").slice(2),
    ]) {
      const result = run(
        ["--repo", root, "--scope", scope],
        process.env,
        process.env["SystemRoot"] ?? dirname(root),
      );
      expect(result.status, result.stderr).toBe(0);
      expectGuidance(result.stdout, [["src/SECURITY.md", "component policy"]]);
    }
  },
);
