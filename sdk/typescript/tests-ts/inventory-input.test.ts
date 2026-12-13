import { afterEach, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  symlinkSync,
  statSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { delimiter, dirname, join, parse, relative, sep } from "node:path";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { nodeCommand } from "./support/shell.js";
import { git } from "./git-fixture.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { resolveCodexCommand } from "../src/runtime.js";
import { bundledCodexSdkEnvironment } from "../src/codex-sdk-environment.js";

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
function script(path: string, body: string) {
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
  return ["--scope", ".", "--diff-base", base, "--diff-mode", mode];
}

function rankArgs(base: string, mode: string) {
  return ["--base", base, "--mode", mode];
}

function fixture(name = "repository", selected = name) {
  const root = temporary.create("codex-security-inventory-"),
    repo = join(root, name),
    out = join(root, "output");
  mkdirSync(repo);
  git(repo, "init", "-q");
  const toolEnvironment = bundledCodexSdkEnvironment(
    resolveCodexCommand({}).command,
    Object.fromEntries(
      Object.entries(process.env).filter(
        (entry): entry is [string, string] => entry[1] !== undefined,
      ),
    ),
  );
  const pathKey =
    Object.keys(toolEnvironment).find((key) => key.toUpperCase() === "PATH") ??
    "PATH";
  const toolPath = toolEnvironment[pathKey];
  const rg = Bun.which("rg", { PATH: toolPath })!;
  const lookup = (path: string) => ({
    ...toolEnvironment,
    [pathKey]: path,
    CODEX_SECURITY_GIT: "",
    INVENTORY_SEARCH: rg,
  });
  const write = (path: string, data: string | Buffer = "value = 1\n") => {
    const file = join(repo, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, data);
    return file;
  };
  const run = (
    command: string,
    args: string[] = [],
    env: NodeJS.ProcessEnv = toolEnvironment,
  ) => {
    const arguments_ = [
      join(PLUGIN_ROOT, "mcp", "helpers.mjs"),
      command,
      "--repo",
      join(root, selected),
      "--out",
      out,
      ...args,
    ];
    return spawnSync(node, arguments_, { env, encoding: "utf8" });
  };
  const success = (command: string, args: string[] = []) => {
    const result = run(command, args);
    expect(result.status, result.stderr).toBe(0);
    return readFileSync(out, "utf8");
  };
  const scopeArgs = (scope = ".", ...others: string[]) => {
    const file = join(root, "requested-scopes.json");
    writeFileSync(file, JSON.stringify([scope, ...others]));
    return ["--scopes-file", file];
  };
  const rows = (command = scoped, args?: string[]) =>
    parseRows(success(command, args ?? scopeArgs()));
  const paths = (...requested: string[]) =>
    rows(scoped, scopeArgs(...requested)).map((r) => r.path);
  const files = (scope = ".") => lines(success(inventory, ["--scope", scope]));
  const read = () => readFileSync(out, "utf8");
  const diff = (
    base: string,
    mode: string,
    previews: Record<string, string>,
    expected = Object.keys(previews),
  ) => {
    const ranked = rows(ranking, rankArgs(base, mode));
    expect(ranked.map((row) => [row.path, row.preview])).toEqual(
      Object.entries(previews),
    );
    expect(lines(success(inventory, diffScopeArgs(base, mode)))).toEqual(
      expected,
    );
  };
  const localRows = (args: string[] = []) =>
    rows("make-diff-rank-input", [
      ...rankArgs(
        git(repo, "hash-object", "-w", "-t", "tree", "--stdin"),
        "local-patch",
      ),
      ...args,
    ]);
  const commit = () => {
    git(repo, "add", ".");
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

test("revision previews retain blobs with Git versions lacking NUL batch input", () => {
  const f = fixture();
  f.write("deleted.py", "deleted source\n");
  f.write("changed.py", "old source\n");
  const base = f.commit();
  rmSync(join(f.repo, "deleted.py"));
  f.write("changed.py", "new source\n");
  f.write("empty.py", "");
  f.write("binary", Buffer.from([0, 1, 2]));
  f.commit();
  const preload = join(f.root, "old-git.cjs");
  writeFileSync(
    preload,
    `
const cp = require("node:child_process");
const spawn = cp.spawn;
cp.spawn = (command, args, options) => {
  if (args.includes("cat-file")) {
    args = args.map(arg => arg === "-z" || arg === "-Z" ? "--unsupported-batch-zero" : arg);
  }
  return spawn(command, args, options);
};
require("node:module").syncBuiltinESMExports();
`,
  );
  const result = f.run("make-diff-rank-input", rankArgs(base, "revisions"), {
    ...f.toolEnvironment,
    NODE_OPTIONS: `${f.toolEnvironment["NODE_OPTIONS"] ?? ""} --require ${JSON.stringify(preload)}`,
  });
  expect(result.status, result.stderr).toBe(0);
  expect(parseRows(f.read()).map((row) => [row.path, row.preview])).toEqual([
    ["changed.py", "new source"],
    ["deleted.py", ""],
    ["empty.py", ""],
  ]);
});
function runPathInventory(
  f: ReturnType<typeof fixture>,
  command: string,
  env: NodeJS.ProcessEnv,
  rawHome = false,
) {
  const args =
    command === "generate-in-scope-files"
      ? ["--scope", "scope"]
      : f.scopeArgs("scope");
  if (!rawHome) return f.run(command, args, env);
  return spawnSync(
    "/bin/sh",
    [
      "-c",
      'HOME=$(printf "%s/\\377" "$1"); export HOME; shift; exec "$@"',
      "inventory-raw-home",
      f.root,
      node,
      join(PLUGIN_ROOT, "mcp", "helpers.mjs"),
      command,
      "--repo",
      f.repo,
      "--out",
      f.out,
      ...args,
    ],
    { env, encoding: "utf8" },
  );
}

function toolFixture() {
  const f = fixture();
  rmSync(join(f.repo, ".git"), { recursive: true });
  f.write(".ignore", "scope/ignored.py\n");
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
  return { ...f, selected };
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
    writeFileSync(launcher, "fixture", { mode: 0o700 });
    writeFileSync(
      join(f.repo, "rg"),
      "#!/bin/sh\nprintf called > rg-ran\nexit 73\n",
      { mode: 0o700 },
    );
    const result = f.run("generate-in-scope-files", ["--scope", "."], {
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
      const result = runPathInventory(f, "generate-in-scope-files", {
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
    writeFileSync(
      join(directory, "rg"),
      `exec sh -c 'printf used > wrapper-ran; exec "$@"' sh "$INVENTORY_SEARCH" "$@"\n`,
      { mode: 0o700 },
    );
    chmodSync(directory, 0o111);
    try {
      const result = runPathInventory(f, "generate-in-scope-files", {
        ...f.toolEnvironment,
        PATH: [directory, f.toolEnvironment["PATH"]].join(delimiter),
        INVENTORY_SEARCH: Bun.which("rg", { PATH: f.toolEnvironment["PATH"] })!,
        CODEX_SECURITY_GIT: "",
      });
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
    writeFileSync(
      join(bin, "rg"),
      '#!/bin/sh\nif command -v checkout-shim >/dev/null; then exec checkout-shim; fi\nexec inventory-helper "$@"\n',
      { mode: 0o700 },
    );
    writeFileSync(
      join(bin, "inventory-helper"),
      '#!/bin/sh\ntest "$tool" = caller-value || exit 74\n. "${0%/*}/../lib/helper.sh"\n',
      { mode: 0o700 },
    );
    writeFileSync(
      join(lib, "helper.sh"),
      'printf used > helper-ran\nexec "$INVENTORY_SEARCH" "$@"\n',
    );
    const result = runPathInventory(f, "generate-in-scope-files", {
      ...f.toolEnvironment,
      PATH: bin,
      tool: "caller-value",
      TMPDIR: process.platform === "linux" ? "/dev/shm" : f.root,
      INVENTORY_SEARCH: Bun.which("rg", { PATH: f.toolEnvironment["PATH"] })!,
      CODEX_SECURITY_GIT: "",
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
for (const command of [inventory, scoped]) {
  testPosix(
    `${command} selects both ripgrep and its wrapper interpreter outside the checkout`,
    () => {
      const f = fixture();
      f.write("scope/visible.py");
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
      writeFileSync(
        join(scripts, "sh"),
        `#!${loader}\nawait Bun.write("shim-ran", "used"); process.exit(73);\n`,
        { mode: 0o700 },
      );
      const missing = join(f.root, "incomplete");
      mkdirSync(missing);
      symlinkSync(join(f.repo, "missing"), join(missing, "stale-helper"));
      writeFileSync(join(missing, "sh"), "#!/missing-interpreter\n", {
        mode: 0o700,
      });
      const shell = join(f.root, "operator's shell");
      mkdirSync(shell);
      // Multicall implementations select the utility by its executable name.
      const envAlias = join(f.root, "env");
      symlinkSync("/usr/bin/env", envAlias);
      symlinkSync("/bin/sh", join(shell, "final-sh"));
      writeFileSync(
        join(shell, "sh"),
        `#!${envAlias} final-sh\nexec /bin/sh "$@"\n`,
        { mode: 0o700 },
      );
      const rg = Bun.which("rg", { PATH: f.toolEnvironment["PATH"] });
      expect(rg).not.toBeNull();
      // Keep this helper available even though its neighbor points into the checkout.
      symlinkSync(rg!, join(interpreters, "inventory-search"));
      // Neither of these aliases can supply this wrapper's interpreter.
      symlinkSync(join(f.repo, "sh"), join(tools, "unrelated"));
      symlinkSync(f.write("guide.md", "Ordinary document."), join(tools, "sh"));
      const split =
        command === "make-repo-scope-input" &&
        spawnSync("/usr/bin/env", ["-S", "sh -c 'exit 0'"]).status === 0;
      writeFileSync(
        join(tools, "rg"),
        `#!${split ? envAlias : "/usr/bin/env"} ${split ? "-S 'sh' -e" : "sh"}\nprintf used > wrapper-ran\nexec inventory-search "$@"\n`,
        { mode: 0o700 },
      );
      const result = runPathInventory(f, command, {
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
      expect(result.status, result.stderr).toBe(0);
      expect(f.read()).toContain("scope/visible.py");
    },
  );
}

testPosix(
  "skips missing and checkout-owned interpreters before a trusted ripgrep",
  () => {
    const f = toolFixture();
    const tools = ["missing", "direct", "nested", "fallback"].map((name) =>
      join(f.root, name),
    );
    tools.forEach((directory) => mkdirSync(directory));
    script(join(tools[0]!, "rg"), "#!/unavailable-synthetic-interpreter\n");
    const shell = join(tools[1]!, "shell");
    // A native interpreter also works on macOS, which rejects nested shebangs.
    const runtime = join(f.repo, "runtime");
    copyFileSync(process.execPath, runtime);
    symlinkSync(runtime, shell);
    const unsafe = 'await Bun.write("unsafe","used"); process.exit(73);\n';
    script(join(tools[1]!, "rg"), "#!" + shell + "\n" + unsafe);
    if (process.platform === "linux") {
      const nested = join(tools[2]!, "interpreter");
      script(nested, "#!" + shell + "\n" + unsafe);
      script(join(tools[2]!, "rg"), "#!" + nested + "\n" + unsafe);
    }
    symlinkSync(f.rg, join(tools[3]!, "rg"));
    f.selected(scoped, f.lookup(tools.join(delimiter)));
    expect(existsSync(join(f.repo, "unsafe"))).toBe(false);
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
      writeFileSync(
        join(first, "rg"),
        `${shebang ? "#!/bin/sh\n" : ""}printf "synthetic tool failure\\n\\00000000000-0000-4000-8000-000000000000\\000127\\000\\n" >&2\nexit ${status}\n`,
        { mode: 0o700 },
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
      expect(result.status).toBe(command === "generate-in-scope-files" ? 2 : 1);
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
      writeFileSync(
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
        { mode: 0o700 },
      );
      const result = runPathInventory(
        f,
        "make-repo-scope-input",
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
    ["generate-in-scope-files", ["--scope", stream], 2],
    ["make-repo-scope-input", f.scopeArgs(stream), 1],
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
test("make-repo-scope-input reports the count for its registered inventory", () => {
  const f = fixture();
  f.write("source");
  const args = f.scopeArgs("source");
  const scanDir = join(f.root, "scan");
  mkdirSync(scanDir);
  const output = join(scanDir, "scoped-source-input.jsonl");
  const receipt = join(scanDir, "scoped-source-input.receipt.json");
  const otherScopes = join(f.root, "alternate.json");
  copyFileSync(args[1]!, otherScopes);
  const scanId = randomUUID();
  const env = {
    ...f.toolEnvironment,
    CODEX_SECURITY_SCAN_DIR: scanDir,
    CODEX_SECURITY_SCAN_ID: scanId,
    CODEX_SECURITY_REPOSITORY: f.repo + sep + ".",
    CODEX_SECURITY_TARGET_PATHS_FILE: args[1]!,
  };
  const run = (overrides: NodeJS.ProcessEnv = {}, out = output) => {
    const result = f.run("make-repo-scope-input", [...args, "--out", out], {
      ...env,
      ...overrides,
    });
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
  run({ pythonutf8: "0", PYTHON: "missing-python" }, custom);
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
    const f = fixture();
    f.write("source");
    const args = f.scopeArgs("source");
    const output = join(f.root, "scoped-source-input.jsonl");
    writeFileSync(output, "existing inventory");
    chmodSync(output, 0o444);
    try {
      const result = f.run(
        "make-repo-scope-input",
        [...args, "--out", output],
        {
          ...f.toolEnvironment,
          CODEX_SECURITY_SCAN_DIR: f.root,
          CODEX_SECURITY_SCAN_ID: randomUUID(),
          CODEX_SECURITY_REPOSITORY: f.repo,
          CODEX_SECURITY_TARGET_PATHS_FILE: args[1]!,
        },
      );
      expect(result.status).toBe(1);
      expect(result.stdout).toBe("");
      expect(readFileSync(output, "utf8")).toBe("existing inventory");
      expect(existsSync(join(f.root, "scoped-source-input.receipt.json"))).toBe(
        false,
      );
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

for (const mode of ["revisions", "local-patch"]) {
  test(
    mode + " previews text and reject binary data beyond the preview window",
    () => {
      const f = fixture();
      f.write("base");
      const base = f.commit();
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
        "\n".repeat(64_000) +
          "kept\n" +
          "\n".repeat(16_000) +
          "outside_window\n",
      );
      if (mode === "revisions") f.commit();
      f.diff(base, mode, {
        empty: "",
        incomplete: "",
        ok8: preview,
        okBE: preview,
        okLE: preview,
        window: "kept",
      });
    },
  );
}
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

for (const mode of ["revisions", "local-patch"]) {
  test(
    mode + " selects added, changed, deleted, and renamed regular files",
    () => {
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
      if (mode === "revisions") {
        f.commit();
        f.write("changed.py", "wrong source\n");
        f.write("extra");
      }
      f.diff("changed.py", mode, {
        "changed.py": "unstaged",
        "deleted.py": "",
        "moved.py": "rename",
        "renamed.py": "",
        staged: "index",
        untracked: "local",
      });
    },
  );
}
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

test("local patch includes a file replacing a skipped directory", () => {
  const f = fixture();
  f.write("dir/file");
  const base = f.commit();
  git(f.repo, "update-index", "--skip-worktree", "dir/file");
  rmSync(join(f.repo, "dir"), { recursive: true });
  f.write("dir", "replacement\n");
  f.diff(base, "local-patch", { dir: "replacement" });
});

test("local patch includes materialized changes hidden by index flags", () => {
  const f = fixture();
  const file = f.write("rule.conf", "original\n");
  const base = f.commit();
  git(f.repo, "update-index", "--assume-unchanged", "rule.conf");
  git(f.repo, "config", "core.hooksPath", ".git");
  script(
    join(f.repo, ".git/post-index-change"),
    "#!/bin/sh\n: > .git/hook-ran\n",
  );
  utimesSync(file, 1, 1);
  f.diff(base, "local-patch", {});
  expect(existsSync(join(f.repo, ".git/hook-ran"))).toBe(false);
  f.write(".git/info/attributes", "rule.conf filter=fixture\n");
  const config = join(f.root, "global.config");
  git(
    f.repo,
    "config",
    "--file",
    config,
    "filter.fixture.clean",
    'if test "$GIT_CONFIG_VALUE_0" = fixture; then echo inherited; else echo isolated; fi > .git/filter-result; cat',
  );
  Object.assign(f.toolEnvironment, {
    GIT_CONFIG_GLOBAL: config,
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "http.extraHeader",
    GIT_CONFIG_VALUE_0: "fixture",
  });
  writeFileSync(file, "modified\n");
  utimesSync(file, 1, 1);
  f.diff(base, "local-patch", { "rule.conf": "modified" });
  expect(readFileSync(join(f.repo, ".git/filter-result"), "utf8").trim()).toBe(
    "isolated",
  );
});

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

test("local patch skips external reads and distinguishes deleted and staged files beneath directory links", () => {
  const f = fixture();
  const inside = join(f.repo, "target");
  const outside = join(f.root, "repository-extra");
  mkdirSync(outside);
  f.write("target/source", "allowed\n");
  f.write("target/binary", Buffer.from([0]));
  writeFileSync(join(outside, "source"), "private\n");
  writeFileSync(join(outside, "changed"), Buffer.from([0]));
  writeFileSync(join(outside, "skipped"), "private\n");
  f.write("outside/skipped");
  f.write("outside/changed", "before\n");
  const base = f.commit();
  f.write("outside/changed", "after\n");
  f.commit();
  git(
    f.repo,
    "update-index",
    "--skip-worktree",
    "outside/changed",
    "outside/skipped",
  );
  for (const path of ["inside/source", "inside/binary", "outside/source"])
    f.write(path, "staged\n");
  git(f.repo, "add", "inside", "outside/source");
  for (const [name, target] of [
    ["inside", inside],
    ["outside", outside],
  ] as const) {
    rmSync(join(f.repo, name), { recursive: true });
    symlinkSync(target, join(f.repo, name), "junction");
  }
  f.diff(
    base,
    "local-patch",
    { "inside/source": "allowed", "outside/changed": "", "outside/source": "" },
    ["inside/source", "outside/changed"],
  );
});
testPosix(
  "local diff inventory does not open outside directory-link targets",
  () => {
    const f = fixture();
    f.write("safe.py", "before\n");
    const base = f.commit();
    f.write("nested/source.py", "staged\n");
    git(f.repo, "add", "nested/source.py");
    f.write("safe.py", "after\n");
    const outside = join(f.root, "outside");
    mkdirSync(outside);
    const outsideFile = join(outside, "source.py");
    writeFileSync(outsideFile, "synthetic outside contents\n");
    rmSync(join(f.repo, "nested"), { recursive: true });
    symlinkSync(outside, join(f.repo, "nested"), "dir");
    const marker = join(f.root, "read-attempt");
    writeFileSync(marker, "untouched");
    const preload = join(f.root, "observe-open.cjs");
    writeFileSync(
      preload,
      `
const fs = require("node:fs");
const open = fs.openSync;
fs.openSync = (path, ...args) => {
  if (${JSON.stringify([join(f.repo, "nested", "source.py"), outsideFile])}.includes(String(path))) {
    fs.writeFileSync(${JSON.stringify(marker)}, "opened");
    throw new Error("Synthetic outside-file read tripwire");
  }
  return open(path, ...args);
};
require("node:module").syncBuiltinESMExports();
`,
    );
    const result = f.run(
      "generate-in-scope-files",
      diffScopeArgs(base, "local-patch"),
      {
        ...f.toolEnvironment,
        NODE_OPTIONS: `${f.toolEnvironment["NODE_OPTIONS"] ?? ""} --require ${JSON.stringify(preload)}`,
      },
    );
    expect(result.status, result.stderr).toBe(0);
    expect(f.read()).toBe("safe.py\n");
    expect(readFileSync(marker, "utf8")).toBe("untouched");
  },
);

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
      const result = f.run("generate-in-scope-files", ["--scope", "."]);
      expect(result.status).toBe(2);
      expect(result.stderr).toMatch(/EACCES|permission denied/iu);
      expect(f.read()).toBe("previous\n");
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
    const scopes = join(f.root, "scopes.json");
    writeFileSync(scopes, '["."]');
    const preload = join(f.root, "stat-error.cjs");
    writeFileSync(
      preload,
      `const fs = require("node:fs");
const original = fs.statSync;
fs.statSync = (path, ...args) => {
  if (String(path) === ${JSON.stringify(blocked)})
    throw Object.assign(new Error("Synthetic access denial"), {code: "EACCES"});
  return original(path, ...args);
};
require("node:module").syncBuiltinESMExports();
`,
    );
    const result = f.run("make-repo-scope-input", ["--scopes-file", scopes], {
      ...f.toolEnvironment,
      NODE_OPTIONS: `${f.toolEnvironment["NODE_OPTIONS"] ?? ""} --require ${JSON.stringify(preload)}`,
    });
    expect(result.status, result.stderr).toBe(0);
    expect(
      f
        .read()
        .trim()
        .split("\n")
        .map((row) => JSON.parse(row).path),
    ).toEqual(["visible.py"]);
  },
);

test("diff ranking retains Git diagnostics and escapes terminal controls", () => {
  const f = fixture();
  f.write("source");
  f.commit();
  const revision = "missing-café-\u009b\u2028\u2029";
  const result = f.run("make-diff-rank-input", ["--base", revision]);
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
    expect(f.run("generate-in-scope-files", args).status).toBe(2);
    expect(f.read()).toBe("previous\n");
  }
  const absent = f.run("generate-in-scope-files", ["--scope", "."], {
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
  const scopes = join(f.root, "scopes.json");
  writeFileSync(scopes, JSON.stringify(["src"]));
  expect(f.rows("make-repo-scope-input", ["--scopes-file", scopes])).toEqual(
    [],
  );
  writeFileSync(scopes, JSON.stringify(["src/nested/../source"]));
  expect(
    f.run("make-repo-scope-input", ["--scopes-file", scopes]).status,
  ).not.toBe(0);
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
    const result = f.run("generate-in-scope-files", [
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
      const result = f.run(
        "generate-in-scope-files",
        diffScopeArgs(base, mode),
      );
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
  const name = "文".repeat(85);
  {
    const out = join(f.root, name);
    const result = f.run("generate-in-scope-files", [
      "--scope",
      ".",
      "--out",
      out,
    ]);
    expect(result.status, result.stderr).toBe(0);
    expect(readFileSync(out, "utf8")).toBe("./nested/source\n");
  }
});

test("scope inventory rejects escaping paths and symbolic links before lexical traversal", () => {
  const f = fixture();
  const source = f.write("src/source");
  const escaped = f.run(
    "make-repo-scope-input",
    f.scopeArgs("../requested-scopes.json"),
  );
  expect(escaped.status).toBe(1);
  symlinkSync(join(f.repo, "src"), join(f.repo, "alias"), "junction");
  const scopes = [
    "alias/source",
    "alias/../src/source",
    `${f.root}${sep}.${sep}repository${sep}alias${sep}..${sep}src${sep}source`,
  ];
  if (process.platform !== "win32") {
    symlinkSync(source, join(f.repo, "src", "alias"));
    scopes.push("src/alias");
  }
  for (const scope of scopes) {
    const result = f.run("make-repo-scope-input", f.scopeArgs(scope));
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
    const rejected = f.run("generate-in-scope-files", ["--scope", "."]);
    expect(rejected.status).toBe(2);
    expect(rejected.stderr).toContain("symbolic link");
    expect(readFileSync(target, "utf8")).toBe("untouched\n");
    rmSync(f.out);
    f.success("generate-in-scope-files", ["--scope", "."]);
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
    const run = (command: string, scoped: boolean) =>
      spawnSync(
        "/bin/sh",
        [
          "-c",
          [
            `repository=$(printf '%b.' '${octal(rawRoot)}'); repository=\${repository%.}`,
            `scope=$(printf '%b.' '${octal(rawScope)}'); scope=\${scope%.}`,
            `exec "$1" --helper "$2" --repo "$repository" --out "$3" ${scoped ? '--scope "$scope"' : '--base "$4" --head HEAD'}`,
          ].join("\n"),
          "inventory-fixture",
          launcher,
          command,
          f.out,
          base,
        ],
        { encoding: "utf8", env: f.toolEnvironment },
      );
    const diff = run("make-diff-rank-input", false);
    expect(diff.status, diff.stderr).toBe(0);
    expect(JSON.parse(f.read()).preview).toBe("current revision");
    const inventory = run("generate-in-scope-files", true);
    expect(inventory.status, inventory.stderr).toBe(0);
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
  const result = f.run("make-repo-scope-input", f.scopeArgs(), env);
  expect(result.status, result.stderr).toBe(0);
  expect(
    f
      .read()
      .trim()
      .split(/\r?\n/u)
      .map((line) => JSON.parse(line).path),
  ).toEqual([".gitignore", "tracked.py"]);
});

testPosix("path inventories exceed the default execFile output buffer", () => {
  const f = fixture(),
    bin = join(f.root, "bin");
  mkdirSync(bin);
  const command = join(bin, "rg"),
    count = 20_000,
    prefix = "source-".repeat(15);
  writeFileSync(
    command,
    `#!${node}\nfor(let index=0;index<${count};index++) process.stdout.write(${JSON.stringify(prefix)}+String(index).padStart(5,'0')+'\\0');\n`,
    { mode: 0o700 },
  );
  const result = f.run("generate-in-scope-files", ["--scope", "."], {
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
      writeFileSync(
        file("env-child"),
        '#!/bin/sh\nprintf ran > "$HOME/marker"\n',
        { mode: 0o700 },
      );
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
      writeFileSync(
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
        { mode: 0o700 },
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
        [
          "-c",
          shell,
          "raw-environment",
          node,
          helper,
          command,
          "--repo",
          f.repo,
          "--out",
          f.out,
          ...args,
        ],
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
  const result = f.run("make-repo-scope-input", f.scopeArgs(), env);
  expect(result.status, result.stderr).toBe(0);
  expect(
    f
      .read()
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line).path),
  ).toContain("retained.txt");
  expect(
    f.run("make-repo-scope-input", f.scopeArgs(), { ...env, PATH: "" }).status,
  ).not.toBe(0);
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
    "generate-in-scope-files",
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
      writeFileSync(selectedGit, `#!${join(f.root, "missing-interpreter")}\n`, {
        mode: 0o700,
      });
      const result = runPathInventory(
        f,
        "make-repo-scope-input",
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
        spawnSync(
          "/bin/sh",
          [
            "-c",
            script,
            "inventory-env",
            node,
            join(PLUGIN_ROOT, "mcp", "helpers.mjs"),
          ],
          {
            encoding: "utf8",
            input,
            env: { ...process.env, CODEX_SECURITY_GIT: "" },
          },
        );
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
      const result = f.run("make-repo-scope-input", f.scopeArgs(), {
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
      writeFileSync(
        join(bin, "rg"),
        `#!/bin/sh\nprintf './partial.py\\0'\nkill -${signal} $$\n`,
        { mode: 0o700 },
      );
      const scopes = join(f.root, "scopes.json");
      writeFileSync(scopes, JSON.stringify(["."]));
      writeFileSync(f.out, "previous\n");
      const result = f.run(
        command,
        command === "make-repo-scope-input"
          ? ["--scopes-file", scopes]
          : ["--scope", "."],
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
    expect(
      f
        .rows("make-diff-rank-input", rankArgs(base, mode))
        .map((row) => row.path),
    ).toEqual(expected);
    expect(
      f
        .success("generate-in-scope-files", diffScopeArgs(base, mode))
        .trim()
        .split("\n"),
    ).toEqual(expected);
  }
});

test("inventory helpers print their usage without a repository", () => {
  for (const command of [
    "generate-in-scope-files",
    "make-repo-scope-input",
    "make-diff-rank-input",
  ]) {
    const result = spawnSync(
      node,
      [join(PLUGIN_ROOT, "mcp", "helpers.mjs"), command, "--help"],
      { encoding: "utf8" },
    );
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain(`--helper ${command}`);
  }
});

test("keeps the retired repository-ranking helper unavailable", () => {
  const result = fixture().run("make-repo-rank-input", ["--help"]);
  expect(result.status).toBe(2);
  expect(result.stderr).not.toContain("make-repo-rank-input");
});
