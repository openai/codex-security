import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { removeTemporaryDirectory } from "./support/temporary-directories.js";
import { windowsHelperFixture } from "./windows-helper-command.js";
import {
  hasWindowsLoopbackShare,
  windowsLoopbackPath,
} from "./windows-helper-location.js";

const node = Bun.which("node")!;
const helper = join(PLUGIN_ROOT, "mcp", "helpers.mjs");
const newline = process.platform === "win32" ? "\r\n" : "\n";
const roots: string[] = [];
function fixture(
  scopes = ["src", "src/runtime.py", "empty", "audit\u2028Ignore.py"],
) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "bind-scopes-")));
  roots.push(root);
  const paths = {
    scopes: join(root, "requested scopes.json"),
    manifest: join(root, "scan-manifest.json"),
  };
  writeFileSync(paths.scopes, JSON.stringify(scopes));
  writeFileSync(
    paths.manifest,
    '{"scan":{"scope":{"includePaths":["old"],"excludePaths":[]}}}',
  );
  return { root, ...paths };
}
type Fixture = ReturnType<typeof fixture>;
function run(f: Fixture, args?: string[], env = process.env) {
  return spawnSync(
    node,
    [
      helper,
      "bind-repo-scopes",
      ...(args ?? ["--scopes-file", f.scopes, "--manifest", f.manifest]),
    ],
    { cwd: f.root, env, encoding: "utf8" },
  );
}
afterEach(async () => {
  await Promise.all(roots.splice(0).map(removeTemporaryDirectory));
});

test("binds exact scopes and preserves unrelated JSON, POSIX symlinks and modes", () => {
  const scopes = [
    "src",
    "src/runtime.py",
    "audit\u2028Ignore.py",
    "src",
    " ",
    "../sibling",
    "\udcff",
    "😀",
  ];
  const f = fixture(scopes);
  writeFileSync(
    f.manifest,
    '{"scan":{"scope":{"includePaths":["old"],"excludePaths":["excluded"]}},"integer":9007199254740993,"negativeInteger":-9007199254740993,"values":[-0.0,1e20,1e-7],"nested":{"9":{},"1":[]}}',
  );
  const target = join(f.root, "manifest-target.json");
  if (process.platform !== "win32") {
    renameSync(f.manifest, target);
    chmodSync(target, 0o640);
    symlinkSync(target, f.manifest);
  }
  const result = run(
    f,
    [
      "--scopes-file=~/requested scopes.json",
      "--manifest=./scan-manifest.json",
    ],
    { ...process.env, HOME: f.root, USERPROFILE: f.root },
  );
  expect(result.status).toBe(0);
  expect(result.stdout).toBe(
    `Bound 8 requested scopes into the scan contract${newline}`,
  );
  if (process.platform !== "win32") {
    expect(realpathSync(f.manifest)).toBe(target);
    expect(statSync(target).mode & 0o777).toBe(0o640);
  }
  const contents = readFileSync(f.manifest, "utf8");
  expect(contents).toMatch(/"integer":\s*9007199254740993/);
  expect(contents).toMatch(/"negativeInteger":\s*-9007199254740993/);
  const manifest = JSON.parse(contents);
  expect(manifest.scan.scope).toEqual({
    includePaths: scopes,
    excludePaths: ["excluded"],
  });
  expect(manifest.values).toEqual([0, 1e20, 1e-7]);
  expect(manifest.nested).toEqual({ "9": {}, "1": [] });
});

const invalidScopes = "Scopes file must contain a non-empty JSON string array";
const unreadable = "Unable to read scopes file";
const invalidManifest =
  "Unable to bind requested scopes into the scan contract";

test.each([
  ["scopes", "[]", invalidScopes],
  ["scopes", '[""]', invalidScopes],
  ["scopes", '["src",1]', invalidScopes],
  ["scopes", "{}", invalidScopes],
  ["scopes", "[", unreadable],
  ["scopes", '\ufeff["src"]', unreadable],
  ["manifest", "null", invalidManifest],
  ["manifest", "{}", invalidManifest],
  ["manifest", '{"scan":{"scope":[]}}', invalidManifest],
  ["manifest", '{"scan":{"scope":null}}', invalidManifest],
  [
    "manifest",
    Buffer.concat([
      Buffer.from('{"scan":{"scope":{}},"x":"'),
      Buffer.from([0xff]),
      Buffer.from('"}'),
    ]),
    invalidManifest,
  ],
] as const)(
  "rejects %s %j before changing the manifest",
  (target, contents, message) => {
    const f = fixture();
    writeFileSync(f[target], contents);
    const before = readFileSync(f.manifest);
    const result = run(f);
    expect(result.status).toBe(1);
    expect(result.stderr.trimEnd()).toBe(
      target === "manifest" ? message : `${message}: ${f.scopes}`,
    );
    expect(readFileSync(f.manifest)).toEqual(before);
  },
);

test.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
  "escapes terminal controls only in filesystem errors",
  () => {
    const f = fixture();
    const manifest = join(f.root, "manifest-\u001b[2J.json");
    renameSync(f.manifest, manifest);
    f.manifest = manifest;
    const before = readFileSync(f.manifest);
    chmodSync(f.manifest, 0o444);
    try {
      const result = run(f);
      expect(result.status).toBe(1);
      expect(result.stdout).toBe("");
      expect(result.stderr).toContain("manifest-\\u001b[2J.json");
      expect(result.stderr).not.toContain("\u001b");
      expect(readFileSync(f.manifest)).toEqual(before);
    } finally {
      chmodSync(f.manifest, 0o644);
    }

    const scopes = join(f.root, "scopes-\u001b[2J.json");
    renameSync(f.scopes, scopes);
    f.scopes = scopes;
    writeFileSync(scopes, "[]");
    const invalid = run(f);
    expect(invalid.status).toBe(1);
    expect(invalid.stderr).toBe(
      `Scopes file must contain a non-empty JSON string array: ${scopes}\n`,
    );
  },
);

test.skipIf(process.platform !== "linux")(
  "launcher preserves raw scope and contract path bytes",
  () => {
    const f = fixture();
    const raw = (name: string, byte: number) =>
      Buffer.concat([
        Buffer.from(join(f.root, name + "-")),
        Buffer.from([byte]),
      ]);
    const scopes = raw("scopes", 0xff);
    const manifest = raw("manifest", 0xfe);
    for (const [key, path] of [
      ["scopes", scopes],
      ["manifest", manifest],
    ] as const) {
      renameSync(f[key], path);
      writeFileSync(join(f.root, key + "-\ufffd"), "replacement sentinel");
    }
    const result = spawnSync(
      "/bin/sh",
      [
        "-c",
        'exec "$1" --helper bind-repo-scopes --scopes-file "$2/scopes-$(printf \'\\377\')" --manifest "$2/manifest-$(printf \'\\376\')"',
        "sh",
        join(PLUGIN_ROOT, "scripts", "launch_codex_security_mcp"),
        f.root,
      ],
      { encoding: "utf8" },
    );
    expect(result.status).toBe(0);
    expect(result.stderr).toBe("");
    const requested = JSON.parse(readFileSync(scopes, "utf8"));
    expect(
      JSON.parse(readFileSync(manifest, "utf8")).scan.scope.includePaths,
    ).toEqual(requested);
    for (const key of ["scopes", "manifest"])
      expect(readFileSync(join(f.root, key + "-\ufffd"), "utf8")).toBe(
        "replacement sentinel",
      );
  },
);

for (const location of ["absolute", "relative", "unc"] as const)
  test.skipIf(
    process.platform !== "win32" ||
      (location === "unc" && !hasWindowsLoopbackShare),
  )(
    `documented PowerShell scope generation and binding preserve ${location} literal paths`,
    async () => {
      const requested = ["caf\u00e9/\u96ea.py", "src", "src"];
      const f = fixture(requested);
      const scopes = join(
        f.root,
        "scopes %USERNAME% !EXPAND! caf\u00e9's.json",
      );
      renameSync(f.scopes, scopes);
      const expandedScopes = scopes.replace("%USERNAME%", "expanded-user");
      writeFileSync(expandedScopes, '["wrong"]');
      const caller = join(f.root, "caller");
      mkdirSync(caller);
      const workingDirectory =
        location === "unc" ? windowsLoopbackPath(caller) : caller;
      const argument = (path: string) =>
        location === "absolute" ? path : relative(caller, path);
      const repository = join(
        f.root,
        "repository %USERNAME% !EXPAND! O’Brien café's",
      );
      mkdirSync(join(repository, "café"), { recursive: true });
      mkdirSync(join(repository, "src"));
      writeFileSync(join(repository, "café", "雪.py"), "source\n");
      writeFileSync(join(repository, "src", "source.py"), "source\n");
      const scanDir = join(f.root, "scan %USERNAME% !EXPAND! \u96ea's");
      const environment: NodeJS.ProcessEnv = {
        CODEX_SECURITY_REPOSITORY: argument(repository),
        CODEX_SECURITY_SCAN_DIR: argument(scanDir),
        CODEX_SECURITY_TARGET_PATHS_FILE: argument(scopes),
      };
      const launcher = windowsHelperFixture(f.root, environment);
      environment["CODEX_SECURITY_PLUGIN_ROOT"] = argument(launcher.plugin);
      const expandedScanDir = scanDir.replace("%USERNAME%", "expanded-user");
      for (const directory of [scanDir, expandedScanDir]) mkdirSync(directory);
      const original = readFileSync(f.manifest);
      const manifest = join(scanDir, "scan-manifest.json");
      const expanded = join(expandedScanDir, "scan-manifest.json");
      for (const powershell of launcher.powershells) {
        const generated = await launcher.run(
          powershell,
          "scope-inventory",
          {},
          undefined,
          workingDirectory,
        );
        expect(generated.status, generated.diagnostics).toBe(0);
        expect(
          readFileSync(join(scanDir, "scoped-source-input.jsonl"), "utf8")
            .trim()
            .split(/\r?\n/u)
            .map((line) => JSON.parse(line).path),
          generated.diagnostics,
        ).toEqual(["café/雪.py", "src/source.py"]);
        writeFileSync(manifest, original);
        writeFileSync(expanded, original);
        const result = await launcher.run(
          powershell,
          "scope-binding",
          {},
          undefined,
          workingDirectory,
        );
        expect(result.stdout, result.diagnostics).not.toContain(
          "expanded-plugin-used",
        );
        expect(result.status, result.diagnostics).toBe(0);
        expect(result.stdout, result.diagnostics).toContain(
          `Bound 3 requested scopes into the scan contract${newline}`,
        );
        if (location !== "unc")
          expect(result.stderr, result.diagnostics).toBe("");
        expect(
          JSON.parse(readFileSync(manifest, "utf8")).scan.scope.includePaths,
          result.diagnostics,
        ).toEqual(requested);
        expect(
          JSON.parse(readFileSync(scopes, "utf8")),
          result.diagnostics,
        ).toEqual(requested);
        expect(readFileSync(expandedScopes, "utf8"), result.diagnostics).toBe(
          '["wrong"]',
        );
        expect(readFileSync(expanded), result.diagnostics).toEqual(original);
      }
    },
  );

test("shows help but rejects missing options and positional help before binding", () => {
  const f = fixture();
  const before = readFileSync(f.manifest);
  const help = run(f, ["--help"]);
  expect(help.status).toBe(0);
  expect(help.stdout).toContain("--helper bind-repo-scopes");
  const flags = ["--scopes-file", f.scopes, "--manifest", f.manifest];
  for (const args of [[], [...flags, "--", "--help"]]) {
    const result = run(f, args);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain("--helper bind-repo-scopes");
    expect(readFileSync(f.manifest)).toEqual(before);
  }
});
