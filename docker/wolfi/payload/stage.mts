// Stage the open-source scanner for offline Linux/amd64 Melange builds.
// Validate the complete target dependency graph without executing target code.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, hash } from "node:crypto";
import {
  accessSync,
  chmodSync,
  closeSync,
  constants,
  copyFileSync,
  createReadStream,
  existsSync,
  mkdirSync,
  mkdtempDisposableSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { archive } from "./archive.mts";
import {
  CANVAS,
  INSTALL,
  LEGACY_PLUGIN_ADDON,
  LICENSE_DIR,
  SCANNER,
  VENDOR,
  executables,
  targetPackages,
  npmSources,
  type Packages,
} from "./metadata.mts";

const here = import.meta.dirname;
const docker = resolve(here, "../..");
const offTarget = [
  "darwin-arm64",
  "darwin-x64",
  "linux-arm64-gnu",
  "linux-arm64-musl",
  "linux-x64-musl",
  "win32-arm64",
  "win32-x64",
];
// Record the reviewed ripgrep source from each Codex native archive.
const ripgrep = new Map<string, string>();
for (const version of [
  "0.164.0",
  "0.165.0",
  "0.166.0",
  "0.167.0",
  "0.167.1",
  "0.167.2",
  "0.170.0",
  "0.171.0",
  "0.172.0",
])
  ripgrep.set(
    version + "-linux-x64",
    "e89fff89ac9af12e8d4ce9d5fd07beb408ca730f",
  );
for (const version of ["0.174.0", "0.175.0", "0.177.4", "0.178.0", "0.179.0"])
  ripgrep.set(
    version + "-linux-x64",
    "669cb4c755db20b26c3af3d923c042ae224c7496",
  );

const extras = [
  [
    "entrypoint.sh",
    "usr/local/bin/codex-security-entrypoint",
    "4b0e50c9ef9932351cb6618b52df446643c80fe797e1e8bbecd1c01a9038ec83",
  ],
  [
    "git-credential.sh",
    "usr/local/bin/codex-security-git-credential",
    "0b792c2304abcd60366aed3040287ecee4d8e336c121516d8112f577fc2af360",
  ],
  [
    "../LICENSE",
    LICENSE_DIR + "/CODEX-LICENSE",
    "d17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc",
  ],
  [
    "wolfi/payload/CODEX-NOTICE",
    LICENSE_DIR + "/CODEX-NOTICE",
    "9d71575ecfd9a843fc1677b0efb08053c6ba9fd686a0de1a6f5382fd3c220915",
  ],
] as const;

const readJson = (file: string) => JSON.parse(readFileSync(file, "utf8"));
const writeJson = (file: string, data: unknown) =>
  writeFileSync(file, JSON.stringify(data, null, 2) + "\n");
function selectScannerPayload(app: string) {
  const vendor = join(app, VENDOR);
  rmSync(join(vendor, "codex-resources/voice"), { recursive: true });
  // Keep only the Linux addon in the pinned legacy provenance fixture.
  const native = join(app, SCANNER, "_bundled_plugin/mcp/native");
  if (existsSync(native)) {
    assert.deepEqual(
      readdirSync(native, { withFileTypes: true })
        .filter((f) => f.isDirectory())
        .map((f) => f.name)
        .sort(),
      [...offTarget, "licenses", "linux-x64-gnu"].sort(),
      "Review changed native MCP targets",
    );
    assert(
      statSync(join(app, LEGACY_PLUGIN_ADDON)).isFile() &&
        statSync(join(native, "THIRD_PARTY_NOTICES.txt")).isFile(),
      "Incomplete legacy plugin addon",
    );
    for (const target of offTarget)
      rmSync(join(native, target), { recursive: true });
  }
  assert.deepEqual(
    readdirSync(vendor, { recursive: true, encoding: "utf8" })
      .filter((p) => statSync(join(vendor, p)).isFile())
      .sort(),
    [...executables, "codex-package.json"].sort(),
    "Review changed Codex release files",
  );
  for (const name of executables) {
    const file = join(vendor, name);
    accessSync(file, constants.X_OK);
    const fd = openSync(file, "r");
    const header = Buffer.alloc(20);
    try {
      readSync(fd, header);
    } finally {
      closeSync(fd);
    }
    assert(
      header.toString("hex", 0, 6) === "7f454c460201" &&
        header.readUInt16LE(18) === 62,
      "Missing executable ELF64 x86-64 " + name,
    );
  }
  for (const name of [
    ".codex-plugin/plugin.json",
    "scripts/launch_codex_security_mcp",
    "mcp/server.mjs",
  ]) {
    assert(
      statSync(join(app, SCANNER, "_bundled_plugin", name)).isFile(),
      "Incomplete bundled plugin: " + name,
    );
  }
}

export async function writeAttributions(root: string, wanted: Packages) {
  const app = join(root, INSTALL);
  const licenseDir = join(root, LICENSE_DIR);
  const codexVersion = wanted["node_modules/@openai/codex-linux-x64"]!.version;
  const rg = ripgrep.get(codexVersion);
  assert(
    rg,
    "Review the bundled ripgrep source and notice for Codex " + codexVersion,
  );
  const notices: Record<string, { source: string; sha256: string }> = readJson(
    join(here, "notices/sources.json"),
  );
  notices["RIPGREP-LICENSE-MIT"]!.source =
    `https://raw.githubusercontent.com/BurntSushi/ripgrep/${rg}/LICENSE-MIT`;
  for (const [name, item] of Object.entries(notices)) {
    const source = join(here, "notices", name);
    assert.equal(
      hash("sha256", readFileSync(source)),
      item.sha256,
      "Changed upstream notice: " + name,
    );
    copyFileSync(source, join(licenseDir, name));
  }
  writeJson(join(licenseDir, "NOTICE-SOURCES.json"), notices);
  const npm = npmSources(wanted, (path) =>
    readJson(join(app, path, "package.json")),
  );
  const scannerSource =
    "https://github.com/openai/codex-security/tree/" +
    (process.env["SCANNER_SHA"] || "582429da47920b95ed88cbc8b5a3bb1018db80eb");
  const sources: Record<string, string> = readJson(
    join(here, "native-sources.json"),
  );
  function source(name: string) {
    const pkg = wanted["node_modules/" + name]!;
    const spec = (pkg.name ?? name) + "@" + pkg.version;
    const value = sources[spec];
    assert(
      value,
      "Review the native source and notices for " +
        spec +
        " in payload/native-sources.json",
    );
    return value;
  }
  const codexSource = source("@openai/codex-linux-x64");
  const native: Record<string, string> = {
    [VENDOR + "/bin/codex"]: codexSource + "/codex-rs/cli",
    [VENDOR + "/bin/codex-code-mode-host"]:
      codexSource + "/codex-rs/code-mode-host",
    [VENDOR + "/codex-resources/bwrap"]:
      codexSource + "/codex-rs/vendor/bubblewrap",
    [VENDOR + "/codex-path/rg"]:
      "https://github.com/BurntSushi/ripgrep/tree/" + rg,
  };
  const omitted = [VENDOR + "/codex-resources/voice"];
  if (existsSync(join(app, LEGACY_PLUGIN_ADDON))) {
    native[LEGACY_PLUGIN_ADDON] =
      scannerSource + "/plugins/codex-security/native";
    omitted.push(
      ...offTarget.map((p) => SCANNER + "/_bundled_plugin/mcp/native/" + p),
    );
  }
  native[CANVAS] = source("@napi-rs/canvas-linux-x64-gnu");
  const records = [];
  for (const [path, source] of Object.entries(native)) {
    const digest = createHash("sha256");
    for await (const chunk of createReadStream(join(app, path)))
      digest.update(chunk);
    records.push({ path, source, sha256: digest.digest("hex") });
  }
  writeJson(join(licenseDir, "SOURCES.json"), {
    scanner_source: scannerSource,
    codex_source: codexSource,
    npm,
    native_executables_and_addons: records,
    omitted,
  });
}

async function stageRoot(root: string) {
  const app = join(root, INSTALL);
  mkdirSync(app, { recursive: true });
  const pinned = join(here, "package-lock.json");
  const lockPath = process.env["SCANNER_RUNTIME_LOCK"] || pinned;
  const archive = process.env["SCANNER_TARBALL"];
  if (archive)
    execFileSync(
      process.execPath,
      [join(docker, "prepare-release-package.mjs"), archive, lockPath, app],
      { stdio: "inherit" },
    );
  else
    for (const name of ["package.json", "package-lock.json"])
      copyFileSync(join(here, name), join(app, name));
  const wanted = targetPackages(readJson(lockPath).packages);
  const config = join(dirname(root), "empty-npmrc");
  writeFileSync(config, "");
  execFileSync(
    "npm",
    [
      "ci",
      "--os=linux",
      "--cpu=x64",
      "--libc=glibc",
      "--omit=dev",
      "--include=optional",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      "--userconfig=/dev/null",
      "--globalconfig=" + config,
      "--registry=https://registry.npmjs.org",
    ],
    { cwd: app, stdio: "inherit" },
  );
  // npm tolerates failed optional installs. Check the entire target graph.
  const cache = join(app, "node_modules/.package-lock.json");
  const installed: Packages = readJson(cache).packages;
  const integrities = (packages: Packages) =>
    new Map(
      Object.entries(packages).map(([path, pkg]) => [path, pkg.integrity]),
    );
  assert.deepEqual(
    integrities(installed),
    integrities(wanted),
    "Installed graph or integrity differs from lock",
  );
  if (archive) {
    unlinkSync(join(app, "scanner.tgz"));
    copyFileSync(lockPath, join(app, "package-lock.json"));
    if (readFileSync(lockPath).equals(readFileSync(pinned)))
      copyFileSync(join(here, "package.json"), join(app, "package.json"));
  }
  unlinkSync(cache);
  selectScannerPayload(app);
  mkdirSync(join(root, "usr/bin"));
  for (const name of ["cs", "codex-security"])
    symlinkSync(
      "../lib/codex-security/" + SCANNER + "/bin/codex-security.mjs",
      join(root, "usr/bin", name),
    );
  for (const [name, destination, sha] of extras) {
    const data = readFileSync(join(docker, name));
    assert.equal(
      hash("sha256", data),
      sha,
      "Release file differs from pin: " + name,
    );
    const path = join(root, destination);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, data);
    chmodSync(path, name.endsWith(".sh") ? 0o755 : 0o644);
  }
  await writeAttributions(root, wanted);
  return Object.keys(wanted).length;
}

export async function stage(output: string) {
  mkdirSync(output, { recursive: true });
  using scratch = mkdtempDisposableSync(resolve(output, ".payload-"));
  const root = join(scratch.path, "root");
  const count = await stageRoot(root);
  const path = join(scratch.path, "payload.tar.gz");
  const sha = await archive(root, path);
  chmodSync(path, 0o644);
  renameSync(path, join(output, "payload.tar.gz"));
  console.log(
    `${count} locked production packages; uncompressed tar SHA-256: ${sha}`,
  );
  return sha;
}

if (import.meta.main) {
  const output = process.argv[2];
  assert(
    output && process.argv.length === 3,
    "Usage: stage.mts PATH_TO_MELANGE_SOURCE_DIR",
  );
  await stage(output);
}
