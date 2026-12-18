import assert from "node:assert/strict";

// Shared install paths in the Wolfi root filesystem.
export const INSTALL = "usr/lib/codex-security";
export const SCANNER = "node_modules/@openai/codex-security";
export const VENDOR =
  "node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl";
export const LEGACY_PLUGIN_ADDON =
  SCANNER + "/_bundled_plugin/mcp/native/linux-x64-gnu/unix.node";
export const CANVAS =
  "node_modules/@napi-rs/canvas-linux-x64-gnu/skia.linux-x64-gnu.node";
export const LICENSE_DIR = "usr/share/licenses/codex-security";

export interface Manifest {
  name: string;
  version: string;
  license: string;
  repository?: string | { url: string };
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
}
export interface Package {
  name?: string;
  version: string;
  license: string;
  resolved: string;
  integrity: string;
  hasInstallScript?: boolean;
  os?: string | string[];
  cpu?: string | string[];
  libc?: string | string[];
}
export type Packages = Record<string, Package>;
export type NativeRecord = { path: string; source: string; sha256: string };

export const executables = [
  "bin/codex",
  "bin/codex-code-mode-host",
  "codex-resources/bwrap",
  "codex-path/rg",
];

const target = { os: "linux", cpu: "x64", libc: "glibc" } as const;
const licenses = new Set([
  "Apache-2.0",
  "BSD-3-Clause",
  "ISC",
  "MIT",
  "(MIT OR CC0-1.0)",
]);
function matchesTarget(pkg: Package) {
  return (["os", "cpu", "libc"] as const).every((key) => {
    const rule = pkg[key];
    if (!rule) return true;
    const values = typeof rule === "string" ? [rule] : rule;
    // npm treats "any" as a wildcard only when it is the sole entry.
    if (values.length === 1 && values[0] === "any") return true;
    if (values.includes("!" + target[key])) return false;
    return (
      values.includes(target[key]) || values.every((v) => v.startsWith("!"))
    );
  });
}

export function repository(pkg: Manifest) {
  return typeof pkg.repository === "object"
    ? pkg.repository?.url
    : pkg.repository;
}
function sourceUrl(pkg: Manifest) {
  const raw = repository(pkg);
  const match =
    /^(?:(?:git\+https:\/\/|https:\/\/|git:\/\/|git@)github\.com[:/]|github:)?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)$/.exec(
      raw ?? "",
    );
  assert(match?.[1], `Review repository for ${pkg.name}: ${raw}`);
  return "https://github.com/" + match[1].replace(/\.git$/, "");
}

export function archiveChecksum(integrity: string) {
  const digest = Buffer.from(integrity.slice("sha512-".length), "base64");
  const canonical = `sha512-${digest.toString("base64")}`;
  if (digest.length !== 64 || integrity !== canonical)
    throw new Error("Missing or invalid integrity");
  return { algorithm: "SHA512", checksumValue: digest.toString("hex") };
}

export const npmManifest =
  /^(?:node_modules\/(?:@[^/]+\/)?(?!\.\.?\/)[^/]+\/)+package\.json$/;

// Stage and verify the same Linux graph, including optional dependencies.
export function targetPackages(packages: Packages) {
  const wanted: Packages = {};
  for (const [path, pkg] of Object.entries(packages)) {
    if (!path) continue;
    assert(
      npmManifest.test(path + "/package.json"),
      "Invalid npm package path: " + path,
    );
    const local = process.env["SCANNER_LOCAL"] === "1" && path === SCANNER;
    const validSource = local
      ? pkg.resolved === "file:scanner.tgz" &&
        pkg.integrity === process.env["SCANNER_INTEGRITY"]
      : pkg.resolved.startsWith("https://registry.npmjs.org/");
    assert(
      validSource && !pkg.hasInstallScript,
      "Unexpected npm source or lifecycle script: " + path,
    );
    archiveChecksum(pkg.integrity);
    if (matchesTarget(pkg)) wanted[path] = pkg;
  }
  return wanted;
}

export function npmSources(
  wanted: Packages,
  manifest: (path: string) => Manifest,
) {
  return Object.keys(wanted)
    .sort()
    .map((path) => {
      const pkg = manifest(path);
      const record = wanted[path]!;
      // npm aliases carry their original name in the lock.
      assert.deepEqual(
        [pkg.name, pkg.version],
        [record.name ?? path.split("node_modules/").at(-1), record.version],
        "npm metadata mismatch: " + path,
      );
      assert(
        pkg.license === record.license && licenses.has(pkg.license),
        `Review license for ${path}: ${pkg.license}`,
      );
      return {
        path,
        name: pkg.name,
        version: pkg.version,
        license: pkg.license,
        repository: sourceUrl(pkg),
        input_archive: record.resolved,
        integrity: record.integrity,
      };
    });
}
