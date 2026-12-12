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
  os?: string[];
  cpu?: string[];
  libc?: string[];
}
export type Packages = Record<string, Package>;
export type NativeRecord = { path: string; source: string; sha256: string };

export function validSource(path: string, pkg: Package) {
  // Local builds and PR smoke tests stage the checkout's npm pack output.
  // Published builds require public registry URLs for every lock entry.
  const local =
    process.env["SCANNER_LOCAL"] === "1" &&
    path === SCANNER &&
    pkg.resolved === "file:scanner.tgz" &&
    pkg.integrity === process.env["SCANNER_INTEGRITY"];
  return (
    (local || pkg.resolved.startsWith("https://registry.npmjs.org/")) &&
    pkg.integrity.startsWith("sha512-")
  );
}
