import { hash } from "node:crypto";
import { existsSync } from "node:fs";
import { chmod, cp, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const bundledPlugin = new URL("../_bundled_plugin/", import.meta.url);
const hasMonorepoSdk = existsSync(
  new URL("../../../project/codex-security-sdk/src/", import.meta.url),
);

export const PLUGIN_ROOT = fileURLToPath(bundledPlugin);

// Credential tests run worker configuration and plugin refresh up to the Codex
// client boundary, so copy the MCP descriptor and both platform launchers.
export async function copyCredentialTestPlugin(root: string): Promise<string> {
  const plugin = join(root, "plugin");
  const manifest = ".codex-plugin/plugin.json";
  const { name, version, skills, mcpServers, codexSecurity } = JSON.parse(
    await readFile(new URL(manifest, bundledPlugin), "utf8"),
  );
  await mkdir(join(plugin, ".codex-plugin"), { recursive: true });
  await writeFile(
    join(plugin, manifest),
    JSON.stringify({ name, version, skills, mcpServers, codexSecurity }),
  );
  for (const file of [
    ".mcp.json",
    "scripts/launch_codex_security_mcp",
    "scripts/launch_codex_security_mcp.cmd",
    "skills/security-scan/SKILL.md",
    "skills/deep-security-scan/SKILL.md",
  ]) {
    await cp(new URL(file, bundledPlugin), join(plugin, file));
  }
  return plugin;
}

export const INTEGRATION_TARGET = hasMonorepoSdk
  ? "project/codex-security-sdk/src"
  : "sdk/typescript/src";

export type CompletedScanExample = "completed-scan" | "legacy-completed-scan";

export const copyCompletedScanFixture = (
  destination: string,
  example: CompletedScanExample = "legacy-completed-scan",
) =>
  cp(new URL(`examples/${example}/`, bundledPlugin), destination, {
    recursive: true,
  });

/** Drafts reusing legacy coverage need the current example's finding evidence to seal. */
export async function copyScanForResealing(destination: string) {
  await copyCompletedScanFixture(destination);
  await cp(
    new URL("examples/completed-scan/findings.json", bundledPlugin),
    join(destination, "findings.json"),
  );
}

export async function copyCompletedScan(
  root: string,
  mode: "standard" | "deep" = "standard",
): Promise<string> {
  const scanDir = join(root, "scan");
  await copyCompletedScanFixture(scanDir);
  await chmod(scanDir, 0o700);
  await writeFile(join(scanDir, "report.md"), "# Scan report\n");
  if (mode === "deep") {
    const coveragePath = join(scanDir, "coverage.json");
    const coverage = JSON.parse(await readFile(coveragePath, "utf8"));
    coverage.mode = "deep_repository";
    const coverageBytes = JSON.stringify(coverage);
    await writeFile(coveragePath, coverageBytes);
    const manifestPath = join(scanDir, "scan-manifest.json");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    const artifact = manifest.scan.artifacts.find(
      (entry: { path: string }) => entry.path === "coverage.json",
    );
    artifact.sha256 = hash("sha256", coverageBytes);
    await writeFile(manifestPath, JSON.stringify(manifest));
  }
  return scanDir;
}
