import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import type {
  CoverageDocument,
  Finding,
  FindingsDocument,
  ScanManifest,
} from "../../src/models.js";
import { copyCompletedScan, PLUGIN_ROOT } from "../plugin-root.js";
import { setFindingIdentity } from "./finding-identity.js";
import { readJson, writeJson } from "./json.js";
import { reseal } from "./sealed-scan.js";

export const helper = join(PLUGIN_ROOT, "mcp", "helpers.mjs");
export const { validateTrackingSource } = (
  await import(pathToFileURL(helper).href)
).default as {
  validateTrackingSource(
    scanDir: string,
    options?: { findingId?: string; fingerprint?: string; pluginRoot?: string },
  ): Promise<Finding[]>;
};

export async function trackingFixture(root: string, count = 1) {
  const scanDir = await copyCompletedScan(root);
  const manifest = await readJson<ScanManifest>(
    join(scanDir, "scan-manifest.json"),
  );
  const findings = await readJson<FindingsDocument>(
    join(scanDir, "findings.json"),
  );
  const coverage = await readJson<CoverageDocument>(
    join(scanDir, "coverage.json"),
  );
  async function save(contents: string | Buffer = JSON.stringify(findings)) {
    await writeFile(join(scanDir, "findings.json"), contents);
    await writeJson(join(scanDir, "coverage.json"), coverage);
    await reseal(scanDir, manifest);
  }

  if (count !== 1) {
    const template = findings.findings[0]!;
    findings.findings = Array.from({ length: count }, (_, index) => {
      const finding = structuredClone(template);
      finding.identity.instance = `example-${count - index}`;
      setFindingIdentity(manifest.scan, finding);
      return finding;
    });
    await save();
  }
  return { root, scanDir, manifest, findings, coverage, save };
}
