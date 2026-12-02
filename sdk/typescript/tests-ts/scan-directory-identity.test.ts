import { afterEach, expect, test } from "bun:test";
import {
  chmodSync,
  linkSync,
  mkdirSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { cp, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { loadContract, readScanFile } from "../src/contract.js";
import { ContractValidationError } from "../src/errors.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { observeFile, renameOpenPath } from "./support/observe-file.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "codex-security-directory-identity-",
);
afterEach(cleanup);

test.each(["after opening the root", "between documents"] as const)(
  "keeps the scan bound to the same directory %s",
  async (when) => {
    const title = `keeps the scan bound to the same directory ${when}`;
    if (runTestInSubprocess(import.meta.path, title)) return;
    const root = await temporaryDirectory();
    const scan = join(root, "scan");
    const replacement = join(root, "replacement");
    await cp(join(PLUGIN_ROOT, "examples", "completed-scan"), scan, {
      recursive: true,
    });
    chmodSync(scan, 0o700);
    await cp(scan, replacement, { recursive: true });
    const manifestPath = join(replacement, "scan-manifest.json");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    const originalName = manifest.scan.target.displayName;
    manifest.scan.target.displayName = "replacement";
    await writeFile(manifestPath, JSON.stringify(manifest));

    let attempted = false;
    let blocked = false;
    const swap = () => {
      attempted = true;
      blocked = !renameOpenPath(scan, join(root, "original"));
      if (!blocked) renameSync(replacement, scan);
    };
    const opening =
      when === "after opening the root"
        ? observeFile("scan-manifest.json", { opening: swap })
        : observeFile("scan-manifest.json", { closed: swap });
    try {
      const result = await loadContract(scan, {
        pluginRoot: PLUGIN_ROOT,
      }).catch((error) => error);
      if (blocked)
        expect(result.manifest.scan.target.displayName).toBe(originalName);
      else expect(result).toBeInstanceOf(ContractValidationError);
      expect(attempted).toBe(true);
      expect(opening.closed).toBe(true);
    } finally {
      opening.restore();
    }
  },
);

const parentReplacement =
  "rejects a parent replaced while opening an artifact even when its leaf is retained";
test(parentReplacement, async () => {
  if (runTestInSubprocess(import.meta.path, parentReplacement)) return;
  const scan = await temporaryDirectory();
  const parent = join(scan, "artifacts");
  const replacement = join(scan, "replacement");
  const original = join(parent, "report.md");
  await mkdir(parent);
  await mkdir(replacement);
  await writeFile(original, "original");
  linkSync(original, join(replacement, "report.md"));
  let replaced = false;
  const opening = observeFile("report.md", {
    opened() {
      if (renameOpenPath(parent, join(scan, "moved"))) {
        renameSync(replacement, parent);
        replaced = true;
      }
    },
  });
  try {
    const result = await readScanFile(
      scan,
      "artifacts/report.md",
      "report",
    ).catch((error) => error);
    if (replaced) expect(result).toBeInstanceOf(ContractValidationError);
    else expect(result).toEqual(Buffer.from("original"));
    expect(opening.closed).toBe(true);
  } finally {
    opening.restore();
  }
});

const parentSwaps =
  process.platform === "win32"
    ? ["replacement"]
    : ["replacement", "retained leaf"];
test.each(parentSwaps)(
  "reads the held leaf across a parent rename: %s",
  async (kind) => {
    const title = `reads the held leaf across a parent rename: ${kind}`;
    if (runTestInSubprocess(import.meta.path, title)) return;
    const scan = await temporaryDirectory();
    const parent = join(scan, "artifacts");
    const moved = join(scan, "moved");
    const leaf = join(parent, "report.md");
    await mkdir(parent);
    await writeFile(leaf, "original");
    let attempted = false;
    let blocked = false;
    const replace = () => {
      mkdirSync(parent);
      if (kind === "retained leaf") renameSync(join(moved, "report.md"), leaf);
      else writeFileSync(leaf, "replacement");
    };
    const opening = observeFile("report.md", {
      reading() {
        if (attempted) return;
        attempted = true;
        blocked = !renameOpenPath(parent, moved);
        if (!blocked) replace();
      },
    });
    try {
      const bytes = await readScanFile(scan, "artifacts/report.md", "report");
      expect(bytes.toString()).toBe("original");
      expect(attempted).toBe(true);
      expect(opening.closed).toBe(true);
    } finally {
      opening.restore();
    }
    if (blocked) {
      renameSync(parent, moved);
      replace();
    }
    const current = await readScanFile(scan, "artifacts/report.md", "report");
    expect(current.toString()).toBe(
      kind === "retained leaf" ? "original" : "replacement",
    );
  },
);
