import { afterEach, expect, spyOn, test } from "bun:test";
import { Hash } from "node:crypto";
import fs, {
  chmodSync,
  linkSync,
  mkdirSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { cp, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setImmediate } from "node:timers/promises";
import {
  digestScanFiles,
  loadContract,
  readScanFile,
} from "../src/contract.js";
import { ContractValidationError } from "../src/errors.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { observeFile, renameOpenPath } from "./support/observe-file.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "codex-security-directory-identity-",
);
afterEach(cleanup);

const emptyRead = "closes an empty scan file before yielding the event loop";
test(emptyRead, async () => {
  if (runTestInSubprocess(import.meta.path, emptyRead)) return;
  const scan = await temporaryDirectory();
  await writeFile(join(scan, "empty.txt"), "");
  let closedAtYield: Promise<boolean> | undefined;
  const file = observeFile("empty.txt", {
    opened() {
      closedAtYield = setImmediate().then(() => file.closed);
    },
  });
  try {
    await readScanFile(scan, "empty.txt", "empty.txt");
    expect(await closedAtYield).toBe(true);
  } finally {
    file.restore();
  }
});

const digestFailure =
  "hashes only the first receipt chunk and closes the artifact when the next read fails";
test(digestFailure, async () => {
  if (runTestInSubprocess(import.meta.path, digestFailure)) return;
  const scan = await temporaryDirectory();
  await writeFile(join(scan, "evidence.bin"), Buffer.alloc(128 * 1024));
  await writeFile(join(scan, "later.bin"), "later");
  using update = spyOn(Hash.prototype, "update");
  const error = new Error("Synthetic read failure");
  let reads = 0;
  const evidence = observeFile("evidence.bin", {
    reading() {
      if (++reads === 2) throw error;
      update.mockClear();
    },
  });
  try {
    await expect(
      digestScanFiles(scan, ["evidence.bin", "later.bin"], new Map()),
    ).rejects.toThrow(error.message);
    expect(update).toHaveBeenCalledTimes(1);
    expect(evidence.closed).toBe(true);
  } finally {
    evidence.restore();
  }
});

const restoredRoot =
  "keeps a read inside the original scan when another directory takes its place during leaf lookups";
test.skipIf(process.platform !== "darwin" && process.platform !== "linux")(
  restoredRoot,
  async () => {
    if (runTestInSubprocess(import.meta.path, restoredRoot)) return;
    const base = await temporaryDirectory();
    const scan = join(base, "scan");
    const replacement = join(base, "replacement");
    const moved = join(base, "moved");
    await mkdir(scan);
    await mkdir(replacement);
    await writeFile(join(scan, "report.md"), "original");
    await writeFile(join(replacement, "report.md"), "replacement");

    let attempted = false;
    const { lstatSync, openSync } = fs;
    const duringSwap =
      (lookup: typeof lstatSync | typeof openSync) =>
      (...args: unknown[]) => {
        const run = () => Reflect.apply(lookup, fs, args);
        if (!String(args[0]).endsWith("/report.md")) return run();
        attempted = true;
        renameSync(scan, moved);
        renameSync(replacement, scan);
        try {
          return run();
        } finally {
          renameSync(scan, replacement);
          renameSync(moved, scan);
        }
      };
    const stat = spyOn(fs, "lstatSync").mockImplementation(
      duringSwap(lstatSync),
    );
    const open = spyOn(fs, "openSync").mockImplementation(duringSwap(openSync));
    try {
      await readScanFile(scan, "report.md", "report").then(
        (bytes) => expect(bytes.toString()).toBe("original"),
        (error) => expect(error).toBeInstanceOf(ContractValidationError),
      );
      expect(attempted).toBe(true);
    } finally {
      stat.mockRestore();
      open.mockRestore();
    }
  },
);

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
