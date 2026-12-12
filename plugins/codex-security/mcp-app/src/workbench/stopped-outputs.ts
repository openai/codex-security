import { openScanReadRoot } from "../scan-read-root";
import type { PreparedScanFinalization } from "../scan-finalization";
import { readCompletionFile } from "./completion-binding";
import { trustedRoot } from "./finding-artifacts";

const outputs = [
  "findings.json",
  "coverage.json",
  "scan-manifest.json",
  "report.md",
  "threatmodel.md",
  "report.html",
  "exports/results.sarif",
];

// Checkpoints survive a failed publication. Only the materialized scan
// outputs are rolled back, against the same directory opened for preparation.
export async function publishStoppedOutputs(
  prepared: PreparedScanFinalization,
  select: () => Promise<void>,
  publish: () => Promise<void>,
) {
  const { scanDir, identity } = prepared;
  const root = openScanReadRoot(scanDir, true);
  try {
    const info = root.verify();
    if (
      !trustedRoot(scanDir, root) ||
      info.dev !== identity.dev ||
      info.ino !== identity.ino
    )
      throw new Error("Scan directory changed during preparation.");
    await select();
    root.verify();
    const saved = new Map<
      string,
      { bytes: Buffer | null; modified?: bigint }
    >();
    for (const name of outputs) {
      const bytes = readCompletionFile(scanDir, name);
      const file = root.openFile(name);
      if (!file) {
        if (bytes !== null)
          throw new Error("Scan output disappeared before publication.");
        saved.set(name, { bytes });
      } else {
        try {
          const stat = bytes !== null && (await file.matchContents(bytes));
          if (!stat || stat.ctimeNs !== file.stat().ctimeNs)
            throw new Error("Scan output changed before publication.");
          saved.set(name, { bytes, modified: stat.mtimeNs });
        } finally {
          file.close();
        }
      }
    }
    root.verify();
    try {
      await publish();
    } catch (error) {
      root.verify();
      for (const [name, { bytes, modified }] of saved) {
        const current = readCompletionFile(scanDir, name);
        if (
          current === null
            ? bytes === null
            : bytes !== null && current.equals(bytes)
        )
          continue;
        root.publishFile(name, bytes, true, modified);
      }
      throw error;
    }
  } finally {
    root.close();
  }
}
