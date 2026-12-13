import { openScanReadRoot } from "../scan-read-root";
import type { PreparedScanFinalization } from "../scan-finalization";
import { readCompletionFile } from "./completion-binding";
import { trustedRoot } from "./finding-artifacts";

const materializedOutputs = [
  "findings.json",
  "coverage.json",
  "scan-manifest.json",
  "report.md",
  "threatmodel.md",
  "report.html",
  "exports/results.sarif",
];

// Stopped scans retain their selected checkpoints. Deadline drafts include
// the new head among the outputs to roll back against the prepared directory.
export async function publishStoppedOutputs(
  prepared: PreparedScanFinalization,
  select: () => Promise<void>,
  publish: (root: ReturnType<typeof openScanReadRoot>) => Promise<void>,
  outputs = materializedOutputs,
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
      await publish(root);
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
