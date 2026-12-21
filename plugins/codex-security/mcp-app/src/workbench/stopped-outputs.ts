import { hash } from "node:crypto";
import {
  openScanReadRoot,
  type FileVersions,
  sameVersion,
  ScanOutputChanged,
} from "../scan-read-root";
import type { PreparedScanFinalization } from "../scan-finalization";
import { completionDocument, isUnpublishedParent } from "./completion-parent";
import {
  readCompletionArtifact,
  readCompletionFile,
} from "./completion-binding";
import { trustedRoot } from "./finding-artifacts";

const manifest = "scan-manifest.json";
const head = "checkpoint-head.json";
const materializedOutputs = [
  "findings.json",
  "coverage.json",
  manifest,
  "report.md",
  "threatmodel.md",
  "report.html",
  "exports/results.sarif",
];

// Stopped scans retain their selected checkpoints. Deadline drafts include
// the new head among the outputs to roll back against the prepared directory.
export async function publishStoppedOutputs(
  prepared: PreparedScanFinalization,
  verifyDraft: () => void,
  select: (versions?: FileVersions) => Promise<void>,
  publish: (
    root: ReturnType<typeof openScanReadRoot>,
    versions: FileVersions,
  ) => Promise<void>,
  deadlineOutputs?: string[],
) {
  const { scanDir, identity } = prepared;
  const versions: FileVersions = new Map();
  const saved = new Map<string, ReturnType<typeof readCompletionArtifact>>();
  const root = openScanReadRoot(scanDir, true, versions, prepared.inputDigests);
  try {
    if (!trustedRoot(scanDir, root, identity))
      throw new Error("Scan directory changed during preparation.");
    for (const name of deadlineOutputs ?? materializedOutputs) {
      const file = readCompletionArtifact(scanDir, name);
      saved.set(name, file);
      if (file && file.stat.nlink > 1n && !prepared.inputDigests.has(name))
        prepared.inputDigests.set(name, hash("sha256", file.data));
      versions.set(name, file?.stat);
    }
    verifyDraft();
    root.verifyOutputs();
    try {
      // Stopped selections survive a failed publication for an exact retry.
      await select(deadlineOutputs ? versions : undefined);
      root.verifyOutputs();
      await publish(root, versions);
    } catch (error) {
      if (!trustedRoot(scanDir, root)) throw error;
      function restore(name: string) {
        const file = saved.get(name);
        // Our writes install a different inode, even for identical bytes.
        // Unlinking a projection can update a sibling's ctime without replacing it.
        const current = versions.get(name);
        if (current?.ino === file?.stat.ino && current?.dev === file?.stat.dev)
          return;
        try {
          root.publishFile(name, file?.data ?? null, true, file?.modified);
        } catch (conflict) {
          if (!(conflict instanceof ScanOutputChanged)) throw conflict;
        }
      }
      // A reinstalled manifest can adopt any of the outputs and snapshots.
      restore(manifest);
      const current = readCompletionArtifact(scanDir, manifest);
      if (
        !sameVersion(versions.get(manifest), current?.stat) &&
        (!deadlineOutputs ||
          (current &&
            !isUnpublishedParent(completionDocument(current.data)?.scan)))
      )
        throw error;
      if (deadlineOutputs) restore(head);
      // Deadline selection can create new checkpoints. A stopped scan also
      // verifies read-only receipts, which must never be rollback targets.
      for (const name of deadlineOutputs ? versions.keys() : saved.keys()) {
        if (name === manifest || name === head) continue;
        if (name.startsWith("checkpoints/") && !saved.get(name)) {
          // A competing head can still reference either checkpoint.
          try {
            const data = readCompletionFile(scanDir, head);
            const selected = data && completionDocument(data);
            const leaf = name.slice("checkpoints/".length);
            if (
              selected === undefined ||
              selected?.checkpoint === leaf ||
              selected?.inputCheckpoint === leaf
            )
              continue;
          } catch {
            continue;
          }
        }
        restore(name);
      }
      throw error;
    }
  } finally {
    root.close();
  }
}
