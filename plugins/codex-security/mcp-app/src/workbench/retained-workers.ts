import { hash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import {
  readCompletionFile,
  type CompletionScan,
  type workbenchCompletionBinding,
} from "./completion-binding";
import { captureParent, checkpointSnapshot } from "./completion-parent";
import { trustedRoot } from "./finding-artifacts";
import {
  retainedEvidence,
  publishedSelection,
  retainedTarget,
} from "./frozen-parent";
import {
  frozenSelection,
  observeDrafts,
  savedInputs,
} from "./retained-coverage";
import {
  observeWorkers,
  savedWorkers,
  type Observations,
  type SavedWorker,
} from "./worker-observation";
import { projectWorkers, type Draft } from "./worker-retention";

type Fields = Record<string, unknown>;
type Binding = ReturnType<typeof workbenchCompletionBinding>;

function workerOrder(scan: CompletionScan, sources: Observations["sources"]) {
  const {
    bytes: data,
    digest,
    name,
  } = checkpointSnapshot("source-order", { scanId: scan.id, sources });
  const preservedSources: Record<string, string> = Object.fromEntries(
    Object.entries(sources).map(([key, value]) => [key, value.digest]),
  );
  preservedSources[name] = digest;
  return { name, data, preservedSources };
}

// A worker-only publication cannot displace an unselected parent head.
function noParent(dir: string) {
  const root = openScanReadRoot(dir, true);
  try {
    if (!trustedRoot(dir, root)) return false;
    const head = root.openFile("checkpoint-head.json");
    if (head) {
      head.close();
      return false;
    }
    for (const path of ["checkpoint-heads", "checkpoints"]) {
      try {
        if (root.readDirectory(path).length) return false;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
    }
    root.verify();
    return true;
  } finally {
    root.close();
  }
}

// Immutable snapshots remain part of the seal even after another head is
// selected. Compare only current evidence with the live worker directories.
const headSnapshot = /(?:^|\/)checkpoint-heads\/[a-f0-9]{64}\.json$/u;

export function unchangedSelection(
  db: DatabaseSync,
  scan: CompletionScan,
  preserve = false,
) {
  try {
    const published = publishedSelection(scan);
    const retained = retainedEvidence(scan);
    if (!published || !retained || retained.replayingRecovery) return false;
    const { frozenSourceDigests: sources, checkpointHeads: heads } = retained;
    if (
      !isDeepStrictEqual(published.preservedSources, sources) ||
      !isDeepStrictEqual(published.preservedCheckpointHeads, heads)
    )
      return false;
    const dir = String(scan.scan_dir),
      id = String(scan.id);
    const frozen = frozenSelection(dir, id, sources, heads);
    if (preserve) return true;

    // Sealing a Deep aggregate fixes the chosen projection and input.
    // Older batches on disk are not new work to recover.
    if (scan.mode === "deep" && heads["."] && scan.finalized_review_json) {
      const review = JSON.parse(String(scan.finalized_review_json));
      const head = frozen("").head;
      if (
        head &&
        review.checkpoint === head.checkpoint &&
        review.inputCheckpoint === head.inputCheckpoint
      ) {
        const current = observeDrafts(dir, id, [{ path: "", reducer: false }]);
        return isDeepStrictEqual(current.heads, heads);
      }
    }
    const current = observeDrafts(
      dir,
      id,
      savedInputs(dir, savedWorkers(db, id)),
    );
    const activeHeads = new Set(Object.values(heads));
    const selected = Object.keys(sources).filter(
      (path) =>
        !path.startsWith("source-order/") &&
        (!headSnapshot.test(path) || activeHeads.has(path)),
    );
    return (
      Object.keys(current.sources).length === selected.length &&
      Object.entries(current.sources).every(
        ([path, value]) => sources[path] === value.digest,
      ) &&
      isDeepStrictEqual(current.heads, heads)
    );
  } catch {
    // A damaged live draft requires recovery. It must not block reads of
    // findings from a previously verified, sealed publication.
    return false;
  }
}

// Reconcile new and updated discovery workers in one pass using the
// immutable inputs and clocks of the original stopped publication.
export function extendWorkerSelection(
  scan: CompletionScan,
  workers: SavedWorker[],
  retained: NonNullable<ReturnType<typeof retainedEvidence>>,
) {
  const dir = String(scan.scan_dir),
    id = String(scan.id);
  const published = publishedSelection(scan);
  if (
    !published ||
    !isRecord(published.preservedSources) ||
    !noParent(dir) ||
    workers.some((row) => row.kind !== "setup" && row.kind !== "discovery")
  )
    return;
  const { frozenSourceDigests, checkpointHeads } = retained;
  if (retained.replayingRecovery) {
    if (
      Object.entries(published.preservedSources).some(
        ([path, digest]) => frozenSourceDigests[path] !== digest,
      )
    )
      return;
    return { frozenSourceDigests, checkpointHeads };
  }
  if (
    !isDeepStrictEqual(published.preservedSources, frozenSourceDigests) ||
    !isDeepStrictEqual(published.preservedCheckpointHeads, checkpointHeads)
  )
    return;
  const sources = { ...frozenSourceDigests };
  const pendingSnapshots = new Map<string, Buffer>();
  const inputs = savedInputs(dir, workers).filter(({ path }) => path);
  const observe = () => observeDrafts(dir, id, inputs, retained);
  const current = observe();
  if (
    Object.keys(checkpointHeads).some(
      (owner) => !Object.hasOwn(current.heads, owner),
    )
  )
    return;
  const { heads } = current;
  // Missing or rewritten published inputs cannot be replaced by new files.
  for (const [path, digest] of Object.entries(sources))
    if (
      !path.startsWith("source-order/") &&
      !headSnapshot.test(path) &&
      current.sources[path]?.digest !== digest
    )
      return;
  const added = Object.fromEntries(
    Object.entries(current.sources).filter(
      ([path]) => !Object.hasOwn(sources, path),
    ),
  );
  if (Object.keys(added).length) {
    const order = workerOrder(scan, added);
    Object.assign(sources, order.preservedSources);
    pendingSnapshots.set(order.name, order.data);
  } else if (isDeepStrictEqual(checkpointHeads, heads)) return;
  for (const [path, bytes] of current.writes)
    if (Object.hasOwn(added, path)) pendingSnapshots.set(path, bytes);
  return {
    frozenSourceDigests: sources,
    checkpointHeads: heads,
    pendingSnapshots,
    verify() {
      const after = observe();
      if (
        !noParent(dir) ||
        !isDeepStrictEqual(current.sources, after.sources) ||
        !isDeepStrictEqual(current.heads, after.heads)
      )
        throw new Error("Saved worker evidence changed during recovery.");
    },
  };
}

function freshDraft(binding: Binding): Draft {
  const { scope, coverageMode: mode } = binding;
  return [
    { scan: { target: retainedTarget(binding), scope } },
    { findings: [] },
    {
      mode,
      inventoryStrategy: mode === "scoped_path" ? "scoped_path" : "repository",
      ...scope,
      surfaces: [],
      explicitExclusions: [],
      deferred: [],
    },
  ];
}

/** Select saved discovery outputs without writing. The caller holds the completion lock. */
export function captureWorkers(
  db: DatabaseSync,
  scan: CompletionScan,
  binding: Binding,
  manifest?: Fields,
  { preserveReduction = false }: { preserveReduction?: boolean } = {},
) {
  const dir = String(scan.scan_dir);
  // Once a selection is frozen, only replay or explicit recovery may use it.
  if (scan.retained_source_digests_json !== null) return;
  const deadline = !("status" in binding);
  const observed = observeWorkers(db, scan, preserveReduction, deadline);
  if (
    !observed ||
    (!observed.drafts.length && !manifest) ||
    (preserveReduction && !manifest)
  )
    return;
  const { observations } = observed;
  const captured =
    manifest &&
    captureParent(
      scan,
      manifest,
      true,
      observations,
      preserveReduction,
      deadline && !preserveReduction && observed.drafts.length === 0,
    );
  if (manifest && !captured) return;
  if (captured && observed.drafts.length && !preserveReduction) {
    const [parent, result] = captured.documents;
    // A deadline before the first reduction may leave an empty coordinator
    // draft without a completion marker. It cannot supersede pending reviews.
    const emptyDeadline =
      !("status" in binding) &&
      Array.isArray(result.findings) &&
      !result.findings.length;
    if (
      !emptyDeadline &&
      (!isRecord(parent.scan) || parent.scan.complete !== false)
    )
      return;
  }
  const workerOnly = () =>
    noParent(dir) && !readCompletionFile(dir, "scan-manifest.json");
  if (!captured && !workerOnly()) return;
  // Keep the parent checkpoint and its embedded review state untouched
  // when adding worker evidence to the materialized documents.
  const documents: Draft = captured
    ? [
        captured.documents[0],
        structuredClone(captured.documents[1]),
        structuredClone(captured.documents[2]),
      ]
    : freshDraft(binding);
  const body = documents[0].scan as Fields;
  const model =
    body.threatModel === undefined
      ? observed.drafts.find((draft) => draft.model)?.model
      : undefined;
  if (model) body.threatModel = model.value;
  const files = new Map(observed.saved);
  let order = captured?.order;
  if (preserveReduction && !observed.drafts.length) {
    Object.assign(body, { preservedSources: {}, preservedCheckpointHeads: {} });
  } else if (!captured || preserveReduction) {
    const { data, name, preservedSources } = workerOrder(
      scan,
      observations.sources,
    );
    order = data;
    Object.assign(body, {
      preservedSources,
      preservedCheckpointHeads: observations.heads,
    });
    const existing = readCompletionFile(dir, name);
    if (existing && !existing.equals(data)) return;
    if (!existing) files.set(name, data);
  }
  const workerStart = Array.isArray(documents[1].findings)
    ? documents[1].findings.length
    : 0;
  if (
    !projectWorkers(
      scan,
      documents,
      structuredClone(observed.drafts),
      binding.scope.excludePaths as string[],
    )
  )
    return;
  const selected = body.preservedSources as Record<string, string>;
  const root = openScanReadRoot(dir, true);
  const identity = root.verify();
  root.close();
  function checkedRoot() {
    const root = openScanReadRoot(dir, true);
    try {
      const current = root.verify();
      if (
        current.ino !== identity.ino ||
        current.dev !== identity.dev ||
        !trustedRoot(dir, root)
      )
        throw new Error("Scan directory changed during preparation.");
      return root;
    } catch (error) {
      root.close();
      throw error;
    }
  }
  const created = new Map<string, string>();
  return {
    documents,
    order,
    pendingProgress: captured?.pendingProgress,
    modelSource: model?.source,
    workerStart,
    warnings: [...observed.warnings],
    async publishCheckpoint() {
      const root = checkedRoot();
      try {
        if (
          !isDeepStrictEqual(
            observed,
            observeWorkers(db, scan, preserveReduction, deadline),
          ) ||
          (!captured && !workerOnly())
        )
          throw new Error("Saved worker evidence changed during preparation.");
        if (captured && preserveReduction) captured.verify();
        else if (captured) {
          for (const [name, digest] of Object.entries(selected))
            if (
              !name.startsWith("artifacts/") &&
              !readCompletionFile(dir, name)
            )
              created.set(name, digest);
          await captured.publishCheckpoint();
        }
        for (const [name, bytes] of files) {
          if (readCompletionFile(dir, name))
            throw new Error(
              "Saved worker snapshot changed during preparation.",
            );
          root.publishFile(name, bytes, true);
          created.set(name, hash("sha256", bytes));
        }
        root.verify();
      } finally {
        root.close();
      }
    },
    rollbackCheckpoint() {
      const root = checkedRoot();
      try {
        for (const [name, digest] of created) {
          const data = readCompletionFile(dir, name);
          if (!data) continue;
          if (hash("sha256", data) !== digest)
            throw new Error("Saved worker snapshot changed during rollback.");
          root.publishFile(name, null);
        }
      } finally {
        root.close();
      }
    },
  };
}
