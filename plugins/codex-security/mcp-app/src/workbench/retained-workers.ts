import { hash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { contractJson } from "../contract-json";
import { isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import {
  readCompletionFile,
  type CompletionScan,
  type workbenchCompletionBinding,
} from "./completion-binding";
import { captureParent, completionDocument } from "./completion-parent";
import { trustedRoot } from "./finding-artifacts";
import {
  frozenParent,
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
  type WorkerDraft,
} from "./worker-observation";
import { projectWorkers, type Draft } from "./worker-retention";

type Fields = Record<string, unknown>;
type Binding = ReturnType<typeof workbenchCompletionBinding>;

function workerOrder(scan: CompletionScan, { sources, heads }: Observations) {
  const data = Buffer.from(contractJson({ scanId: scan.id, sources }));
  const digest = hash("sha256", data),
    name = "source-order/" + digest + ".json";
  const preservedSources: Record<string, string> = Object.fromEntries(
    Object.entries(sources).map(([key, value]) => [key, value.digest]),
  );
  preservedSources[name] = digest;
  return { name, data, preservedSources, preservedCheckpointHeads: heads };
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

// Each recovery can add a new immutable ordering record. Every earlier
// observation, including its clock, must still belong to the selection.
function verifyWorkerSelection(
  scan: CompletionScan,
  current: Observations,
  model?: WorkerDraft["model"],
  body = publishedSelection(scan),
) {
  const dir = String(scan.scan_dir);
  if (!body || !noParent(dir)) return;
  const state = JSON.parse(String(scan.retained_source_digests_json));
  const selected = isRecord(state?.sources) ? state.sources : state;
  const heads = JSON.parse(String(scan.retained_checkpoint_heads_json));
  if (
    !isRecord(selected) ||
    !isRecord(heads) ||
    !isDeepStrictEqual(body.preservedSources, selected) ||
    !isDeepStrictEqual(body.preservedCheckpointHeads, heads)
  )
    return;
  if (model && Object.hasOwn(selected, model.source)) {
    if (
      !isDeepStrictEqual(state, {
        sources: selected,
        threatModelSource: model.source,
      }) ||
      !isDeepStrictEqual(body.threatModel, model.value)
    )
      return;
  } else if ("threatModel" in body || state !== selected) return;
  const known = Object.fromEntries(
    Object.entries(current.sources).filter(([name]) =>
      Object.hasOwn(selected, name),
    ),
  );
  const previousHeads = Object.fromEntries(
    Object.entries(current.heads).filter(([, name]) =>
      Object.hasOwn(known, name),
    ),
  );
  if (!Object.keys(known).length || !isDeepStrictEqual(heads, previousHeads))
    return;
  const previous = workerOrder(scan, { sources: known, heads: previousHeads });
  const orders: Record<string, string> = {};
  for (const [path, digest] of Object.entries(selected)) {
    if (Object.hasOwn(known, path)) {
      if (known[path].digest !== digest) return;
      continue;
    }
    if (
      typeof digest !== "string" ||
      !/^[0-9a-f]{64}$/u.test(digest) ||
      path !== "source-order/" + digest + ".json"
    )
      return;
    const data = readCompletionFile(dir, path);
    if (!data || hash("sha256", data) !== digest) return;
    const record = completionDocument(data);
    if (
      !isRecord(record?.sources) ||
      record.scanId !== scan.id ||
      Object.keys(record).length !== 2 ||
      !Object.entries(record.sources).every(
        ([name, value]) =>
          Object.hasOwn(known, name) && isDeepStrictEqual(known[name], value),
      )
    )
      return;
    orders[path] = digest;
  }
  if (!Object.hasOwn(orders, previous.name)) return;
  return { known, orders };
}

// A published result is current only while the selected inputs and their
// heads still match. Complex parent histories and reducers need the full
// source comparison even if there are no live discovery workers.
export function unchangedSelection(db: DatabaseSync, scan: CompletionScan) {
  const body = publishedSelection(scan);
  if (!body || !isRecord(body.preservedSources)) return false;
  const workers = savedWorkers(db, String(scan.id));
  if (!workers.length && frozenParent(scan, body)) return true;
  const observed = workers.length ? observeWorkers(db, scan) : undefined;
  if (observed && !observed.saved.size) {
    const model = observed.drafts.find((draft) => draft.model)?.model;
    if (
      Object.keys(body.preservedSources).some((name) =>
        name.startsWith("checkpoints/"),
      )
    ) {
      if (frozenParent(scan, body, observed.observations, model)) return true;
    } else {
      const previous = verifyWorkerSelection(
        scan,
        observed.observations,
        model,
        body,
      );
      if (isDeepStrictEqual(previous?.known, observed.observations.sources))
        return true;
    }
  }
  try {
    const dir = String(scan.scan_dir);
    const id = String(scan.id);
    const state = JSON.parse(String(scan.retained_source_digests_json));
    const sources = state.sources ?? state;
    const heads = JSON.parse(String(scan.retained_checkpoint_heads_json));
    if (
      !isDeepStrictEqual(body.preservedSources, sources) ||
      !isDeepStrictEqual(body.preservedCheckpointHeads, heads)
    )
      return false;
    frozenSelection(dir, id, sources, heads);
    const locations = savedInputs(dir, workers).map(({ path }) => path);
    const current = observeDrafts(dir, id, locations);
    const selected = Object.keys(sources).filter(
      (path) => !path.startsWith("source-order/"),
    );
    return (
      Object.keys(current.sources).length === selected.length &&
      Object.entries(current.sources).every(
        ([path, value]) => sources[path] === value.digest,
      ) &&
      isDeepStrictEqual(current.heads, heads)
    );
  } catch {
    return false;
  }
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
  {
    preserveReduction = false,
    recovering = false,
  }: { preserveReduction?: boolean; recovering?: boolean } = {},
) {
  const dir = String(scan.scan_dir);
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
    noParent(dir) &&
    (recovering || !readCompletionFile(dir, "scan-manifest.json"));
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
  if (preserveReduction && !observed.drafts.length) {
    Object.assign(body, { preservedSources: {}, preservedCheckpointHeads: {} });
  } else if (!captured || preserveReduction) {
    const { data, name, ...selection } = workerOrder(scan, observations);
    Object.assign(body, selection);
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
  if (recovering) {
    const previous = verifyWorkerSelection(scan, observations, model);
    if (!previous || captured) return;
    const owner = (name: string) =>
      name.replace(
        /\/(?:result\.json|(?:checkpoints|checkpoint-heads)\/[^/]+)$/u,
        "",
      );
    const known = new Set(Object.keys(previous.known).map(owner));
    if (
      Object.keys(observations.sources).some(
        (name) =>
          known.has(owner(name)) &&
          (!Object.hasOwn(previous.known, name) || files.has(name)),
      )
    )
      return;
    Object.assign(selected, previous.orders);
  } else if (
    scan.retained_source_digests_json !== null &&
    (captured ||
      files.size ||
      !isDeepStrictEqual(
        model
          ? { sources: selected, threatModelSource: model.source }
          : selected,
        JSON.parse(String(scan.retained_source_digests_json)),
      ) ||
      !isDeepStrictEqual(
        body.preservedCheckpointHeads,
        JSON.parse(String(scan.retained_checkpoint_heads_json)),
      ))
  )
    return;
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
          (!captured && !workerOnly()) ||
          (recovering && !verifyWorkerSelection(scan, observations, model))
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
