import { hash } from "node:crypto";
import { isAbsolute, relative, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";
import {
  type FrozenDraft,
  buildFindings,
  findingCandidateId,
  preserveFindingDetails,
  findingsWithinScope,
  recoverSavedDraft,
  recoverThreatModel,
} from "../artifact-scan-draft";
import { contractJson, parseContractJson } from "../contract-json";
import {
  normalizedScanRelativePath,
  portableRelativePath,
} from "../contract-values";
import { coverageReceiptComponents } from "../coverage-publication";
import { isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import {
  readCompletionArtifact,
  type requestedFindingScope,
} from "./completion-binding";
import { checkpointSnapshot } from "./completion-parent";
import { workerAttemptsPath, workerArchives } from "./worker-archives";
import { archivedPath } from "./deep-manifest";
import type { SavedWorker } from "./worker-observation";
import {
  registeredFilePaths,
  retainedFinding,
  reviewRows,
} from "./worker-retention";
import { malformedEvidence, selectReducer } from "./reducer-selection";
import { trustedRoot } from "./finding-artifacts";

type Fields = Record<string, unknown>;
type RecoveryOptions = {
  scanMode?: string;
  findingScope?: ReturnType<typeof requestedFindingScope>;
  frozenSourceDigests?: Record<string, string>;
  checkpointHeads?: Record<string, string | null>;
  pendingSnapshots?: ReadonlyMap<string, Buffer>;
  selectedModelSource?: string[];
  ignoreInvalidParent?: boolean;
};
const dispositions = new Set([
  "reported",
  "no_issue_found",
  "rejected",
  "not_applicable",
  "needs_follow_up",
]);

// Salvage individual rows independently. A missing receipt can never support
// a terminal disposition, even when other evidence on the same surface survives.
export async function recoverUnsealedCoverage(
  coverage: Fields,
  dir: string,
  warnings: string[],
  discardedFindings: string[],
  workerDraft = false,
) {
  const discarded = new Set<string>();
  if (
    coverage.mode === "deep_repository" &&
    coverage.inventoryStrategy !== "repository"
  ) {
    coverage.inventoryStrategy = "repository";
    warnings.push("Recovered malformed Deep Scan inventory strategy.");
  }
  const root = openScanReadRoot(dir);
  try {
    const paths = new Map<string, string>();
    const ids = new Set<string>();
    for (const [key, label] of [
      ["surfaces", "coverage surface"],
      ["explicitExclusions", "coverage exclusion"],
      ["deferred", "deferred coverage item"],
    ]) {
      const rows = coverage[key];
      const saved: Fields[] = [];
      coverage[key] = saved;
      if (!Array.isArray(rows)) {
        warnings.push(`Skipped malformed ${label} records: expected an array.`);
        discarded.add(key);
        continue;
      }
      for (const [index, row] of rows.entries()) {
        if (
          !isRecord(row) ||
          (key === "surfaces" &&
            (typeof row.id !== "string" ||
              !row.id.trim() ||
              (!workerDraft && ids.has(row.id))))
        ) {
          discarded.add(key);
          warnings.push(`Skipped malformed ${label} ${index + 1}.`);
          continue;
        }
        if (
          key === "deferred" &&
          "paths" in row &&
          (!Array.isArray(row.paths) ||
            row.paths.some(
              (path) =>
                typeof path !== "string" ||
                normalizedScanRelativePath(path, true) === undefined,
            ))
        ) {
          warnings.push(
            `Skipped malformed deferred coverage item ${index + 1}: expected safe repository-relative paths.`,
          );
          discarded.add(key);
          continue;
        }
        if (key === "surfaces") {
          ids.add(String(row.id));
          if (!dispositions.has(String(row.disposition))) {
            warnings.push(
              `Recovered coverage surface ${index + 1}: the review disposition could not be verified.`,
            );
            row.disposition = "needs_follow_up";
            discarded.add(key);
          }
          const refs: string[] = [];
          if (!Array.isArray(row.receiptRefs)) {
            warnings.push(
              `Skipped malformed receipt references for coverage surface ${index + 1}: expected an array.`,
            );
            row.disposition = "needs_follow_up";
            discarded.add(key);
          } else
            for (const [j, ref] of row.receiptRefs.entries()) {
              try {
                if (typeof ref !== "string")
                  throw new Error("expected a string");
                const name = coverageReceiptComponents(ref).join("/");
                if (!name.startsWith("artifacts/"))
                  throw new Error("expected a file under artifacts/");
                const file = root.openFile(name);
                if (!file) throw new Error("missing scan artifact");
                file.close();
                const previous = paths.get(name.toLowerCase());
                if (previous && previous !== name)
                  throw new Error("duplicate artifact path");
                paths.set(name.toLowerCase(), name);
                refs.push(name);
              } catch (error) {
                warnings.push(
                  `Skipped malformed coverage receipt ${index + 1}.${j + 1}: ${error instanceof Error ? error.message : String(error)}.`,
                );
                row.disposition = "needs_follow_up";
                discarded.add(key);
              }
            }
          row.receiptRefs = refs;
          if (
            discardedFindings.length &&
            !(
              workerDraft &&
              row.candidateId &&
              (row.disposition === "rejected" ||
                row.disposition === "not_applicable")
            )
          )
            row.disposition = "needs_follow_up";
        }
        saved.push(row);
      }
    }
    for (const [index, reason] of discardedFindings.entries())
      (coverage.deferred as Fields[]).push({
        id: "discarded-finding-" + (index + 1),
        reason,
      });
  } finally {
    root.close();
  }
  return discarded;
}

// Match fs.Stats.mtimeMs for live drafts. Converting the entire nanosecond
// timestamp to Number first can turn equal worker and reducer clocks into
// distinct times and change which findings survive replay.
function observedMillis(ns: bigint) {
  return Number(ns / 1_000_000_000n) * 1000 + Number(ns % 1_000_000_000n) / 1e6;
}

function validHead(head: Fields, has: (name: string) => boolean) {
  const present = (name: unknown) => typeof name === "string" && has(name);
  return (
    present(head.checkpoint) &&
    (head.inputCheckpoint === undefined || present(head.inputCheckpoint))
  );
}

// Reconstruct a stopped publication from its selected inputs, even after
// a worker selects another head or the parent publishes a sealed manifest.
export function frozenSelection(
  dir: string,
  scanId: string,
  sources: Record<string, string>,
  heads: Record<string, string | null>,
  pendingSnapshots?: ReadonlyMap<string, Buffer>,
) {
  const files = new Map<string, { value: Fields; modifiedMs: number }>();
  const orders: Fields[] = [];
  for (const [path, digest] of Object.entries(sources)) {
    // A new immutable head or order record can be checked before publication.
    // Never use a pending copy to mask a changed file already on disk.
    const pending = pendingSnapshots?.get(path);
    const file =
      readCompletionArtifact(dir, path) ??
      (pending && { data: pending, modified: 0n });
    if (!file) throw new Error("Missing saved scan source: " + path);
    const value = parseContractJson(file.data);
    if (!isRecord(value) || hash("sha256", contractJson(value)) !== digest)
      throw new Error("Saved checkpoint changed after the scan stopped.");
    if (value.scanId !== undefined && value.scanId !== scanId)
      throw new Error("Saved checkpoint belongs to another scan.");
    if (path.startsWith("source-order/")) orders.push(value);
    else
      files.set(path, {
        value,
        modifiedMs: observedMillis(file.modified),
      });
  }
  let canonical: string | undefined;
  const times = new Map<string, string>();
  for (const order of orders) {
    if (!isRecord(order.sources) || order.scanId !== scanId)
      throw new Error("Invalid saved scan observation order.");
    for (const [key, entry] of Object.entries(order.sources)) {
      const file = files.get(key);
      if (
        !file ||
        !isRecord(entry) ||
        entry.digest !== sources[key] ||
        typeof entry.observedAtNs !== "string" ||
        !/^-?\d+$/u.test(entry.observedAtNs) ||
        (times.has(key) && times.get(key) !== entry.observedAtNs)
      )
        throw new Error(
          "Saved source order does not match its frozen sources.",
        );
      times.set(key, entry.observedAtNs);
      file.modifiedMs = observedMillis(BigInt(entry.observedAtNs));
    }
    const context = order.parentContext;
    if (isRecord(context)) {
      if (
        typeof context.canonical !== "string" ||
        !files.has(context.canonical) ||
        (canonical && canonical !== context.canonical)
      )
        throw new Error("Missing canonical stopped-scan checkpoint.");
      canonical = context.canonical;
    }
  }
  if (orders.length && times.size !== files.size)
    throw new Error("Saved source order is incomplete.");
  for (const [owner, name] of Object.entries(heads)) {
    if (name === null) continue;
    const prefix = owner === "." ? "" : owner + "/";
    const head = files.get(name);
    if (
      !head ||
      !name.startsWith(prefix + "checkpoint-heads/") ||
      !validHead(head.value, (key) => files.has(prefix + "checkpoints/" + key))
    )
      throw new Error("Saved checkpoint head is invalid.");
  }
  function read(owner: string): FrozenDraft {
    const prefix = owner ? owner + "/" : "";
    // A legacy source map may predate the explicit head column. A
    // single immutable reference is unambiguous in that worker directory.
    const references = [...files.keys()].filter((key) =>
      key.startsWith(prefix + "checkpoint-heads/"),
    );
    const ref = Object.hasOwn(heads, owner || ".")
      ? heads[owner || "."]
      : owner && references.length === 1
        ? references[0]
        : undefined;
    const head = ref ? files.get(ref) : undefined;
    const checkpoints: FrozenDraft["checkpoints"] = [];
    for (const [path, file] of files) {
      if (
        !path.startsWith(prefix + "checkpoints/") ||
        (path === canonical &&
          path !== prefix + "checkpoints/" + head?.value.checkpoint)
      )
        continue;
      checkpoints.push({
        ...file,
        name: path.slice((prefix + "checkpoints/").length),
      });
    }
    return {
      result: owner
        ? files.get(prefix + "result.json")
        : canonical
          ? files.get(canonical)
          : undefined,
      head: head
        ? {
            checkpoint: String(head.value.checkpoint),
            inputCheckpoint:
              typeof head.value.inputCheckpoint === "string"
                ? head.value.inputCheckpoint
                : undefined,
            modifiedMs: head.modifiedMs,
          }
        : undefined,
      checkpoints,
    };
  }
  return (owner: string) => {
    const draft = read(owner);
    if (owner) {
      draft.archives = new Map();
      const base = workerAttemptsPath(owner) + "/";
      for (const name of files.keys()) {
        if (!name.startsWith(base)) continue;
        const attempt = name.slice(base.length).split("/")[0];
        if (/^attempt-\d+$/u.test(attempt) && !draft.archives.has(attempt))
          draft.archives.set(attempt, read(base + attempt));
      }
    }
    return draft;
  };
}

export function observeDrafts(
  dir: string,
  scanId: string,
  inputs: { path: string; reducer: boolean; proof?: string }[],
  previous?: {
    frozenSourceDigests: Record<string, string>;
    checkpointHeads: Record<string, string | null>;
  },
) {
  const sources: Record<string, { digest: string; observedAtNs: string }> = {};
  const heads: Record<string, string | null> = {};
  const writes = new Map<string, Buffer>();
  const canonicalFiles = new Map<string, { data: Buffer; modified: bigint }>();
  function snapshot(folder: string, data: Fields) {
    const { name, digest, bytes } = checkpointSnapshot(folder, data);
    writes.set(name, bytes);
    return { name, digest };
  }
  const root = openScanReadRoot(dir, true);
  try {
    if (!trustedRoot(dir, root))
      throw new Error("Scan directory and parents must have trusted owners.");
    const directories = new Map(inputs.map((input) => [input.path, input]));
    for (const input of inputs) {
      const owner = input.path;
      if (!owner) continue;
      const saved = workerArchives(owner, root.readDirectory);
      if (!saved) throw new Error("Invalid archived worker directory.");
      for (const archive of saved.archives)
        directories.set(archive.path, input);
    }
    for (const [location, { path: owner, reducer, proof }] of directories) {
      const prefix = location ? location + "/" : "";
      let checkpoints: string[] = [];
      try {
        checkpoints = root
          .readDirectory(prefix + "checkpoints")
          .filter(
            (item) =>
              item.isFile() &&
              /^[a-f0-9]{64}\.json$/u.test(item.name.toString()),
          )
          .map((item) => item.name.toString())
          .sort();
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
      const names: string[] = [];
      let published, committed;
      for (const name of [
        ...checkpoints.map((n) => "checkpoints/" + n),
        ...(location
          ? ["result.json"]
          : ["scan-manifest.json", "findings.json", "coverage.json"]),
      ]) {
        const path = prefix + name;
        const checkpoint = name.startsWith("checkpoints/");
        const file = readCompletionArtifact(dir, path);
        if (!file) continue;
        let value;
        try {
          value = parseContractJson(file.data);
        } catch (error) {
          // Reducer heads and proofs below must resolve to a decoded checkpoint.
          if (
            reducer &&
            (checkpoint || location !== owner) &&
            !previous?.frozenSourceDigests[path] &&
            malformedEvidence(error)
          )
            continue;
          if (
            !reducer &&
            name === "result.json" &&
            names.length &&
            error instanceof SyntaxError
          )
            continue;
          throw error;
        }
        if (
          !isRecord(value) ||
          (value.scanId !== undefined && value.scanId !== scanId)
        )
          throw new Error("Saved result belongs to a different scan.");
        if (!location && !checkpoint) {
          canonicalFiles.set(name, file);
          continue;
        }
        if (checkpoint) names.push(name.slice("checkpoints/".length));
        if (proof && location === owner) {
          if (name === "checkpoints/" + proof) committed = value;
          if (name === "result.json") published = value;
        }
        const digest = hash("sha256", contractJson(value));
        // Earlier writers hashed compact JSON, pretty-printed bytes or the
        // original input. Bind parsed content and observation order separately.
        sources[path] = { digest, observedAtNs: String(file.modified) };
      }
      if (
        location === owner &&
        proof &&
        (!committed || !isDeepStrictEqual(committed, published))
      )
        throw new Error("Selected reducer checkpoint changed during recovery.");
      const head = readCompletionArtifact(dir, prefix + "checkpoint-head.json");
      if (
        previous &&
        !head &&
        (names.length > 1 || previous.checkpointHeads[location])
      )
        throw new Error("Saved worker checkpoint selection is ambiguous.");
      if (
        head &&
        (location ||
          names.length ||
          !readCompletionArtifact(dir, "scan-manifest.json"))
      ) {
        const value = parseContractJson(head.data);
        if (
          !isRecord(value) ||
          (previous && Object.keys(value).length !== 1) ||
          !validHead(value, (name) => names.includes(name))
        )
          throw new Error("Saved checkpoint head is invalid.");
        const observedAtNs = String(head.modified);
        const { name, digest } = snapshot(prefix + "checkpoint-heads", {
          checkpoint: value.checkpoint,
          inputCheckpoint: value.inputCheckpoint,
          observedAtNs,
        });
        heads[location || "."] = name;
        sources[name] = { digest, observedAtNs };
      }
      // A loose checkpoint must never displace a selected head. A new
      // worker can contribute a single unambiguous checkpoint without one.
      if (
        previous &&
        previous.checkpointHeads[location] === heads[location] &&
        (heads[location] ||
          previous.frozenSourceDigests[prefix + "result.json"]) &&
        names.some(
          (name) =>
            !previous.frozenSourceDigests[prefix + "checkpoints/" + name],
        )
      )
        throw new Error(
          "Saved worker checkpoint changed without a selected head.",
        );
    }
  } finally {
    root.close();
  }
  return { sources, heads, writes, snapshot, canonicalFiles };
}

// Bind replaceable parent files to an immutable checkpoint before the
// publisher replaces them. Keep the original head's time on reselection.
function recordParent(
  observed: ReturnType<typeof observeDrafts>,
  value: Fields,
) {
  const { canonicalFiles, sources, heads, snapshot } = observed;
  const manifest = canonicalFiles.get("scan-manifest.json")!;
  const body = parseContractJson(manifest.data);
  if (!isRecord(body) || !isRecord(body.scan))
    throw new Error("Invalid saved scan manifest.");
  const legacy =
    "coverageRef" in body.scan ||
    !("review" in body.scan || "reviewState" in body.scan);
  let modified = (legacy ? canonicalFiles.get("coverage.json") : manifest)!
    .modified;
  if (heads["."])
    for (const key of ["scan-manifest.json", "findings.json"]) {
      const file = canonicalFiles.get(key);
      if (file && file.modified < modified) modified = file.modified;
    }
  const observedAtNs = String(modified);
  const { name, digest } = snapshot("checkpoints", value);
  if (!sources[name]) sources[name] = { digest, observedAtNs };
  if (!heads["."]) {
    const ref = snapshot("checkpoint-heads", {
      checkpoint: digest + ".json",
      observedAtNs,
    });
    sources[ref.name] = { digest: ref.digest, observedAtNs };
  }
  return {
    canonical: name,
    canonicalObservedAtNs: observedAtNs,
    head: heads["."],
  };
}

function provenance(row: Fields) {
  return isRecord(row.provenance) ? row.provenance : {};
}
function sameObservation(left: Fields, right: Fields) {
  return (
    left.ruleId === right.ruleId &&
    left.title === right.title &&
    findingCandidateId(left) === findingCandidateId(right) &&
    isDeepStrictEqual(left.locations, right.locations)
  );
}

// Parent reports sometimes incorporate one worker observation in a larger
// finding. Only the explicitly recorded source can be suppressed. A shared
// candidate ID alone does not establish that two reports are the same.
function incorporated(parent: Fields, workerId: string, report: Fields) {
  const sources = provenance(parent).sourceFindings;
  if (!Array.isArray(sources)) return false;
  return sources.some(
    (source) =>
      isRecord(source) &&
      typeof source.id === "string" &&
      source.id.startsWith(workerId + ":") &&
      isRecord(source.finding) &&
      sameObservation(source.finding, report) &&
      source.finding.summary === report.summary &&
      isDeepStrictEqual(source.finding.severity, report.severity),
  );
}

function combineReports(
  parent: Fields[],
  worker: Fields[],
  id: string,
  latest: boolean,
  reduced: Set<Fields>,
) {
  const claimed = new Set<number>();
  const added: Fields[] = [];
  for (const observation of worker) {
    if (
      parent.some(
        (row) =>
          incorporated(row, id, observation) ||
          (provenance(row).workerId === undefined &&
            sameObservation(row, observation) &&
            ((row.summary === observation.summary &&
              isDeepStrictEqual(row.severity, observation.severity)) ||
              (!latest &&
                reduced.has(row) &&
                row.identity !== undefined &&
                !Array.isArray(provenance(row).sourceFindings) &&
                isDeepStrictEqual(row.identity, observation.identity)))),
      )
    )
      continue;
    const index = parent.findIndex(
      (row, i) =>
        !claimed.has(i) &&
        provenance(row).workerId === id &&
        sameObservation(row, observation),
    );
    if (index < 0) {
      added.push(observation);
      continue;
    }
    claimed.add(index);
    const match = parent[index];
    if (latest) {
      const revised = {
        ...observation,
        identity: match.identity ?? observation.identity,
      };
      const prior = provenance(match).preservedIdentity;
      if (prior !== undefined) provenance(revised).preservedIdentity ??= prior;
      preserveFindingDetails(revised, match);
      parent[index] = revised;
    } else preserveFindingDetails(match, observation);
  }
  return added;
}

export function savedInputs(
  dir: string,
  workers: SavedWorker[],
  frozen?: Record<string, string>,
) {
  const inputs = workers
    .filter((worker) => worker.kind === "discovery" || worker.kind === "dedup")
    .map((worker) => {
      const root = archivedPath(dir, worker.artifactDir);
      if (!isAbsolute(root)) throw new Error("Invalid saved worker directory.");
      const path = portableRelativePath(
        relative(dir, root).split(sep).join("/"),
        "Saved worker directory",
      );
      const attempt = worker.attempt;
      const result = worker.resultManifestPath;
      if (result && archivedPath(dir, result) !== root + sep + "result.json")
        throw new Error("Invalid saved worker result path.");
      return {
        id: worker.id,
        reducer: worker.kind === "dedup",
        completedAt: worker.completedAt ?? "",
        path,
        root,
        attempt,
        accepted: worker.status === "succeeded" && !!result,
      };
    });
  const reducer = selectReducer(
    dir,
    inputs.filter((input) => input.reducer),
    frozen,
  );
  return [
    {
      id: "",
      path: "",
      root: dir,
      attempt: 0,
      accepted: false,
      reducer: false,
    },
    ...(reducer ? [reducer] : []),
    ...inputs.filter((input) => !input.reducer),
  ];
}

// An interrupted aggregation may already have assigned parent IDs. Keep
// those links, but only a newer decision from the same attempt is final.
function reconcileSurfaces(
  parent: Fields,
  worker: Fields,
  id: string,
  attempt: number,
  newer: boolean,
) {
  const surfaces = parent.surfaces as Fields[];
  const occupied = new Set(surfaces.map((row) => row.id));
  const remaining = new Map<unknown, Fields[]>();
  for (const surface of surfaces) {
    const p = provenance(surface);
    if (p.workerId !== id || p.attempt !== attempt || !p.sourceId) continue;
    const rows = remaining.get(p.sourceId) ?? [];
    rows.push(surface);
    remaining.set(p.sourceId, rows);
  }
  const links = new Map<unknown, unknown>();
  const settled = new Set<unknown>();
  worker.surfaces = (worker.surfaces as Fields[]).filter((row) => {
    const origin = provenance(row);
    const source = origin.sourceId ?? String(row.id).slice(id.length + 1);
    const saved = remaining.get(source)?.shift();
    if (saved) {
      if (Array.isArray(saved.receiptRefs) && Array.isArray(row.receiptRefs))
        saved.receiptRefs = [
          ...new Set([...saved.receiptRefs, ...row.receiptRefs]),
        ];
      links.set(row.id, saved.id);
      if (
        newer &&
        saved.disposition === "rejected" &&
        provenance(saved).candidateId ===
          (origin.candidateId ?? row.candidateId)
      )
        settled.add(row.id);
      else if (row.disposition === "needs_follow_up")
        saved.disposition = row.disposition;
      return false;
    }
    if (
      occupied.has(row.id) &&
      !surfaces.some((other) => isDeepStrictEqual(other, row))
    ) {
      const original = row.id;
      for (let i = 2; occupied.has(row.id); i++) row.id = original + "-" + i;
      links.set(original, row.id);
    }
    occupied.add(row.id);
    return true;
  });
  worker.deferred = (worker.deferred as Fields[]).filter((task) => {
    if (!Array.isArray(task.surfaceIds) || !task.surfaceIds.length) return true;
    if (task.surfaceIds.every((key) => settled.has(key))) return false;
    task.surfaceIds = task.surfaceIds.map((key) => links.get(key) ?? key);
    return true;
  });
}

export async function captureSavedResults(
  dir: string,
  scanId: string,
  binding: Fields,
  workers: SavedWorker[],
  warnings: string[],
  options: RecoveryOptions,
) {
  const scope = isRecord(binding.scope) ? binding.scope : {};
  const includePaths = Array.isArray(scope.includePaths)
    ? scope.includePaths
    : ["."];
  const excludePaths = Array.isArray(scope.excludePaths)
    ? scope.excludePaths
    : [];
  const filePaths = registeredFilePaths(options.findingScope);
  // Scope every source before matching reports. An excluded reduction could
  // otherwise absorb an in-scope discovery through its sourceFindings.
  const inScope = (rows: Fields[]) =>
    findingsWithinScope(rows, includePaths, filePaths, excludePaths);
  const inputs = savedInputs(dir, workers, options.frozenSourceDigests);
  const {
    frozenSourceDigests,
    checkpointHeads = {},
    pendingSnapshots,
  } = options;
  const replay = frozenSourceDigests
    ? frozenSelection(
        dir,
        scanId,
        frozenSourceDigests,
        checkpointHeads,
        pendingSnapshots,
      )
    : undefined;
  const before = observeDrafts(dir, scanId, replay ? [] : inputs);
  if (replay) {
    Object.assign(before.heads, checkpointHeads);
    for (const [path, bytes] of pendingSnapshots ?? []) {
      if (frozenSourceDigests?.[path] !== hash("sha256", bytes))
        throw new Error("Unverified saved scan snapshot.");
      before.writes.set(path, bytes);
    }
  }
  const original = structuredClone(before.sources);
  let parentContext: ReturnType<typeof recordParent> | undefined;
  const preservedSources: Record<string, string> = {};
  const scan: Fields = {
    target: binding.target,
    scope,
    preservedSources,
    preservedCheckpointHeads: before.heads,
  };
  const saved = before.canonicalFiles.get("scan-manifest.json");
  if (saved) {
    const manifest = parseContractJson(saved.data);
    if (isRecord(manifest) && isRecord(manifest.scan)) {
      for (const key of ["target", "extensions", "name", "summary"])
        if (Object.hasOwn(manifest.scan, key)) scan[key] = manifest.scan[key];
    }
  }
  const coverage: Fields = {
    mode: binding.coverageMode,
    inventoryStrategy:
      binding.coverageMode === "scoped_path" ? "scoped_path" : "repository",
    ...scope,
    surfaces: [],
    explicitExclusions: [],
    deferred: [],
    openQuestions: [],
  };
  const findings: Fields[] = [];
  let parent: Fields[] = [];
  let parentTime = 0;
  let terminalParent = false;
  let coverageTime = 0;
  const reduced = new Set<Fields>();
  for (const { id, path, root, attempt, accepted, reducer } of inputs) {
    if (reducer) {
      if (!accepted || terminalParent) continue;
      const source = path + "/result.json";
      const saved = replay?.(path).result;
      const bytes = replay ? undefined : readCompletionArtifact(dir, source);
      if (!saved && !bytes) continue;
      const result: unknown = saved?.value ?? parseContractJson(bytes!.data);
      if (
        !isRecord(result) ||
        result.scanId !== scanId ||
        !Array.isArray(result.findings)
      )
        throw new Error("Invalid saved reduction.");
      if (!scan.threatModel) {
        // Reducers publish the aggregate model. Only models salvaged from
        // an individual discovery attempt receive a recovered origin.
        const model = recoverThreatModel(
          result.threatModel,
          source,
          warnings,
          false,
        );
        if (model) {
          scan.threatModel = model;
          options.selectedModelSource?.push(source);
        }
      }
      for (const row of inScope(result.findings.filter(isRecord)))
        if (!parent.some((current) => sameObservation(current, row))) {
          delete provenance(row).deepScanRepairGroups;
          reduced.add(row);
          parent.push(row);
        }
      parentTime = Math.max(
        parentTime,
        saved?.modifiedMs ?? observedMillis(bytes!.modified),
      );
      continue;
    }
    if (!id && options.ignoreInvalidParent && !replay) continue;
    const partial = (coverage.reviews as Fields[] | undefined)?.some(
      (row) =>
        row.workerId === id &&
        row.attempt === attempt &&
        row.completeness === "partial",
    );
    const recovered = await recoverSavedDraft(
      {
        root,
        repoRoot: dir,
        scanRoot: dir,
        scanId,
        mode: options.scanMode,
        layout: id ? "worker" : "scan",
        includePaths,
        filePaths,
        excludePaths,
      },
      warnings,
      replay?.(path),
      id && options.scanMode === "deep" && terminalParent && !partial
        ? { modifiedMs: parentTime, attempt }
        : undefined,
    );
    if (!recovered) continue;
    const { input } = recovered;
    if (!id) {
      if (!replay && recovered.canonical)
        parentContext = recordParent(before, recovered.canonical);
      coverageTime = recovered.modifiedMs;
      terminalParent = input.complete !== false;
      if (input.complete !== undefined) scan.complete = input.complete;
      if (input.scope) scan.scope = { ...input.scope, ...scope };
    }
    if (input.threatModel && !scan.threatModel) {
      const source = recovered.source ?? parentContext?.canonical;
      const model = recoverThreatModel(
        input.threatModel,
        source ?? "parent",
        warnings,
        !!id,
      );
      if (model) {
        scan.threatModel = model;
        if (source) options.selectedModelSource?.push(source);
      }
    }
    // Match the published JSON representation (including -0 becoming 0)
    // before comparing observations with an existing parent report.
    const rows = inScope(JSON.parse(JSON.stringify(input.findings)));
    const reports: Fields[] = [];
    for (const row of rows) {
      const finding = retainedFinding(row, id);
      if (id && "writeup" in row)
        warnings.push(
          `Skipped worker-local writeup from ${path} during parent publication.`,
        );
      if (!id) {
        const original = provenance(finding).preservedIdentity;
        if (isRecord(original)) {
          const index = reports.findIndex(
            (existing) =>
              sameObservation(existing, finding) &&
              isDeepStrictEqual(existing.identity, original),
          );
          if (index !== -1) {
            reports[index] = finding;
            continue;
          }
        }
        if (
          finding.identity !== undefined &&
          reports.some(
            (existing) =>
              sameObservation(existing, finding) &&
              isDeepStrictEqual(
                provenance(existing).preservedIdentity,
                finding.identity,
              ),
          )
        )
          continue;
      }
      reports.push(finding);
    }
    if (id && !(partial && terminalParent && recovered.modifiedMs < parentTime))
      findings.push(
        ...combineReports(
          parent,
          reports,
          id,
          recovered.modifiedMs > parentTime,
          reduced,
        ),
      );
    else if (!id) {
      parent = reports;
      parentTime = recovered.modifiedMs;
    }
    if (id) {
      // A recorded success alone cannot promote a missing, partial or stale
      // result. Only the selected observation can own an accepted review.
      const digest = (name: string) =>
        frozenSourceDigests?.[name] ?? before.sources[name]?.digest;
      const result = digest(path + "/result.json");
      const acceptedReview =
        accepted &&
        input.complete !== false &&
        !!result &&
        !!recovered.source &&
        result === digest(recovered.source);
      const review = structuredClone(input.reviewState) as Fields;
      if (Array.isArray(review.surfaces))
        for (const surface of review.surfaces) {
          if (isRecord(surface.provenance))
            delete surface.provenance.scanReceiptRefs;
        }
      const projected: Fields = {};
      if (
        reviewRows(
          {
            workerId: id,
            attempt,
            accepted: acceptedReview,
            review,
            findings: reports,
          },
          projected,
        )
      ) {
        if (partial) delete projected.reviews;
        reconcileSurfaces(
          coverage,
          projected,
          id,
          attempt,
          coverageTime > recovered.modifiedMs,
        );
        for (const [key, values] of Object.entries(projected)) {
          if (!Array.isArray(values)) continue;
          const rows = (coverage[key] ??= []) as Fields[];
          for (const row of values)
            if (!rows.some((saved) => isDeepStrictEqual(saved, row)))
              rows.push(row);
        }
        continue;
      }
    }
    for (const key of [
      "surfaces",
      "deferred",
      "explicitExclusions",
      "openQuestions",
      "resolvedDeferred",
      "reviews",
    ]) {
      const records = (input.reviewState as Fields)[key];
      if (!Array.isArray(records)) continue;
      const out = (coverage[key] ??= []) as Fields[];
      for (const record of records) {
        const row: Fields =
          typeof record === "string" ? { question: record } : { ...record };
        if (id) {
          row.workerId = id;
          if (row.id) row.id = id + "/" + row.id;
        }
        if (key === "surfaces") {
          row.receiptRefs ??= [];
          if (isRecord(row.provenance)) delete row.provenance.scanReceiptRefs;
        }
        out.push(row);
      }
    }
  }
  let orderBytes: Buffer | undefined;
  if (frozenSourceDigests) Object.assign(preservedSources, frozenSourceDigests);
  else {
    const order = before.snapshot("source-order", {
      scanId,
      sources: before.sources,
      parentContext,
    });
    for (const [name, entry] of Object.entries(before.sources))
      preservedSources[name] = entry.digest;
    orderBytes = before.writes.get(order.name);
    preservedSources[order.name] = order.digest;
  }
  const documents: [Fields, Fields, Fields] = [
    { scan },
    { findings: buildFindings([...parent, ...findings], options.scanMode) },
    coverage,
  ];
  return {
    documents,
    order: orderBytes,
    async publishCheckpoint() {
      if (frozenSourceDigests) {
        frozenSelection(
          dir,
          scanId,
          frozenSourceDigests,
          checkpointHeads,
          pendingSnapshots,
        );
        if (!before.writes.size) return;
      } else {
        const after = observeDrafts(dir, scanId, inputs);
        if (
          !isDeepStrictEqual(original, after.sources) ||
          !isDeepStrictEqual(before.heads, after.heads) ||
          !isDeepStrictEqual(before.canonicalFiles, after.canonicalFiles)
        )
          throw new Error("Saved scan evidence changed during recovery.");
      }
      const root = openScanReadRoot(dir, true);
      try {
        if (!trustedRoot(dir, root))
          throw new Error("Untrusted scan directory during publication.");
        for (const [name, bytes] of before.writes) {
          const existing = readCompletionArtifact(dir, name);
          if (existing && !existing.data.equals(bytes))
            throw new Error(
              "Saved source snapshot failed digest verification.",
            );
          if (!existing)
            root.publishFile(
              name,
              bytes,
              true,
              name === parentContext?.canonical
                ? BigInt(parentContext.canonicalObservedAtNs)
                : undefined,
            );
        }
      } finally {
        root.close();
      }
    },
  };
}
