import { restorePublicationIdentity } from "../deep-scan/artifact-validation";
import { hash } from "node:crypto";
import { basename, isAbsolute, relative, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";
import {
  type CanonicalDraft,
  type FrozenDraft,
  type FrozenDraftFile,
  buildFindings,
  closesCandidate,
  findingCandidateId,
  preserveFindingDetails,
  findingsWithinScope,
  recoverSavedDraft,
  recoverThreatModel,
} from "../artifact-scan-draft";
import { normalizeDeferred } from "../review-ids";
import { contractJsonDigest, parseContractJson } from "../contract-json";
import {
  hasRequiredFindingText,
  normalizedScanRelativePath,
  portableRelativePath,
} from "../contract-values";
import { surfaceDispositionSchema } from "../artifact-contracts";
import { receiptChecker } from "../coverage-publication";
import { isArray, isRecord } from "../record";
import type { CompletionBinding, FindingScope } from "../scan-finalization";
import { openScanReadRoot } from "../scan-read-root";
import { readCompletionArtifact } from "./completion-binding";
import {
  type ScanDocuments,
  checkpointFiles,
  sourceOrder,
  usesExternalCoverage,
} from "./completion-parent";
import { workerAttemptsPath, workerArchives } from "./worker-archives";
import { truncatedWorkerResult } from "./worker-checkpoint";
import type { CheckpointSelection } from "./frozen-parent";
import type { SavedWorker } from "./worker-observation";
import { archivedPath } from "./deep-manifest";
import { retainedFinding, reviewRows } from "./worker-retention";
import { malformedEvidence, selectReducer } from "./reducer-selection";
import { trustedRoot } from "./finding-artifacts";
import { recoverUnsealedFindings } from "./retained-findings";
import { stripScanText } from "./scan-text";
import { hasFindingLocations } from "../finding-scope";

type Fields = Record<string, unknown>;
type RecoveryOptions = Partial<CheckpointSelection> & {
  scanMode?: string;
  findingScope?: FindingScope;
  ignoreInvalidParent?: boolean;
  modelSource?: string;
};
const dispositions = new Set<unknown>(surfaceDispositionSchema.options);

function deferredIds(coverage: Fields) {
  const ids = new Set<unknown>();
  for (const rows of [coverage.deferred, coverage.resolvedDeferred])
    if (Array.isArray(rows))
      for (const row of rows) ids.add(row?.id).add(row?.candidateId);
  return ids;
}

export function deferScanStop(review: Fields, reason: string, reduced = false) {
  const deferred = Array.isArray(review.deferred) ? review.deferred : [];
  const ids = deferredIds(review);
  let id = reduced ? "scan-deadline" : "scan-stopped";
  if (reduced) {
    // A completed reduction can already have resolved the deadline marker.
    if (ids.has(id)) return;
  } else {
    if (
      deferred.some(
        (row) =>
          typeof row?.id === "string" &&
          /^scan-stopped(?:-[1-9]\d*)?$/u.test(row.id) &&
          isDeepStrictEqual(row, { id: row.id, reason }),
      )
    )
      return;
    for (let i = 1; ids.has(id); i++) id = `scan-stopped-${i}`;
  }
  review.deferred = [...deferred, { id, reason }];
}

export function addStoppedReview(
  review: Fields,
  outcome: string,
  message: unknown,
) {
  const reason = stripScanText(
    `Scan ${outcome}; saved findings and pending review were preserved. ${message ?? ""}`,
  );
  deferScanStop(review, reason);
}

export function discardedOwner(row: unknown) {
  if (!isRecord(row)) return;
  const id = isRecord(row.provenance) ? row.provenance.workerId : row.workerId;
  return typeof id === "string" ? id : undefined;
}

export function deferDiscardedFindings(
  coverage: Fields,
  discarded: string[],
  owners?: (string | undefined)[],
) {
  if (!discarded.length) return;
  const affected = new Set(owners);
  if (Array.isArray(coverage.surfaces))
    for (const row of coverage.surfaces) {
      const owner = discardedOwner(row);
      if (
        !owners ||
        (owner && affected.has(owner) && row.disposition === "reported")
      )
        row.disposition = "needs_follow_up";
    }
  const deferred = Array.isArray(coverage.deferred) ? coverage.deferred : [];
  const ids = deferredIds(coverage);
  let index = 1;
  for (const [i, reason] of discarded.entries()) {
    const workerId = owners?.[i];
    const prefix = (workerId ? workerId + "/" : "") + "discarded-finding-";
    while (ids.has(prefix + index)) index++;
    deferred.push({
      id: prefix + index++,
      ...(workerId ? { workerId } : {}),
      reason,
    });
  }
  coverage.deferred = deferred;
}

// Salvage individual rows independently. A missing receipt can never support
// a terminal disposition, even when other evidence on the same surface survives.
export function recoverUnsealedCoverage(
  coverage: Fields,
  dir: string,
  warnings: string[],
  discardedFindings: string[],
  status = "completed",
) {
  if (
    coverage.mode === "deep_repository" &&
    coverage.inventoryStrategy !== "repository"
  ) {
    coverage.inventoryStrategy = "repository";
    warnings.push("Recovered malformed Deep Scan inventory strategy.");
  }
  const root = openScanReadRoot(dir);
  try {
    const checkedReceipt = receiptChecker(root);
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
        continue;
      }
      for (const [index, row] of rows.entries()) {
        if (
          !isRecord(row) ||
          (status !== "completed" &&
            key === "explicitExclusions" &&
            !hasRequiredFindingText(row.pattern)) ||
          (key === "surfaces" &&
            (typeof row.id !== "string" || !row.id.trim() || ids.has(row.id)))
        ) {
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
          continue;
        }
        if (status !== "completed") {
          if (key === "surfaces" && !hasRequiredFindingText(row.label)) {
            row.label = row.id;
            row.disposition = "needs_follow_up";
            warnings.push(`Recovered ${label} ${index + 1} without a label.`);
          } else if (
            key !== "surfaces" &&
            !hasRequiredFindingText(row.reason)
          ) {
            row.reason = "The scan stopped without recording a reason.";
            warnings.push(`Recovered ${label} ${index + 1} without a reason.`);
          }
        }
        if (key === "surfaces") {
          ids.add(String(row.id));
          if (!dispositions.has(row.disposition)) {
            warnings.push(
              `Recovered coverage surface ${index + 1}: the review disposition could not be verified.`,
            );
            row.disposition = "needs_follow_up";
          }
          const refs: string[] = [];
          if (!isArray(row.receiptRefs)) {
            warnings.push(
              `Skipped malformed receipt references for coverage surface ${index + 1}: expected an array.`,
            );
            row.disposition = "needs_follow_up";
          } else
            for (const [j, ref] of row.receiptRefs.entries()) {
              try {
                refs.push(checkedReceipt(ref));
              } catch (error) {
                warnings.push(
                  `Skipped malformed coverage receipt ${index + 1}.${j + 1}: ${error instanceof Error ? error.message : String(error)}.`,
                );
                row.disposition = "needs_follow_up";
              }
            }
          row.receiptRefs = refs;
        }
        saved.push(row);
      }
      // Older files can record a pending review by reason alone. Apply the
      // draft writer's identity rules after unsafe rows have been removed.
      if (key === "deferred" && saved.some((row) => row.id === undefined))
        coverage.deferred = normalizeDeferred(saved);
    }
    deferDiscardedFindings(coverage, discardedFindings);
  } finally {
    root.close();
  }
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
  const files = new Map<string, FrozenDraftFile>();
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
    if (!isRecord(value) || contractJsonDigest(value) !== digest)
      throw new Error("Saved checkpoint changed after the scan stopped.");
    if (value.scanId !== undefined && value.scanId !== scanId)
      throw new Error("Saved checkpoint belongs to another scan.");
    if (path.startsWith("source-order/")) orders.push(value);
    else
      files.set(path, {
        // Only a worker checkpoint can attest to the exact bytes of a receipt claim.
        bytesDigest: path.includes("/checkpoints/")
          ? hash("sha256", file.data)
          : undefined,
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
  function draftFor(owner: string) {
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
  }
  return {
    draftFor,
    modelAt(source: string) {
      const draft = files.get(source)?.value;
      if (draft?.scanId !== scanId || !Array.isArray(draft.findings))
        throw new Error("Frozen stopped-scan model source is unavailable.");
      return draft.threatModel;
    },
  };
}

export function observeDrafts(
  dir: string,
  scanId: string,
  inputs: {
    path: string;
    reducer: boolean;
    proof?: string;
    unfinished?: boolean;
  }[],
  previous?: CheckpointSelection,
) {
  const files = checkpointFiles();
  const heads: Record<string, string | null> = {};
  const interruptedAttempts = new Map<string, string[]>();
  const canonicalFiles = new Map<string, { data: Buffer; modified: bigint }>();
  const root = openScanReadRoot(dir, true);
  try {
    if (!trustedRoot(dir, root))
      throw new Error("Scan directory and parents must have trusted owners.");
    const directories = new Map(inputs.map((input) => [input.path, input]));
    for (const input of inputs) {
      const owner = input.path;
      if (!owner) continue;
      const saved = workerArchives(owner, root);
      if (!saved) throw new Error("Invalid archived worker directory.");
      for (const archive of saved.archives)
        directories.set(archive.path, input);
    }
    for (const [location, input] of directories) {
      const { path: owner, reducer, proof, unfinished } = input;
      const prefix = location ? location + "/" : "";
      const checkpoints = root
        .readOptionalDirectory(prefix + "checkpoints")
        .filter(
          (item) =>
            item.isFile() && /^[a-f0-9]{64}\.json$/u.test(item.name.toString()),
        )
        .map((item) => item.name.toString())
        .sort();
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
          if (!reducer && name === "result.json") {
            if (
              (location !== owner || unfinished) &&
              !previous?.frozenSourceDigests[path] &&
              truncatedWorkerResult(file.data)
            ) {
              const attempts = interruptedAttempts.get(owner);
              if (attempts) attempts.push(location);
              else interruptedAttempts.set(owner, [location]);
              continue;
            }
            if (names.length && error instanceof SyntaxError) continue;
          }
          throw error;
        }
        if (
          !isRecord(value) ||
          (value.scanId !== undefined && value.scanId !== scanId)
        )
          throw new Error("Saved result belongs to a different scan.");
        if (!location && !checkpoint) {
          canonicalFiles.set(name, {
            data: file.data,
            modified: file.modified,
          });
          continue;
        }
        if (checkpoint) names.push(name.slice("checkpoints/".length));
        if (proof && location === owner) {
          if (name === "checkpoints/" + proof) committed = value;
          if (name === "result.json") published = value;
        }
        const digest = contractJsonDigest(value);
        // Earlier writers hashed compact JSON, pretty-printed bytes or the
        // original input. Bind parsed content and observation order separately.
        files.sources[path] = { digest, observedAtNs: String(file.modified) };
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
          (previous &&
            Object.keys(value).some(
              (key) =>
                key !== "checkpoint" &&
                (location !== "" || key !== "inputCheckpoint"),
            )) ||
          !validHead(value, (name) => names.includes(name))
        )
          throw new Error("Saved checkpoint head is invalid.");
        heads[location || "."] = files.recordHead(prefix, value, head.modified);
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
    return {
      ...files,
      heads,
      interruptedAttempts,
      canonicalFiles,
      identity: root.verify(),
    };
  } finally {
    root.close();
  }
}

// Bind replaceable parent files to an immutable checkpoint before the
// publisher replaces them. Keep the original head's time on reselection.
function recordParent(
  observed: ReturnType<typeof observeDrafts>,
  value: Fields,
) {
  const { canonicalFiles, heads } = observed;
  const manifest = canonicalFiles.get("scan-manifest.json")!;
  const body = parseContractJson(manifest.data);
  if (!isRecord(body) || !isRecord(body.scan))
    throw new Error("Invalid saved scan manifest.");
  const legacy = usesExternalCoverage(body.scan);
  let modified = (legacy ? canonicalFiles.get("coverage.json") : manifest)!
    .modified;
  if (heads["."])
    for (const key of ["scan-manifest.json", "findings.json"]) {
      const file = canonicalFiles.get(key);
      if (file && file.modified < modified) modified = file.modified;
    }
  const observedAtNs = String(modified);
  const canonical = observed.snapshot("checkpoints", value, observedAtNs);
  if (!heads["."])
    observed.recordHead("", { checkpoint: basename(canonical) }, modified);
  return { canonical, canonicalObservedAtNs: observedAtNs, head: heads["."] };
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

function retainParentReport(reports: Fields[], finding: Fields) {
  const original = provenance(finding).preservedIdentity;
  let superseded = false;
  for (const [i, existing] of reports.entries()) {
    if (!sameObservation(existing, finding)) continue;
    // Replacing the original takes priority over a reverse match.
    if (isRecord(original) && isDeepStrictEqual(existing.identity, original)) {
      reports[i] = finding;
      return;
    }
    const prior = provenance(existing).preservedIdentity;
    if (prior !== undefined && isDeepStrictEqual(prior, finding.identity)) {
      if (!isRecord(original)) return;
      superseded = true;
    }
  }
  if (!superseded) reports.push(finding);
}

// Publication can assign an ID to an unnamed draft or rename a collision.
// Only the owning worker can revise a report under its original ID.
function represents(parent: Fields, draft: Fields, workerIdentity?: unknown) {
  if (!sameObservation(parent, draft)) return false;
  if (draft.identity === undefined)
    return isDeepStrictEqual(parent.rootCause, draft.rootCause);
  return (
    isDeepStrictEqual(parent.identity, draft.identity) ||
    isDeepStrictEqual(workerIdentity, draft.identity)
  );
}

// A reduction can change a report's description. When it lists its
// sources, only the original worker observations establish coverage.
function incorporated(
  parent: Fields,
  workerId: string,
  report: Fields,
  strengthened: boolean,
) {
  const { sourceFindings, workerId: owner } = provenance(parent);
  const matches = (row: Fields) =>
    represents(row, report) &&
    row.summary === report.summary &&
    isDeepStrictEqual(row.severity, report.severity) &&
    isDeepStrictEqual(row.rootCause, report.rootCause);
  if (Array.isArray(sourceFindings))
    return sourceFindings.some(
      (source) =>
        isRecord(source) &&
        typeof source.id === "string" &&
        source.id.startsWith(workerId + ":") &&
        isRecord(source.finding) &&
        matches(source.finding),
    );
  if (owner !== undefined) return false;
  return strengthened && report.identity !== undefined
    ? represents(parent, report)
    : matches(parent);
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
      parent.some((row) =>
        incorporated(row, id, observation, !latest && reduced.has(row)),
      )
    )
      continue;
    const index = parent.findIndex(
      (row, i) =>
        !claimed.has(i) &&
        provenance(row).workerId === id &&
        !Array.isArray(provenance(row).sourceFindings) &&
        represents(row, observation, provenance(row).preservedIdentity),
    );
    if (index === -1) {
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
      const result = worker.resultManifestPath;
      if (result && archivedPath(dir, result) !== root + sep + "result.json")
        throw new Error("Invalid saved worker result path.");
      return {
        id: worker.id,
        reducer: worker.kind === "dedup",
        completedAt: worker.completedAt ?? "",
        path,
        root,
        attempt: worker.attempt,
        accepted: worker.status === "succeeded" && !!result,
        unfinished: worker.status !== "succeeded" && !result,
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
  const occupied = Map.groupBy(surfaces, (row) => row.id);
  // New spellings are reserved. Only original parent rows can match a replay.
  const reserved: Fields[] = [];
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
  for (const row of worker.surfaces as Fields[]) {
    const origin = provenance(row);
    const source = origin.sourceId ?? String(row.id).slice(id.length + 1);
    const saved = remaining.get(source)?.shift();
    if (saved) {
      if (isArray(saved.receiptRefs) && isArray(row.receiptRefs))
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
      continue;
    }
    const previous = occupied.get(row.id);
    if (previous) {
      if (previous.some((other) => isDeepStrictEqual(other, row))) continue;
      const original = row.id;
      for (let i = 2; occupied.has(row.id); i++) row.id = original + "-" + i;
      links.set(original, row.id);
    }
    occupied.set(row.id, reserved);
    surfaces.push(row);
  }
  delete worker.surfaces;
  worker.deferred = (worker.deferred as Fields[]).filter((task) => {
    if (!isArray(task.surfaceIds) || !task.surfaceIds.length) return true;
    if (task.surfaceIds.every((key) => settled.has(key))) return false;
    task.surfaceIds = task.surfaceIds.map((key) => links.get(key) ?? key);
    return true;
  });
}

export async function captureSavedResults(
  dir: string,
  scanId: string,
  binding: CompletionBinding,
  workers: SavedWorker[],
  warnings: string[],
  options: RecoveryOptions,
) {
  const { scope } = binding;
  const { includePaths, excludePaths } = scope;
  const {
    frozenSourceDigests,
    checkpointHeads = {},
    pendingSnapshots,
    scanMode,
    findingScope,
  } = options;
  const filePaths =
    findingScope && "filePaths" in findingScope
      ? findingScope.filePaths
      : undefined;
  const stopped =
    binding.status === "failed" ||
    binding.status === "canceled" ||
    binding.status === "interrupted";
  const stoppedDiff =
    scanMode === "diff" && stopped && findingScope && "has" in findingScope
      ? findingScope
      : undefined;
  // Check each stopped candidate before reconciliation can hide a malformed
  // or out-of-diff duplicate. Keep the raw selection for deterministic retries.
  const recoverParent = stoppedDiff || (stopped && scanMode === "standard");
  let discarded: string[] = [];
  async function recoverParentFindings(document: Fields) {
    const draft = { scanId, findings: document.findings };
    discarded = await recoverUnsealedFindings(
      { id: scanId, target: binding.target, scope },
      { draft },
      dir,
      warnings,
      { findingScope: stoppedDiff },
    );
    document.findings = draft.findings;
  }
  function prepareSavedDraft(draft: CanonicalDraft, pending: boolean) {
    if (pending && stopped && scanMode !== "diff") {
      const { findings } = draft;
      draft.findings = inScope(findings);
      const warning = "Skipped out-of-scope finding from a saved checkpoint.";
      if (
        draft.findings.length < findings.length &&
        !warnings.includes(warning)
      )
        warnings.push(warning);
    }
    // Don't let an unsupported rejection hide an earlier report. Keep the
    // original receipt references for diagnostics during finalization.
    const { surfaces } = draft.reviewState;
    if (
      !surfaces.some((row) => closesCandidate(row) && row.receiptRefs?.length)
    )
      return;
    const root = openScanReadRoot(dir);
    const reopened = new Set<string>();
    try {
      const checkedReceipt = receiptChecker(root);
      for (const row of surfaces)
        for (const ref of row.receiptRefs ?? [])
          try {
            checkedReceipt(ref);
          } catch {
            if (!closesCandidate(row)) continue;
            if (typeof row.candidateId === "string")
              reopened.add(row.candidateId);
            row.disposition = "needs_follow_up";
          }
      return reopened;
    } finally {
      root.close();
    }
  }
  // An excluded reduction must not absorb a discovery through sourceFindings.
  const inScope = <Row extends Fields>(rows: Row[]) => {
    if (includePaths.includes(".") && !excludePaths.length) return rows;
    if (!rows.every((row) => hasFindingLocations(row)))
      throw new Error("Invalid saved finding locations.");
    return findingsWithinScope(rows, { includePaths, filePaths, excludePaths });
  };
  const inputs = savedInputs(dir, workers, frozenSourceDigests);
  function readFrozen() {
    if (frozenSourceDigests)
      return frozenSelection(
        dir,
        scanId,
        frozenSourceDigests,
        checkpointHeads,
        pendingSnapshots,
      );
  }
  const frozen = readFrozen();
  const replay = frozen?.draftFor;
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
  let modelSource: string | undefined;
  function selectModel(value: unknown, source?: string, worker = false) {
    if (scan.threatModel) return;
    const label = source ?? "parent";
    const model = recoverThreatModel(value, label, warnings, worker);
    if (!model) return;
    scan.threatModel = model;
    modelSource = source;
  }
  // An interrupted publication can pin a model from a different source
  // than the latest findings. Use only the bytes verified during replay.
  let pinnedOwner: string | undefined;
  const pinnedSource = options.modelSource;
  if (frozen && pinnedSource) {
    const owner = inputs.find(({ path }) =>
      path
        ? pinnedSource.startsWith(path + "/") ||
          pinnedSource.startsWith(workerAttemptsPath(path) + "/")
        : pinnedSource.startsWith("checkpoints/"),
    );
    if (!owner)
      throw new Error("Frozen stopped-scan model source is unavailable.");
    // Older writers sometimes pinned a findings-only draft that inherited a
    // model. Allow replay to recover it from that owner's frozen observations.
    pinnedOwner = owner.path;
    const pinned = frozen.modelAt(pinnedSource);
    if (pinned !== undefined)
      selectModel(pinned, pinnedSource, !!owner.id && !owner.reducer);
  }
  const reduced = new Set<Fields>();
  for (const { id, path, root, attempt, accepted, reducer } of inputs) {
    const canSelectModel = pinnedOwner === undefined || pinnedOwner === path;
    if (reducer) {
      if (terminalParent) continue;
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
      // Only models salvaged from a discovery attempt have a recovered origin.
      if (canSelectModel) selectModel(result.threatModel, source);
      // The reduction already separated its own reports. Compare them only
      // with the parent draft, never with each other.
      const drafted = parent.slice();
      for (const row of inScope(result.findings.filter(isRecord))) {
        restorePublicationIdentity(row);
        const index = drafted.findIndex((draft) => represents(draft, row));
        if (index !== -1) {
          drafted.splice(index, 1);
          continue;
        }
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
    const interrupted = before.interruptedAttempts.get(path) ?? [];
    for (const path of interrupted)
      warnings.push(`Skipped incomplete worker result at ${path}/result.json.`);
    const checkDecisions = id
      ? stopped && scanMode === "deep"
      : scanMode === "standard" || scanMode === "diff";
    const recovered = await recoverSavedDraft(
      {
        root,
        prepareSavedDraft: checkDecisions ? prepareSavedDraft : undefined,
        repoRoot: dir,
        scanRoot: dir,
        scanId,
        mode: scanMode,
        status: binding.status,
        recoverParentFindings:
          !id && recoverParent ? recoverParentFindings : undefined,
        layout: id ? "worker" : "scan",
        skipWorkerResult: interrupted.includes(path),
        workerWarnings:
          id && stopped && scanMode === "deep" ? warnings : undefined,
        includePaths,
        filePaths,
        excludePaths,
      },
      warnings,
      replay?.(path),
      id && scanMode === "deep" && terminalParent && !partial
        ? { modifiedMs: parentTime, attempt }
        : undefined,
    );
    if (!recovered) continue;
    const { input } = recovered;
    if (!id) {
      if (!replay && recovered.canonical) {
        // A retry must validate the same rows and reproduce the same warnings.
        const canonical = recovered.canonical;
        if (recoverParent) {
          const raw = parseContractJson(
            before.canonicalFiles.get("findings.json")!.data,
          );
          if (!isRecord(raw)) throw new Error("Invalid saved findings.");
          parentContext = recordParent(before, {
            ...canonical,
            findings: raw.findings,
          });
        } else parentContext = recordParent(before, canonical);
      }
      coverageTime = recovered.modifiedMs;
      terminalParent = input.complete !== false;
      if (input.complete !== undefined) scan.complete = input.complete;
      if (input.scope) scan.scope = { ...input.scope, ...scope };
    }
    if (canSelectModel && input.threatModel)
      selectModel(
        input.threatModel,
        recovered.modelSource ?? parentContext?.canonical,
        !!id,
      );
    // Compare the published JSON representation, including -0 becoming 0.
    const rows = inScope(
      JSON.parse(JSON.stringify(input.findings)) as typeof input.findings,
    );
    const reports: Fields[] = [];
    for (const row of rows) {
      const finding = retainedFinding(row, id);
      if (id && "writeup" in row)
        warnings.push(
          `Skipped worker-local writeup from ${path} during parent publication.`,
        );
      if (id) reports.push(finding);
      else retainParentReport(reports, finding);
    }
    if (!id) {
      parent = reports;
      parentTime = recovered.modifiedMs;
    } else {
      if (!(partial && terminalParent && recovered.modifiedMs < parentTime))
        findings.push(
          ...combineReports(
            parent,
            reports,
            id,
            recovered.modifiedMs > parentTime,
            reduced,
          ),
        );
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
      if (isArray(review.surfaces))
        for (const surface of review.surfaces) {
          if (isRecord(surface) && isRecord(surface.provenance))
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
          if (!isArray(values)) continue;
          const rows = (coverage[key] ??= []) as unknown[];
          if (!values.length) continue;
          const rowId = (row: unknown) =>
            isRecord(row) && typeof row.id === "string" ? row.id : undefined;
          const byId = Map.groupBy(rows, rowId);
          for (const row of values) {
            const id = rowId(row);
            const matches = byId.get(id);
            if (matches?.some((saved) => isDeepStrictEqual(saved, row)))
              continue;
            if (matches) matches.push(row);
            else byId.set(id, [row]);
            rows.push(row);
          }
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
      if (!isArray(records)) continue;
      const out = (coverage[key] ??= []) as Fields[];
      for (const record of records) {
        const row: Fields =
          typeof record === "string"
            ? { question: record }
            : { ...(typeof record === "object" ? record : {}) };
        if (id) {
          // A resolved task carries its owner in the ID and accepts only id and reason.
          if (key !== "resolvedDeferred") row.workerId = id;
          if (row.id) row.id = id + "/" + row.id;
          if (key === "deferred" && Array.isArray(row.surfaceIds))
            row.surfaceIds = row.surfaceIds.map(
              (surfaceId) => id + "/" + surfaceId,
            );
        }
        if (key === "surfaces") {
          row.receiptRefs ??= [];
          if (isRecord(row.provenance)) delete row.provenance.scanReceiptRefs;
        }
        out.push(row);
      }
    }
  }
  if (pinnedOwner !== undefined && !scan.threatModel)
    throw new Error("Frozen stopped-scan model source is unavailable.");
  let orderBytes: Buffer | undefined;
  if (frozenSourceDigests) Object.assign(preservedSources, frozenSourceDigests);
  else {
    const order = sourceOrder(scanId, before.sources, parentContext);
    before.writes.set(order.name, order.bytes);
    Object.assign(preservedSources, order.preservedSources);
    orderBytes = order.bytes;
  }
  deferDiscardedFindings(coverage, discarded);
  const documents: ScanDocuments = [
    { scan },
    { findings: buildFindings([...parent, ...findings], scanMode) },
    coverage,
  ];
  return {
    documents,
    modelSource,
    order: orderBytes,
    async publishCheckpoint() {
      if (readFrozen()) {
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
        if (!trustedRoot(dir, root, before.identity))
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
