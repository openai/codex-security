import { hash } from "node:crypto";
import { basename } from "node:path";
import { isDeepStrictEqual } from "node:util";
import {
  recoverThreatModel,
  scanDraftCheckpointName,
  workerReceiptClaim,
} from "../artifact-scan-draft";
import { contractJson } from "../contract-json";
import { isRecord } from "../record";
import { openScanReadRoot } from "../scan-read-root";
import {
  readCompletionArtifact,
  type CompletionScan,
  readCompletionFile,
} from "./completion-binding";
import { checkpointSnapshot, completionDocument } from "./completion-parent";
import { scanContract } from "./scan-contract";
import { deadlineHistory } from "./deep-worker-history";
import { getWorkerOutputs } from "./worker-archives";
import type { Observations } from "./worker-observation";

type Fields = Record<string, unknown>;
type Root = ReturnType<typeof openScanReadRoot>;

// The draft writer checkpoints intermediate progress as well as the final
// union. Collapse a history only when every observation survives unchanged.
function included(previous: Fields, current: Fields) {
  if (isDeepStrictEqual(previous, current)) return true;
  if (previous.complete !== false) return false;
  const contains = (a: unknown, b: unknown) => {
    if (!Array.isArray(a) || !Array.isArray(b)) return false;
    return (
      a.length <= b.length &&
      a.every((item, index) => isDeepStrictEqual(item, b[index]))
    );
  };
  if (
    !contains(previous.findings, current.findings) ||
    !isRecord(previous.reviewState) ||
    !isRecord(current.reviewState)
  )
    return false;
  for (const [key, value] of Object.entries(previous.reviewState)) {
    if (key === "completeness") continue;
    const selected = current.reviewState[key];
    if (
      Array.isArray(value)
        ? !contains(value, selected ?? [])
        : !isDeepStrictEqual(value, selected)
    )
      return false;
  }
  return Object.entries(previous).every(
    ([key, value]) =>
      ["complete", "reviewState", "findings"].includes(key) ||
      isDeepStrictEqual(value, current[key]),
  );
}

// An interrupted first write can end inside a JSON token or UTF-8 character.
// Streaming decode still rejects invalid bytes anywhere before the cut.
export function truncatedWorkerResult(bytes: Buffer) {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text: string;
  try {
    text = decoder.decode(bytes, { stream: true });
  } catch {
    return false;
  }
  try {
    decoder.decode();
  } catch {
    // A partial multibyte character is valid only inside a JSON string.
    // Keep its position so the parser rejects it outside a string.
    text += "\uFFFD";
  }
  if (/^[ \t\r\n]*$/u.test(text)) return true;
  if (!text.trimStart().startsWith("{")) return false;
  try {
    JSON.parse(text);
  } catch (error) {
    // Node reports some incomplete tokens with the position of the EOF.
    return (
      error instanceof SyntaxError &&
      (error.message === "Unexpected end of JSON input" ||
        error.message.includes(`in JSON at position ${text.length} (`))
    );
  }
  return false;
}

function read(
  dir: string,
  path: string,
  skip?: (error: unknown, data: Buffer) => boolean,
) {
  const file = readCompletionArtifact(dir, path);
  if (!file) return;
  let value;
  try {
    value = completionDocument(file.data);
  } catch (error) {
    if (skip?.(error, file.data)) return;
    throw error;
  }
  if (!value) throw new Error("Unsupported worker evidence.");
  return {
    path,
    data: file.data,
    value,
    observedAtNs: String(file.modified),
    digest: hash("sha256", contractJson(value)),
  };
}

const checkpointName = /^[0-9a-f]{64}\.json$/u;

// The writer names compact JSON. Older checkpoints used the original bytes.
function matchesCheckpoint(
  name: string,
  saved: { value: Fields; data: Buffer },
) {
  return (
    scanDraftCheckpointName(saved.value) === name ||
    hash("sha256", saved.data) + ".json" === name
  );
}

function checkpointFiles(root: Root, path: string) {
  // The atomic writer can leave an unpromoted .<uuid>.tmp on interruption.
  return root
    .readOptionalDirectory(path + "/checkpoints")
    .map((item) => item.name.toString())
    .filter((name) => !(name.startsWith(".") && name.endsWith(".tmp")))
    .sort();
}

// A failed attempt can leave its selected checkpoint without result.json.
// A later attempt with no draft leaves the previous selection in force.
export function readUnfinishedDraft(dir: string, artifactDir: string) {
  const root = openScanReadRoot(dir, true);
  try {
    const outputs = getWorkerOutputs(
      dir,
      { kind: "discovery", artifactDir, attempt: 0 },
      root,
    );
    if (!outputs) throw new Error("Invalid discovery worker output.");
    function checkpoint(path: string, name: unknown) {
      if (typeof name !== "string" || !checkpointName.test(name))
        throw new Error("Invalid worker checkpoint head.");
      const saved = read(dir, path + "/checkpoints/" + name);
      if (!saved || !matchesCheckpoint(name, saved))
        throw new Error("Missing or changed worker checkpoint.");
      return saved;
    }
    outputs.sort((a, b) => b.attempt - a.attempt);
    for (const { path } of outputs) {
      const head = read(dir, path + "/checkpoint-head.json");
      if (head) return checkpoint(path, head.value.checkpoint);
      const result = read(dir, path + "/result.json");
      if (result) return result;
    }
    // A loose checkpoint from an interrupted write cannot replace an earlier selection.
    for (const { path } of outputs) {
      const files = checkpointFiles(root, path);
      if (files.length > 1) throw new Error("Ambiguous worker checkpoints.");
      if (files.length) return checkpoint(path, files[0]);
    }
  } finally {
    root.close();
  }
}

export function selectWorkerCheckpoint(
  scan: CompletionScan,
  root: Root,
  path: string,
  observations: Observations,
  saved: Map<string, Buffer>,
  warnings: string[],
  deadline: boolean,
  unfinished: boolean,
) {
  const dir = String(scan.scan_dir);
  const head = read(dir, path + "/checkpoint-head.json");
  const files = checkpointFiles(root, path);
  // A stopped worker may have only partially written its live result. The
  // checkpoint and its head still have to pass the normal selection checks.
  const result = read(dir, path + "/result.json", (error, data) => {
    if (unfinished && truncatedWorkerResult(data)) {
      warnings.push(`Skipped incomplete worker result at ${path}/result.json.`);
      return true;
    }
    return files.length > 0 && error instanceof SyntaxError;
  });
  const snapshots = root
    .readOptionalDirectory(path + "/checkpoint-heads")
    .map((item) => item.name.toString());
  if (
    snapshots.length > 1 ||
    (!head && (snapshots.length || (!deadline && files.length > 1))) ||
    (head &&
      (Object.keys(head.value).length !== 1 ||
        typeof head.value.checkpoint !== "string" ||
        !files.includes(head.value.checkpoint)))
  )
    return;
  const name =
    typeof head?.value.checkpoint === "string"
      ? head.value.checkpoint
      : files[0];
  if (files.some((file) => !checkpointName.test(file))) return;
  let claim = result && workerReceiptClaim(result.value);
  const scope = claim && files.length ? scanContract(scan).scope : undefined;
  const projected =
    scope &&
    claim?.projection({
      includePaths: scope.requiredIncludePaths,
      excludePaths: scope.requiredExcludePaths,
      filePaths: scope.filePaths,
    });
  function readCheckpoint(file: string) {
    const saved = read(dir, path + "/checkpoints/" + file);
    if (!saved) return;
    const { data, ...entry } = saved;
    // A missing head or a timestamp tie cannot establish selection.
    const unselected =
      !head ||
      (file !== name &&
        BigInt(entry.observedAtNs) >= BigInt(head.observedAtNs));
    if (deadline && unselected && !matchesCheckpoint(file, saved)) return;
    if (
      claim &&
      ((claim.name === file && data.toString() === claim.contents) ||
        projected?.(entry.value))
    )
      claim = undefined;
    return { ...entry, ...(unselected ? { unselected } : {}) };
  }
  const checkpoint = name ? readCheckpoint(name) : undefined;
  if (name && !checkpoint) return;
  // Publication installs the head before result.json. If stopped between
  // these writes, a stale partial output cannot establish attempt success.
  const stale =
    !!result &&
    !!checkpoint &&
    !isDeepStrictEqual(result.value, checkpoint.value);
  if (
    stale &&
    !deadline &&
    (!head ||
      BigInt(result.observedAtNs) >= BigInt(head.observedAtNs) ||
      result.value.scanId !== checkpoint.value.scanId ||
      !included(result.value, checkpoint.value))
  )
    return;
  function observe(item: NonNullable<typeof checkpoint>) {
    const { path, digest, observedAtNs } = item;
    observations.sources[path] = { digest, observedAtNs };
  }
  if (result) observe(result);
  if (checkpoint) observe(checkpoint);
  if (head) {
    const {
      name: key,
      digest,
      bytes,
    } = checkpointSnapshot(path + "/checkpoint-heads", {
      checkpoint: name,
      observedAtNs: head.observedAtNs,
    });
    if (
      snapshots.length &&
      (snapshots[0] !== basename(key) ||
        !readCompletionFile(dir, key)?.equals(bytes))
    )
      return;
    if (!snapshots.length) saved.set(key, bytes);
    observations.heads[path] = key;
    observations.sources[key] = { digest, observedAtNs: head.observedAtNs };
  }
  if (!checkpoint && !result) return {};
  const priorDrafts: NonNullable<typeof checkpoint>[] = [];
  for (const file of files) {
    if (file === name) continue;
    const prior = readCheckpoint(file);
    if (!prior || !checkpoint || prior.value.scanId !== checkpoint.value.scanId)
      return;
    const newer =
      head && BigInt(prior.observedAtNs) > BigInt(head.observedAtNs);
    if (
      !deadline &&
      (!head || newer || !included(prior.value, checkpoint.value))
    )
      return;
    priorDrafts.push(prior);
    observe(prior);
  }
  // Keep the raw digest and stale checks above, then replay only proven claims.
  claim?.discard();
  let current =
    result &&
    (!checkpoint ||
      (result.value.complete !== false &&
        BigInt(result.observedAtNs) >
          BigInt(head?.observedAtNs ?? checkpoint.observedAtNs)))
      ? result
      : checkpoint;
  if (!current) return;
  function latest(drafts: typeof priorDrafts) {
    return drafts.findLast((draft) => !draft.unselected) ?? drafts.at(-1);
  }
  let history;
  if (deadline) {
    // Don't replay a copied decision over independent work: the live result
    // can repeat the head, or tie it while still copying an older selection.
    const repeatsOlder =
      stale &&
      result.observedAtNs === head?.observedAtNs &&
      priorDrafts.some(
        (draft) =>
          !draft.unselected && isDeepStrictEqual(draft.value, result.value),
      );
    const repeatsHeadOverPending =
      result && head && !stale && priorDrafts.some((draft) => draft.unselected);
    if (checkpoint)
      priorDrafts.push({
        ...checkpoint,
        observedAtNs: head?.observedAtNs ?? checkpoint.observedAtNs,
      });
    if (result && !repeatsOlder && !repeatsHeadOverPending)
      priorDrafts.push(result);

    if (
      priorDrafts.length > 1 ||
      priorDrafts[0]?.unselected ||
      (current.value.complete !== undefined &&
        typeof current.value.complete !== "boolean")
    ) {
      // A tied terminal head must not discard independent pending work.
      priorDrafts.sort(
        (a, b) =>
          Number(BigInt(a.observedAtNs) - BigInt(b.observedAtNs)) ||
          Number(!!a.unselected) - Number(!!b.unselected),
      );
      // A pending observation can add findings without replacing the
      // selected payload or its threat model. A first write has no head.
      current = latest(priorDrafts)!;
      history = deadlineHistory(priorDrafts, warnings);
    }
  }
  const payload = current.value;
  const selected =
    deadline && payload.threatModel === undefined
      ? latest(
          priorDrafts.filter((entry) => entry.value.threatModel !== undefined),
        )
      : current;
  const value =
    selected &&
    recoverThreatModel(
      selected.value.threatModel,
      selected.path,
      warnings,
      true,
    );
  const model = value && { source: selected.path, value };
  return { hasResult: !!result && !stale, payload, model, history };
}
