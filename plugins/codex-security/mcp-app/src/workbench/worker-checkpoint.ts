import { hash } from "node:crypto";
import { basename } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { recoverThreatModel } from "../artifact-scan-draft";
import { contractJson } from "../contract-json";
import { isRecord } from "../record";
import type { openScanReadRoot } from "../scan-read-root";
import {
  readCompletionArtifact,
  readCompletionFile,
} from "./completion-binding";
import { deadlineHistory } from "./deep-worker-history";
import { completionDocument } from "./completion-parent";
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

function read(dir: string, path: string, allowInterruptedWrite = false) {
  const file = readCompletionArtifact(dir, path);
  if (!file) return;
  let value;
  try {
    value = completionDocument(file.data);
  } catch (error) {
    if (allowInterruptedWrite && error instanceof SyntaxError) return;
    throw error;
  }
  if (!value) throw new Error("Unsupported worker evidence.");
  return {
    path,
    value,
    observedAtNs: String(file.modified),
    digest: hash("sha256", contractJson(value)),
  };
}

export function selectWorkerCheckpoint(
  dir: string,
  root: Root,
  path: string,
  observations: Observations,
  saved: Map<string, Buffer>,
  warnings: string[],
  deadline: boolean,
) {
  const deadlineWarnings = deadline ? warnings : undefined;
  function names(suffix: string) {
    try {
      return root
        .readDirectory(path + "/" + suffix)
        .map((item) => item.name.toString())
        .sort();
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw error;
    }
  }
  const head = read(dir, path + "/checkpoint-head.json");
  const files = names("checkpoints");
  // A stopped worker may have only partially written its live result. The
  // checkpoint and its head still have to pass the normal selection checks.
  const result = read(dir, path + "/result.json", files.length > 0);
  const snapshots = names("checkpoint-heads");
  if (
    snapshots.length > 1 ||
    (!head && (snapshots.length || (!deadlineWarnings && files.length > 1))) ||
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
  if (files.some((file) => !/^[0-9a-f]{64}\.json$/u.test(file))) return;
  const checkpoint = name && read(dir, path + "/checkpoints/" + name);
  if (name && !checkpoint) return;
  // Publication installs the head before result.json. If stopped between
  // these writes, a stale partial output cannot establish attempt success.
  const stale =
    !!result &&
    !!checkpoint &&
    !isDeepStrictEqual(result.value, checkpoint.value);
  if (
    stale &&
    !deadlineWarnings &&
    (!head ||
      BigInt(result.observedAtNs) >= BigInt(head.observedAtNs) ||
      result.value.scanId !== checkpoint.value.scanId ||
      !included(result.value, checkpoint.value))
  )
    return;
  function observe(item: NonNullable<typeof result>) {
    const { path, digest, observedAtNs } = item;
    observations.sources[path] = { digest, observedAtNs };
  }
  if (result) observe(result);
  if (checkpoint) observe(checkpoint);
  if (head) {
    const bytes = Buffer.from(
      contractJson({ checkpoint: name, observedAtNs: head.observedAtNs }),
    );
    const digest = hash("sha256", bytes),
      key = path + "/checkpoint-heads/" + digest + ".json";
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
  const priorDrafts: NonNullable<typeof result>[] = [];
  for (const file of files) {
    if (file === name) continue;
    const prior = read(dir, path + "/checkpoints/" + file);
    if (
      !prior ||
      !checkpoint ||
      prior.value.scanId !== checkpoint.value.scanId ||
      (!head && !deadlineWarnings) ||
      (head && BigInt(prior.observedAtNs) > BigInt(head.observedAtNs)) ||
      (!deadlineWarnings && !included(prior.value, checkpoint.value))
    )
      return;
    priorDrafts.push(prior);
    observe(prior);
  }
  let current =
    result &&
    (!checkpoint ||
      (result.value.complete !== false &&
        BigInt(result.observedAtNs) >
          BigInt(head?.observedAtNs ?? checkpoint.observedAtNs)))
      ? result
      : checkpoint;
  if (!current) return;
  if (deadlineWarnings) {
    if (checkpoint)
      priorDrafts.push({
        ...checkpoint,
        observedAtNs: head?.observedAtNs ?? checkpoint.observedAtNs,
      });
    if (result) priorDrafts.push(result);
    if (
      priorDrafts.length > 1 ||
      (current.value.complete !== undefined &&
        typeof current.value.complete !== "boolean")
    )
      current = deadlineHistory(priorDrafts, deadlineWarnings);
  }
  const payload = current.value;
  const selected =
    deadlineWarnings && payload.threatModel === undefined
      ? priorDrafts
          .filter((entry) => entry.value.threatModel !== undefined)
          .sort((a, b) =>
            Number(BigInt(b.observedAtNs) - BigInt(a.observedAtNs)),
          )[0]
      : current;
  const value =
    selected &&
    recoverThreatModel(
      selected.value.threatModel,
      selected.path,
      warnings,
      true,
    );
  const model = value && { source: selected!.path, value };
  return { hasResult: !!result && !stale, payload, model };
}
