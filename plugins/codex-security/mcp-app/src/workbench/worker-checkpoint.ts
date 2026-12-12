import { hash } from "node:crypto";
import { basename } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { contractJson } from "../contract-json";
import { isRecord } from "../record";
import type { openScanReadRoot } from "../scan-read-root";
import {
  readCompletionArtifact,
  readCompletionFile,
} from "./completion-binding";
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

function read(dir: string, path: string) {
  const file = readCompletionArtifact(dir, path);
  if (!file) return;
  const value = completionDocument(file.data);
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
) {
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
  const result = read(dir, path + "/result.json");
  const head = read(dir, path + "/checkpoint-head.json");
  const files = names("checkpoints");
  const snapshots = names("checkpoint-heads");
  if (
    snapshots.length > 1 ||
    (!head && (snapshots.length || files.length > 1)) ||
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
  for (const file of files) {
    if (file === name) continue;
    const prior = read(dir, path + "/checkpoints/" + file);
    if (
      !prior ||
      !head ||
      !checkpoint ||
      prior.value.scanId !== checkpoint.value.scanId ||
      BigInt(prior.observedAtNs) > BigInt(head.observedAtNs) ||
      !included(prior.value, checkpoint.value)
    )
      return;
    observe(prior);
  }
  const current =
    result &&
    (!checkpoint ||
      (result.value.complete !== false &&
        BigInt(result.observedAtNs) >
          BigInt(head?.observedAtNs ?? checkpoint.observedAtNs)))
      ? result
      : checkpoint;
  if (!current) return;
  const payload = current.value;
  if ("threatModel" in payload && !isRecord(payload.threatModel)) return;
  const model = isRecord(payload.threatModel)
    ? {
        source: current.path,
        value: { ...payload.threatModel, origin: "recovered" },
      }
    : undefined;
  return { hasResult: !!result && !stale, payload, model };
}
