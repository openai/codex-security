import { basename, dirname, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { parseContractJson } from "../contract-json";
import { openScanReadRoot } from "../scan-read-root";
import { readCompletionArtifact } from "./completion-binding";
import { getWorkerOutputs } from "./worker-archives";

// Older iterations wrote directly to dedup-N, newer ones use dedup-N/output.
export function reducerIteration(output: string) {
  const label = basename(
    basename(output) === "output" ? dirname(output) : output,
  );
  return BigInt(/^dedup-(\d+)$/u.exec(label)?.[1] ?? "0");
}

interface Reducer {
  id: string;
  root: string;
  path: string;
  attempt: number;
  completedAt: string;
  accepted: boolean;
}

// An interrupted attempt can leave an incomplete JSON or UTF-8 document.
function evidence(dir: string, path: string) {
  const artifact = readCompletionArtifact(dir, path);
  if (!artifact) return;
  try {
    return parseContractJson(artifact.data);
  } catch (error) {
    if (!(error instanceof SyntaxError || error instanceof TypeError))
      throw error;
  }
}

function newest(a: Reducer, b: Reducer) {
  const left = reducerIteration(a.root),
    right = reducerIteration(b.root);
  if (left !== right) return left > right ? -1 : 1;
  if (a.completedAt !== b.completedAt)
    return a.completedAt > b.completedAt ? -1 : 1;
  return a.id === b.id ? 0 : a.id > b.id ? -1 : 1;
}

// A reducer is a cumulative union. Only its most recent committed iteration
// contributes findings. An interrupted attempt can still prove publication
// if its result agrees with one of its immutable checkpoints.
export function selectReducer<T extends Reducer>(
  dir: string,
  reducers: T[],
  frozen?: Record<string, string>,
): (T & { malformed?: Set<string> }) | undefined {
  if (!reducers.length) return;
  const root = openScanReadRoot(dir, true);
  try {
    for (const worker of reducers.sort(newest)) {
      const current = worker.path + "/result.json";
      if (frozen) {
        if (Object.hasOwn(frozen, current))
          return { ...worker, accepted: true };
        const base =
          (basename(worker.path) === "output"
            ? dirname(worker.path)
            : worker.path) + "/attempts/";
        let latest = -1,
          archived;
        for (const name of Object.keys(frozen)) {
          if (!name.startsWith(base)) continue;
          const match = /^attempt-(\d+)\/result\.json$/u.exec(
            name.slice(base.length),
          );
          if (match && Number(match[1]) > latest) {
            archived = dirname(name);
            latest = Number(match[1]);
          }
        }
        if (archived)
          return {
            ...worker,
            path: archived,
            root: join(dir, archived),
            attempt: latest,
            accepted: true,
          };
        continue;
      }
      if (worker.accepted) return worker;
      const outputs = getWorkerOutputs(
        dir,
        { kind: "dedup", artifactDir: worker.root, attempt: worker.attempt },
        (path) => root.readDirectory(path),
      );
      if (!outputs) continue;
      for (const output of outputs.sort((a, b) => b.attempt - a.attempt)) {
        const folder = output.path + "/checkpoints";
        let names;
        try {
          names = root.readDirectory(folder);
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code === "ENOENT") continue;
          throw error;
        }
        if (!names.length) continue;
        const value = evidence(dir, output.path + "/result.json");
        if (value === undefined) continue;
        const malformed = new Set<string>();
        let matched = false;
        for (const item of names) {
          const name = item.name.toString();
          if (!item.isFile() || !/^[a-f0-9]{64}\.json$/u.test(name)) continue;
          const saved = evidence(dir, folder + "/" + name);
          if (saved === undefined) malformed.add(name);
          else matched ||= isDeepStrictEqual(saved, value);
        }
        if (matched)
          return {
            ...worker,
            path: output.path,
            root: join(dir, output.path),
            attempt: output.attempt,
            accepted: true,
            malformed,
          };
      }
    }
  } finally {
    root.close();
  }
}
