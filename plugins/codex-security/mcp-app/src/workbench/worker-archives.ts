import { posix, relative, resolve, sep } from "node:path";
import type { openScanReadRoot } from "../scan-read-root";
import type { savedWorkers } from "./worker-observation";

// Legacy workers wrote directly in the worker directory. Newer workers
// write in its output subdirectory so the host can rename it on retry.
export function workerAttemptsPath(output: string) {
  return posix.join(
    posix.basename(output) === "output" ? posix.dirname(output) : output,
    "attempts",
  );
}

// Retries move the output directory aside before registering the next attempt.
// Keep each archive's own head namespace, even if the new output is still empty.
export function getWorkerOutputs(
  dir: string,
  worker: Pick<
    ReturnType<typeof savedWorkers>[number],
    "artifactDir" | "attempt" | "kind"
  >,
  readDirectory: ReturnType<typeof openScanReadRoot>["readDirectory"],
) {
  const path = relative(dir, worker.artifactDir).split(sep).join("/");
  if (
    !Number.isSafeInteger(worker.attempt) ||
    worker.attempt < 0 ||
    resolve(worker.artifactDir) !== worker.artifactDir ||
    !path.startsWith("artifacts/") ||
    path.includes("\\")
  )
    return;
  const saved = workerArchives(path, readDirectory);
  if (!saved) return;
  const { archives, latest } = saved;
  const current = { path, attempt: worker.attempt, archived: false };
  if (worker.kind === "discovery" && !current.attempt) {
    current.attempt = latest + 1;
    if (!Number.isSafeInteger(current.attempt)) return;
  }
  return [current, ...archives];
}

export function workerArchives(
  path: string,
  readDirectory: ReturnType<typeof openScanReadRoot>["readDirectory"],
) {
  const attempts = workerAttemptsPath(path);
  const archives = [];
  const seen = new Set<number>();
  let latest = 0;
  try {
    const entries = readDirectory(attempts).sort((a, b) =>
      a.name.compare(b.name),
    );
    for (const entry of entries) {
      const name = entry.name.toString();
      if (!name.startsWith("attempt-")) continue;
      if (!entry.isDirectory() || !/^attempt-[0-9]+$/u.test(name)) return;
      const attempt = Number(name.slice("attempt-".length));
      if (!Number.isSafeInteger(attempt) || seen.has(attempt)) return;
      seen.add(attempt);
      latest = Math.max(latest, attempt);
      archives.push({ path: attempts + "/" + name, attempt, archived: true });
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  return { archives, latest };
}
