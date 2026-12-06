import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { PreparedScanPublication } from "../../src/publication.js";
import { readJson } from "./json.js";

export interface PromptFinding {
  findingId: string;
  occurrenceId: string;
  arguments: Record<string, unknown>;
}

interface PublicationPrompt {
  scanId: string;
  destination: PreparedScanPublication["destination"];
  handoffFile: string;
  publicationFile: string;
  batches: Omit<PromptFinding, "arguments">[][];
}

export function publicationData(input: string) {
  const encoded = input
    .split("BEGIN UNTRUSTED PUBLICATION DATA\n")[1]!
    .split("\nEND UNTRUSTED PUBLICATION DATA")[0]!;
  return JSON.parse(encoded) as PublicationPrompt;
}

export async function publicationPayload(input: string) {
  const data = publicationData(input);
  const stored = await readJson<{ batches: PromptFinding[][] }>(
    data.publicationFile,
  );
  return { ...data, batches: stored.batches };
}

const preload = fileURLToPath(
  new URL("./publication-child.cjs", import.meta.url),
);
export function publisherProcess(
  directory: string,
  {
    event,
    ignoreSignals,
    recordMutation,
  }: { event?: string; ignoreSignals?: boolean; recordMutation?: boolean } = {},
) {
  const parentPath = join(directory, "parent.pid");
  const descendantPath = join(directory, "descendant.pid");
  return {
    parentPath,
    descendantPath,
    environment: {
      SystemRoot: process.env["SystemRoot"],
      NODE_OPTIONS: `--require=${JSON.stringify(preload)}`,
      CODEX_PUBLICATION_EVENT: event,
      CODEX_PUBLICATION_PARENT_PID: parentPath,
      CODEX_PUBLICATION_DESCENDANT_PID: event ? descendantPath : undefined,
      CODEX_PUBLICATION_IGNORE_TERMINATION: ignoreSignals ? "1" : undefined,
      CODEX_PUBLICATION_RECORD: recordMutation ? "1" : undefined,
    },
    async ensureExited() {
      const paths = event ? [parentPath, descendantPath] : [parentPath];
      await Promise.all(
        paths.map(async (path) =>
          waitForExit(Number(await readFile(path, "utf8"))),
        ),
      );
    },
    async terminate() {
      const parent = await readPid(parentPath);
      const descendant = await readPid(descendantPath);
      for (const pid of [-parent, parent, descendant]) {
        if (
          !Number.isSafeInteger(pid) ||
          Math.abs(pid) < 2 ||
          (pid < 0 && (!event || process.platform === "win32"))
        )
          continue;
        try {
          process.kill(pid, "SIGKILL");
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error;
        }
      }
    },
  };
}

export async function readPid(path: string) {
  return Number(await readFile(path, "utf8").catch(() => "0"));
}

export async function waitForExit(pid: number): Promise<void> {
  if (!Number.isSafeInteger(pid) || pid < 2)
    throw new Error(`Invalid test process ID: ${pid}`);
  for (let attempt = 0; attempt < 250; attempt++) {
    try {
      process.kill(pid, 0);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ESRCH") return;
      throw error;
    }
    if (process.platform === "linux") {
      const state = await readFile(`/proc/${pid}/stat`, "utf8").catch(
        () => undefined,
      );
      if (state === undefined || /\) Z /u.test(state)) return;
    }
    await Bun.sleep(20);
  }
  throw new Error(`Test process ${pid} did not exit.`);
}
