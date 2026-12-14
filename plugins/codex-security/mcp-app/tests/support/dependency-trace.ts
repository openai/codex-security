import type { TestContext } from "node:test";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import type {
  TraceEvidence,
  TraceResult,
} from "../../src/dependency-trace/types.ts";
import { localProvider } from "../../src/dependency-trace/provider.ts";
import { createTemporaryDirectories } from "./temporary-directories.ts";

export function testProvider(t: TestContext, root: string) {
  const provider = localProvider(root);
  t.after(provider.close);
  return provider;
}

export function traceDirectories(t: TestContext) {
  const directories = createTemporaryDirectories(true);
  t.after(directories.cleanup);
  return directories;
}

export async function writeSources(
  root: string,
  files: Record<string, string>,
) {
  for (const [name, text] of Object.entries(files)) {
    const path = join(root, name);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, text);
  }
}

export function trace(...evidence: TraceEvidence[]): TraceResult {
  return {
    complete: true,
    limits: [],
    frontier: [],
    scopes: [
      {
        hops: 0,
        scope: {
          kind: "file",
          package: "codec",
          path: evidence[0]?.source ?? "main.js",
        },
        complete: true,
        evidence,
      },
    ],
  };
}
