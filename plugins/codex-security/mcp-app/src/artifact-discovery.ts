import { createRequire } from "node:module";
import { posix } from "node:path";
import { isMarkedAsUntransferable, Worker } from "node:worker_threads";
import { inventoryDiff, readInventory } from "./artifact-inventory.js";
import {
  changedPaths,
  decodeGitPath,
  git,
  requireSuccess,
  withInventoryToolPaths,
} from "./helpers/inventory-git.js";
import {
  candidateLine,
  visitCandidates,
  sourceLineCount,
  candidateRelativePath,
  decodeInventory,
  type CandidateNormalizationInput,
  type CandidateSource,
  type normalizeCandidateBatch,
} from "./helpers/normalize-candidates.js";
import type * as z from "zod/v4";
import type { ArtifactContext } from "./artifact-context.js";
import {
  artifactDestination,
  type ArtifactPage,
  paginateArtifactRows,
  replaceArtifactText,
} from "./artifact-io.js";
import { artifactSchemaDocuments } from "./artifact-contracts.js";
import {
  candidateLedgerPath,
  readCandidateLedger,
  withCandidateLedgerLock,
  type CandidateWriteRequest,
} from "./artifact-candidate-ledger.js";

const discoveryLabel = "discovery candidates";
const definitions =
  artifactSchemaDocuments["definitions/discovery-candidate"].$defs;
type RawDiscoveryCandidate = z.infer<typeof definitions.rawDiscoveryCandidate>;
export type CompactDiscoveryCandidate = z.infer<
  typeof definitions.discoveryCandidate
>;
export const {
  workbenchRecordDiscoveryCandidatesInput:
    workbenchDiscoveryCandidatesInputSchema,
  workbenchListCandidatesInput: workbenchListCodexSecurityCandidatesInputSchema,
} = artifactSchemaDocuments["tools/discovery-candidates"].$defs;
export type DiscoveryCandidatesInput = Pick<
  z.infer<typeof workbenchDiscoveryCandidatesInputSchema>,
  "candidates"
>;

/**
 * Normalize in memory and replace the bound canonical candidate ledger.
 * The MCP registry validates the request before invoking this writer.
 */
export async function recordCodexSecurityDiscoveryCandidates(
  input: DiscoveryCandidatesInput,
  context: ArtifactContext,
  request?: CandidateWriteRequest,
) {
  const inventory = await readInventory(context, "discovery review inventory");
  // Bind the anchors to the rows sent to the worker across asynchronous Git reads.
  const candidates =
    context.mode === "diff"
      ? structuredClone(input.candidates)
      : input.candidates;
  const workerData: CandidateNormalizationInput = {
    repoRoot: context.repoRoot,
    inventory,
    allowMissing: context.mode === "diff",
    sources:
      context.mode === "diff"
        ? await diffCandidateSources(context, inventory, candidates)
        : undefined,
    candidates,
  };
  // Inventory traversal and source reads must not block other MCP requests.
  const { buffer } = inventory;
  const rows = await new Promise<ReturnType<typeof normalizeCandidateBatch>>(
    (resolve, reject) => {
      const worker = new Worker(
        createRequire(import.meta.url).resolve("./helpers.mjs"),
        {
          workerData,
          transferList:
            buffer instanceof ArrayBuffer && !isMarkedAsUntransferable(buffer)
              ? [buffer]
              : [],
        },
      );
      worker.once("message", resolve);
      worker.once("error", reject);
      worker.once("exit", (code) =>
        reject(new Error(`Candidate normalizer exited with code ${code}.`)),
      );
    },
  );
  const content = rows.map(candidateLine).join("");
  await withCandidateLedgerLock(context, request, async () => {
    const destination = await artifactDestination(
      context,
      candidateLedgerPath,
      discoveryLabel,
    );
    await replaceArtifactText(destination, content);
  });
  return { operation: "replace" as const, candidatesRecorded: rows.length };
}

async function diffCandidateSources(
  context: ArtifactContext,
  inventory: Buffer,
  candidates: RawDiscoveryCandidate[],
): Promise<Map<string, CandidateSource>> {
  const { base, head, mode } = inventoryDiff(context, discoveryLabel);
  const local = mode === "local-patch";
  const paths = new Map<string, "scope" | "anchor">();
  for (const row of decodeInventory(inventory).split(/\r?\n/u))
    if (row) paths.set(candidateRelativePath(row), "scope");
  visitCandidates(candidates, (candidate) => {
    for (const location of candidate.locations)
      paths.set(candidateRelativePath(location.path), "anchor");
  });
  return withInventoryToolPaths(async () => {
    const changed = new Map(
      await changedPaths(context.repoRoot, base, head, mode),
    );
    const read = async (...args: string[]) =>
      requireSuccess(await git(context.repoRoot, args));
    const tree = async (...args: string[]) =>
      decodeGitPath(await read("ls-tree", "-z", ...args))
        .split("\0")
        .filter(Boolean);
    const aliases = new Map<string, string | null>();
    const names = new Set<string>();
    if (process.platform === "win32") {
      for (const name of changed.keys()) names.add(name);
      if (!local)
        for (const name of await tree("-r", "-t", "--name-only", head))
          names.add(name);
      for (const name of names) {
        const key = name.toLowerCase();
        aliases.set(key, aliases.has(key) ? null : name);
      }
    }

    const sources = new Map<string, CandidateSource>();
    for (const [raw, kind] of paths) {
      const normalized = posix.join(raw, ".");
      const alias =
        !aliases.size || names.has(normalized)
          ? normalized
          : aliases.get(normalized.toLowerCase());
      if (alias === null) {
        sources.set(raw, { error: "missing" });
        continue;
      }
      const name = alias ?? normalized;
      const deleted = changed.get(name) === "D";
      // Uncommitted edits must be read from the working tree in the normalizer.
      if (local && !deleted) continue;
      const revision = deleted ? base : head;
      let source = sources.get(name);
      if (!source) {
        source = { path: name };
        if (!changed.has(name)) {
          const entry = (await tree(revision, "--", name)).find(
            (row) => row.slice(row.indexOf("\t") + 1) === name,
          );
          if (!entry?.startsWith("100"))
            source = { error: entry ? "not_file" : "missing" };
        }
        sources.set(name, source);
      }
      if (kind === "anchor" && "path" in source)
        source.lineCount ??= sourceLineCount(
          await read("cat-file", "blob", `${revision}:${name}`),
        );
      sources.set(raw, source);
    }
    return sources;
  });
}

/** Read the actual compact ledger, including records added by later shared phases. */
export async function listCodexSecurityCandidates(
  input: ArtifactPage,
  context: ArtifactContext,
) {
  // The MCP registry validates paging before invoking this reader.
  const rows = await readCandidateLedger(context, discoveryLabel);
  return paginateArtifactRows([...rows.values()], input, discoveryLabel);
}
