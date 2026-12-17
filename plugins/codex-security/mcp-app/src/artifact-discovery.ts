import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { Worker } from "node:worker_threads";
import { decodeUtf8 } from "./helpers/utf8.js";
import { decodePosixBytes } from "./helpers/posix-path.js";
import {
  changedPaths,
  decodeGitPath,
  git,
  requireSuccess,
  withInventoryToolPaths,
} from "./helpers/inventory-git.js";
import {
  stableJson,
  sourceLineCount,
  candidateRelativePath,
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
  readArtifactJsonl,
  artifactSourcePath,
  replaceArtifactText,
} from "./artifact-io.js";
import { artifactSchemaDocuments } from "./artifact-contracts.js";

const discoveryComponents = ["artifacts", "02_discovery"] as const;
const discoveryLabel = "discovery candidates";
const definitions =
  artifactSchemaDocuments["definitions/discovery-candidate"].$defs;
export type RawDiscoveryLocationRole = z.infer<typeof definitions.locationRole>;
export type RawDiscoveryLocation = z.infer<
  typeof definitions.rawDiscoveryLocation
>;
export type RawDiscoveryCandidate = z.infer<
  typeof definitions.rawDiscoveryCandidate
>;
export const compactDiscoveryCandidateSchema = definitions.discoveryCandidate;
export type CompactDiscoveryCandidate = z.infer<
  typeof compactDiscoveryCandidateSchema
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
) {
  const { candidates } = input;
  const inventoryComponents = [...discoveryComponents, "in_scope_files.txt"];
  const inventory = await artifactSourcePath(
    context,
    inventoryComponents,
    "discovery review inventory",
  );
  const destination = await artifactDestination(
    context,
    [...discoveryComponents, "candidate_ledger.jsonl"],
    discoveryLabel,
  );
  const workerData: CandidateNormalizationInput = {
    repoRoot: context.repoRoot,
    scopePath: inventory,
    allowMissing: context.mode === "diff",
    sources:
      context.mode === "diff"
        ? await diffCandidateSources(context, inventory, candidates)
        : undefined,
    candidates,
  };
  // Inventory traversal and source reads must not block other MCP requests.
  const rows = await new Promise<ReturnType<typeof normalizeCandidateBatch>>(
    (resolve, reject) => {
      const worker = new Worker(
        createRequire(import.meta.url).resolve("./helpers.mjs"),
        { workerData },
      );
      worker.once("message", resolve);
      worker.once("error", reject);
      worker.once("exit", (code) =>
        reject(new Error(`Candidate normalizer exited with code ${code}.`)),
      );
    },
  );
  await replaceArtifactText(
    destination,
    rows.map((row) => `${stableJson(row)}\n`).join(""),
  );
  return { operation: "replace" as const, candidatesRecorded: rows.length };
}

async function diffCandidateSources(
  context: ArtifactContext,
  inventory: string,
  candidates: RawDiscoveryCandidate[],
): Promise<Map<string, CandidateSource>> {
  const target = context.targetContract?.diffTarget as
    Record<string, unknown> | undefined;
  if (
    !target ||
    !["working_tree", "commit", "range"].includes(String(target.kind)) ||
    typeof target.baseRevision !== "string" ||
    !target.baseRevision ||
    typeof target.headRevision !== "string" ||
    !target.headRevision
  ) {
    throw new Error(
      "discovery candidates: the diff scan has no authoritative change set.",
    );
  }
  const nativePath = (value: string) =>
    process.platform === "win32" ? value.replaceAll("\\", "/") : value;
  const contents = await readFile(inventory);
  const paths = (
    process.platform === "win32"
      ? decodeUtf8(contents)
      : decodePosixBytes(contents)
  )
    .split(/\r?\n/u)
    .filter(Boolean)
    .map(nativePath);
  const locations = candidates.flatMap((candidate, index) => {
    try {
      return candidate.locations.map((location) =>
        candidateRelativePath(location.path),
      );
    } catch (error) {
      throw new Error(
        `${discoveryLabel}: candidate input row ${index + 1}: ${(error as Error).message}`,
        { cause: error },
      );
    }
  });
  const base = target.baseRevision;
  const head = target.headRevision;
  const local = target.kind === "working_tree";
  return withInventoryToolPaths(async () => {
    const changes = await changedPaths(
      context.repoRoot,
      base,
      head,
      local ? "local-patch" : "revisions",
    );
    const changed = new Map(changes.map(({ path, status }) => [path, status]));
    const read = async (...args: string[]) =>
      requireSuccess(await git(context.repoRoot, args));
    const tree = async (...args: string[]) =>
      decodeGitPath(await read("ls-tree", "-z", ...args))
        .split("\0")
        .filter(Boolean);
    const aliases = new Map<string, string | null>();
    const names = new Set(changed.keys());
    if (process.platform === "win32") {
      if (!local)
        for (const name of await tree("-r", "-t", "--name-only", head))
          names.add(name);
      for (const name of names) {
        const key = name.toLowerCase();
        aliases.set(
          key,
          aliases.has(key) && aliases.get(key) !== name ? null : name,
        );
      }
    }

    const sources = new Map<string, CandidateSource>();
    const counts = new Map<string, number>();
    const anchors = new Set(locations);
    for (const raw of new Set([...paths, ...anchors])) {
      const normalized =
        candidateRelativePath(raw)
          .split("/")
          .filter((part) => part && part !== ".")
          .join("/") || ".";
      const alias = names.has(normalized)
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
      if (!changed.has(name)) {
        const entry = (await tree(revision, "--", name)).find(
          (row) => row.slice(row.indexOf("\t") + 1) === name,
        );
        if (!entry?.startsWith("100")) {
          sources.set(raw, { error: entry ? "not_file" : "missing" });
          continue;
        }
      }
      const source: CandidateSource = { path: name };
      if (anchors.has(raw)) {
        let count = counts.get(name);
        if (count === undefined) {
          count = sourceLineCount(
            await read("cat-file", "blob", `${revision}:${name}`),
          );
          counts.set(name, count);
        }
        source.lineCount = count;
      }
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
  const rows = await readArtifactJsonl(
    context,
    [...discoveryComponents, "candidate_ledger.jsonl"],
    discoveryLabel,
    compactDiscoveryCandidateSchema,
  );
  return paginateArtifactRows(rows, input, discoveryLabel);
}
