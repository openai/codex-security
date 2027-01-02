import * as z from "zod/v4";
import { join } from "node:path";
import {
  artifactDestination,
  readArtifactFile,
  paginateArtifactRows,
  type ArtifactContext,
  type ArtifactPage,
} from "./artifact-io.js";
import { artifactSchemaDocuments } from "./artifact-contracts.js";
import { decodeInventory } from "./helpers/normalize-candidates.js";
import { runTool } from "./helpers/inventory-git";
import { environmentValue } from "./helpers/helper-files";
import { encodePosixPath } from "./helpers/posix-path";
import { rawLines } from "./record-lines.js";
import { asRecord } from "./record.js";

const inventoryComponents = ["artifacts", "02_discovery", "in_scope_files.txt"];
const label = "review_items";

const definitions = artifactSchemaDocuments["tools/review-items"].$defs;
export type ReviewItem = z.infer<typeof definitions.reviewItem>;
const {
  prepareInput: prepareReviewItemsInputSchema,
  reviewItemsInput: reviewItemsReaderInputSchema,
  reviewItem: reviewItemSchema,
} = definitions;
export { prepareReviewItemsInputSchema, reviewItemsReaderInputSchema };

export function inventoryDiff(context: ArtifactContext, label: string) {
  const target = asRecord(context.targetContract?.diffTarget);
  if (!target) {
    throw new Error(`${label}: the diff scan has no authoritative change set.`);
  }
  const { kind, baseRevision: base, headRevision: head } = target;
  if (
    (kind !== "working_tree" && kind !== "commit" && kind !== "range") ||
    typeof base !== "string" ||
    !base ||
    typeof head !== "string" ||
    !head
  ) {
    throw new Error(
      `${label}: the diff scan has an invalid authoritative change set.`,
    );
  }
  return {
    base,
    head,
    mode: kind === "working_tree" ? "local-patch" : "revisions",
  } as const;
}

/** Build the selected repository or diff inventory from host-bound scan context. */
export async function prepareCodexSecurityReviewItems(
  context: ArtifactContext,
) {
  if (context.layout !== "scan") {
    throw new Error(
      `${label}: only a parent scan can prepare its shared inventory.`,
    );
  }
  if (!context.pluginRoot) {
    throw new Error(`${label}: the scan has no bound plugin context.`);
  }

  const destination = await artifactDestination(
    context,
    inventoryComponents,
    label,
  );
  const windows = process.platform === "win32";
  const arguments_ = [
    "generate-in-scope-files",
    `--repo=${context.repoRoot}`,
    `--scope=${context.scope ?? "."}`,
    `--out=${destination}`,
  ];

  if (context.mode === "diff") {
    const { base, head, mode } = inventoryDiff(context, label);
    arguments_.push(
      `--diff-base=${base}`,
      `--diff-head=${head}`,
      `--diff-mode=${mode}`,
    );
  }

  try {
    if (arguments_.some((argument) => argument.includes("\0")))
      throw new TypeError("Process arguments must not contain NUL bytes");
    const helper = join(context.pluginRoot, "mcp", "helpers.mjs");
    const home = environmentValue("HOME");
    const input = windows
      ? undefined
      : Buffer.from(
          encodePosixPath(
            [home === undefined ? "" : "1", home ?? "", ...arguments_, ""].join(
              "\0",
            ),
          ).toString("hex"),
        );
    const result = await runTool(
      process.execPath,
      windows ? [helper, ...arguments_] : [helper, "--helper"],
      // Relative NODE_OPTIONS preloads use the MCP process's current directory.
      undefined,
      input,
      windows ? 0 : 3,
    );
    if (result.status !== 0)
      throw new Error(
        result.stderr.trim() ||
          (result.signal
            ? `Inventory helper terminated by ${result.signal}`
            : `Inventory helper exited with status ${result.status}`),
      );
  } catch (error) {
    const details = error instanceof Error ? error.message : String(error);
    throw new Error(
      `${label}: the scan inventory helper failed${details ? `: ${details}` : "."}`,
      { cause: error },
    );
  }

  let reviewItemsTotal = 0;
  await readReviewItems(context, () => {
    reviewItemsTotal++;
    return false;
  });
  return { reviewItemsTotal };
}

/** Return bounded source paths from the fixed scan or worker inventory. */
export async function listCodexSecurityReviewItems(
  context: ArtifactContext,
  page: ArtifactPage = {},
) {
  const { rows: items, ...cursor } = await paginateArtifactRows(
    page,
    label,
    (keep) => readReviewItems(context, keep),
  );
  return { items, ...cursor };
}

export async function readInventory(
  context: ArtifactContext,
  label: string,
): Promise<Buffer> {
  return readArtifactFile(context, inventoryComponents, label, (file) =>
    file.readBytes(),
  );
}

async function readReviewItems(
  context: ArtifactContext,
  keep: () => boolean,
): Promise<ReviewItem[]> {
  const stream = await readArtifactFile(
    context,
    inventoryComponents,
    label,
    (file) => file.takeReadStream(),
  );
  const rows: ReviewItem[] = [];
  let lineNumber = 0;
  for await (const bytes of rawLines(stream)) {
    lineNumber++;
    const line = decodeInventory(bytes).replace(/\r?\n$/u, "");
    if (!line) continue;

    const parsed = reviewItemSchema.safeParse({ path: line });
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      const correction = issue?.message ? `: ${issue.message}` : ".";
      throw new Error(
        `${label}: inventory row ${lineNumber} has an unsafe repository path${correction}`,
      );
    }
    if (keep()) rows.push(parsed.data);
  }

  return rows;
}
