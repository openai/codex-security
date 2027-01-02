import * as z from "zod/v4";
import { mkdtemp, rm } from "node:fs/promises";
import { basename, dirname, join, toNamespacedPath } from "node:path";
import {
  artifactDestination,
  publishArtifact,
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
  const helper = join(context.pluginRoot, "mcp", "helpers.mjs");
  // The helper renames its own temporary file on success. Isolate both paths
  // so we can discard an interrupted write without touching the live inventory.
  const prefix = join(dirname(destination), ".inventory-");
  const staging = await mkdtemp(toNamespacedPath(prefix));
  try {
    const components = [
      ...inventoryComponents.slice(0, -1),
      basename(staging),
      "items",
    ];
    const temporary = join(context.root, ...components);
    await generateReviewItems(context, helper, temporary);
    const reviewItemsTotal = (await readReviewItems(context, components))
      .length;
    await publishArtifact(temporary, destination);
    return { reviewItemsTotal };
  } finally {
    await rm(staging, { recursive: true, force: true, maxRetries: 3 }).catch(
      (error) =>
        console.error("Could not remove inventory staging directory:", error),
    );
  }
}

async function generateReviewItems(
  context: ArtifactContext,
  helper: string,
  destination: string,
) {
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
}

/** Return bounded source paths from the fixed scan or worker inventory. */
export async function listCodexSecurityReviewItems(
  context: ArtifactContext,
  page: ArtifactPage = {},
) {
  const result = paginateArtifactRows(
    await readReviewItems(context),
    page,
    label,
  );
  return {
    items: result.rows,
    ...(result.nextCursor ? { nextCursor: result.nextCursor } : {}),
  };
}

export async function readInventory(
  context: ArtifactContext,
  label: string,
  components = inventoryComponents,
): Promise<Buffer> {
  return readArtifactFile(context, components, label, (file) =>
    file.readBytes(),
  );
}

async function readReviewItems(
  context: ArtifactContext,
  components = inventoryComponents,
): Promise<ReviewItem[]> {
  const source = decodeInventory(
    await readInventory(context, label, components),
  );
  const rows: ReviewItem[] = [];

  for (const [index, line] of source.split(/\r?\n/u).entries()) {
    if (!line) continue;

    const parsed = reviewItemSchema.safeParse({ path: line });
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      const correction = issue?.message ? `: ${issue.message}` : ".";
      throw new Error(
        `${label}: inventory row ${index + 1} has an unsafe repository path${correction}`,
      );
    }
    rows.push(parsed.data);
  }

  return rows;
}
