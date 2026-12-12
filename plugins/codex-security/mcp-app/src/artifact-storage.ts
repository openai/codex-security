import { normalizePath } from "./helpers/helper-files.js";
import { decodeUtf8 } from "./helpers/utf8.js";
import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import * as z from "zod/v4";
import { tryWriteSupplementalFile } from "./supplemental-write.js";
import reservedArtifactPaths from "../../scripts/reserved_artifact_paths.json";
import { requireArtifactRoot, type ArtifactContext } from "./artifact-io.js";
import type { RunArtifactWorkbench } from "./artifact-context.js";
import { openScanReadRoot } from "./scan-read-root.js";
import { isWithin } from "./trusted-executable.js";
import { trackingPortableRelativePath } from "./tracking-contract-compat.js";
import { handoffClaimTokenSchema } from "./server/handoff-tools.js";
import { usesLoadedWorkbench } from "./workbench/loaded-plugin.js";
import { workbenchArgs } from "./workbench-arguments.js";

const locationShape = {
  scanId: z.string().uuid().optional(),
  targetPath: z.string().min(1).optional(),
  handoffClaimToken: handoffClaimTokenSchema.optional(),
  storage: z.enum(["temporary", "persistent"]),
  path: z.string().min(1).optional(),
};

export const saveArtifactInputSchema = z.strictObject({
  ...locationShape,
  content: z.string().optional(),
  sourcePath: z.string().min(1).optional(),
});

export const readArtifactInputSchema = z.strictObject({
  ...locationShape,
  path: z.string().min(1),
  encoding: z.enum(["utf8", "base64"]).default("utf8"),
});

export type ArtifactLocation = z.infer<typeof saveArtifactInputSchema>;

async function standaloneTarget(
  targetPath: string,
  runWorkbench: RunArtifactWorkbench,
) {
  if (usesLoadedWorkbench()) {
    const canonical = await requireArtifactRoot(
      targetPath,
      "Standalone target",
    ).catch(() => null);
    // Compare without collapsing link-sensitive ".." segments.
    if (canonical === normalizePath(targetPath)) return canonical;
  }
  const target = await runWorkbench(
    workbenchArgs("inspect-target", { targetPath }),
  );
  if (typeof target.targetPath !== "string")
    throw new Error("Missing artifact target.");
  return fs.realpath(target.targetPath);
}

/** Standalone phase documents share a target-bound collection, not a running scan. */
export async function standaloneArtifactContext(
  targetPath: string,
  runWorkbench: RunArtifactWorkbench,
  create: boolean,
  scanRoot: string,
  storage: ArtifactLocation["storage"],
): Promise<ArtifactContext> {
  // The workbench can preserve raw POSIX bytes that Node string paths cannot.
  if (!scanRoot.isWellFormed())
    throw new Error("Standalone artifact storage requires a UTF-8 scan root.");
  const repoRoot = await standaloneTarget(targetPath, runWorkbench);
  const name =
    basename(repoRoot).replace(/[^a-zA-Z0-9._-]+/g, "-") || "repository";
  const identity = createHash("sha256").update(repoRoot).digest("hex");
  const root = join(scanRoot, name, `artifacts-${identity}`);
  if (storage === "temporary") {
    // Resolve existing ancestors for stable imports without creating or requiring
    // the persistent collection. storageContext prepares the temporary root.
    return { root: await resolveStoragePath(root), repoRoot, layout: "scan" };
  }
  const base = await resolveStoragePath(scanRoot);
  const collection = await resolveStoragePath(root);
  if (isWithin(repoRoot, base) || isWithin(repoRoot, collection)) {
    throw new Error("Artifact storage must be outside the target repository.");
  }
  if (!isWithin(base, collection)) {
    throw new Error("Artifact storage must stay within the scan root.");
  }
  if (create) await fs.mkdir(root, { recursive: true, mode: 0o700 });
  return {
    root: await requireArtifactRoot(root, "Standalone artifacts"),
    repoRoot,
    layout: "scan",
  };
}

async function resolveStoragePath(path: string): Promise<string> {
  try {
    return await fs.realpath(path);
  } catch {
    const parent = dirname(path);
    return parent === path
      ? path
      : join(await resolveStoragePath(parent), basename(path));
  }
}

async function storageContext(
  context: ArtifactContext,
  storage: ArtifactLocation["storage"],
  create: boolean,
): Promise<ArtifactContext> {
  if (storage === "persistent") return context;
  // A scan keeps its ID when its output directory is archived and reused.
  const identity = createHash("sha256")
    .update(context.scanId ?? context.root)
    .digest("hex");
  const root = join(
    decodeUtf8(await fs.realpath(tmpdir(), "buffer")),
    `codex-security-artifacts-${identity}`,
  );
  if (isWithin(context.repoRoot, root))
    throw new Error("Artifact storage must be outside the target repository.");
  if (create)
    await fs
      .mkdir(root, { mode: 0o700 })
      .catch((error: NodeJS.ErrnoException) => {
        if (error.code !== "EEXIST") throw error;
      });
  const canonicalRoot = await requireArtifactRoot(
    root,
    "Temporary artifact storage",
  );
  const uid = process.geteuid?.();
  if (uid !== undefined && (await fs.lstat(root)).uid !== uid) {
    throw new Error(
      "Temporary artifact storage must be owned by the current user.",
    );
  }
  return { ...context, root: canonicalRoot };
}

function components(path: string): string[] {
  const parts = path.split("/");
  if (
    parts.some(
      (part) =>
        !part ||
        part === "." ||
        part === ".." ||
        /[<>:"\\|?*\x00-\x1f]/.test(part) ||
        /[. ]$/.test(part) ||
        /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part),
    )
  ) {
    throw new Error("Artifact path must be a portable relative file path.");
  }
  return parts;
}

function supplementalPath(
  input: ArtifactLocation,
  context: ArtifactContext,
  write = false,
): string[] {
  const parts = components(input.path!);
  if (input.storage === "temporary") return parts;
  const path = parts.join("/").toLowerCase();
  const allowed =
    (parts.length > 1 &&
      ["artifacts", "findings", "hardening"].includes(parts[0]!)) ||
    path === "report_validation.md" ||
    (path === "threatmodel.md" && (!context.scanId || !write)) ||
    (!context.scanId && !write && path === "threat_model.md");
  if (
    !allowed ||
    reservedArtifactPaths.some(
      (reserved) => path === reserved || path.startsWith(reserved + "/"),
    )
  ) {
    throw new Error(
      "Use the existing scan tools for canonical artifacts, ledgers and checkpoints.",
    );
  }
  return parts;
}

export async function saveCodexSecurityArtifact(
  context: ArtifactContext,
  input: z.infer<typeof saveArtifactInputSchema>,
  runWorkbench: RunArtifactWorkbench,
): Promise<Record<string, unknown>> {
  const hasContent = input.content !== undefined;
  const hasSource = input.sourcePath !== undefined;
  if (
    input.path === undefined
      ? hasContent || hasSource
      : hasContent === hasSource
  ) {
    throw new Error(
      "Omit path to prepare the directory, or provide path and exactly one of content or sourcePath.",
    );
  }
  const parts =
    input.path === undefined
      ? undefined
      : supplementalPath(input, context, true);
  const selected = await storageContext(context, input.storage, true);
  selected.root = await requireArtifactRoot(selected.root, "Artifact storage");
  if (!parts) return { storage: input.storage, directory: selected.root };

  let bytes: Buffer;
  if (input.sourcePath !== undefined) {
    if (input.storage !== "persistent")
      throw new Error("Import retained files into persistent storage.");
    const scratch = await storageContext(context, "temporary", false);
    const source = resolve(input.sourcePath);
    if (!isWithin(scratch.root, source)) {
      throw new Error(
        "Import source must be inside this artifact context's temporary directory.",
      );
    }
    bytes = await readArtifactBytes(
      scratch,
      components(relative(scratch.root, source).split(sep).join("/")),
      runWorkbench,
    );
  } else {
    bytes = Buffer.from(input.content!, "utf8");
  }
  const artifactPath = parts.join("/");
  const destination = join(selected.root, ...parts);
  if (input.storage === "persistent" && context.scanId) {
    await runWorkbench(
      workbenchArgs("save-scan-artifact", {
        scanId: context.scanId,
        artifactPath,
        claimToken: context.handoffClaimToken || undefined,
        modelThreadId: context.modelThreadId,
      }),
      bytes,
    );
  } else if (
    !(await tryWriteSupplementalFile(selected.root, artifactPath, bytes))
  ) {
    await runWorkbench(
      workbenchArgs("save-artifact", {
        artifactRoot: selected.root,
        artifactPath,
      }),
      bytes,
    );
  }
  return {
    storage: input.storage,
    directory: selected.root,
    path: destination,
    relativePath: artifactPath,
    sha256: createHash("sha256").update(bytes).digest("hex"),
  };
}

export async function readCodexSecurityArtifact(
  context: ArtifactContext,
  input: z.infer<typeof readArtifactInputSchema>,
  runWorkbench: RunArtifactWorkbench,
): Promise<Record<string, unknown>> {
  const parts = supplementalPath(input, context);
  const selected = await storageContext(context, input.storage, false);
  const bytes = await readArtifactBytes(selected, parts, runWorkbench);
  return {
    storage: input.storage,
    directory: selected.root,
    path: join(selected.root, ...parts),
    relativePath: parts.join("/"),
    encoding: input.encoding,
    content: bytes.toString(input.encoding),
  };
}

async function readArtifactBytes(
  context: ArtifactContext,
  parts: string[],
  runWorkbench: RunArtifactWorkbench,
): Promise<Buffer> {
  const artifactPath = parts.join("/");
  const bytes = await tryReadSupplementalFile(context.root, artifactPath);
  if (bytes) return bytes;
  const result = await runWorkbench(
    workbenchArgs("read-artifact", {
      artifactRoot: context.root,
      artifactPath,
    }),
  );
  if (typeof result.content !== "string")
    throw new Error("Missing artifact content.");
  return Buffer.from(result.content, "base64");
}

async function tryReadSupplementalFile(
  directory: string,
  relativePath: string,
) {
  if (process.platform !== "linux" || !usesLoadedWorkbench()) return;
  let reader;
  try {
    relativePath = trackingPortableRelativePath(
      relativePath.toWellFormed(),
      "Saved artifact",
    );
    reader = openScanReadRoot(directory, true);
  } catch {
    return;
  }
  try {
    const file = reader.openFile(relativePath, "parent");
    if (file) return await file.readAndClose();
  } finally {
    reader.close();
  }
}
