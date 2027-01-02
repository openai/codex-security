import { createHash } from "node:crypto";
import { testDirectories } from "./support/temporary-directories.ts";
import { readJson } from "./support/json.ts";
import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import { mkdir } from "node:fs/promises";
import path from "node:path";
import type { TestContext } from "node:test";
import type { ScanDraftInput } from "../src/artifact-scan-draft.js";
import type { ArtifactContext } from "../src/artifact-io.js";
import { bundledMcpServerUrl, importModule } from "./import-module.ts";

const {
  draftApi,
  artifactDestination,
  replaceArtifactJson,
  replaceArtifactText,
  openScanReadRoot,
  publishScanModel,
} = await importModule({
  define: { "import.meta.url": JSON.stringify(bundledMcpServerUrl) },
  stdin: {
    contents: `
      export * as draftApi from "./artifact-scan-draft.ts";
      export * from "./artifact-io.ts";
      export { openScanReadRoot } from "./scan-read-root.ts";
      export { publishScanModel } from "./scan-finalization.ts";
    `,
    resolveDir: path.join(import.meta.dirname, "../src"),
  },
});

export { draftApi };

function checkpointName(contents: string) {
  return createHash("sha256").update(contents).digest("hex") + ".json";
}

async function publication(root: string) {
  const head = await readJson(root, "checkpoint-head.json").catch((error) => {
    if (error.code !== "ENOENT") throw error;
    return undefined;
  });
  return {
    previousCheckpoint: head?.checkpoint ?? null,
    previousInputCheckpoint: head?.inputCheckpoint ?? null,
  };
}

// Capture what Workbench receives when a test does not need a saved legacy draft.
export async function submittedDraft(context: ArtifactContext, input: unknown) {
  let draft: Awaited<ReturnType<typeof readJson>>;
  const result = await draftApi.recordCodexSecurityScanDraftViaWorkbench(
    context,
    input,
    async (args: string[]) => {
      draft = await readJson(args[args.indexOf("--draft-path") + 1]);
    },
  );
  return { draft, result };
}

// Unit publication boundary; real lock/binding behavior is covered by the workbench integration suite.
export async function recordCodexSecurityScanDraft(
  context: ArtifactContext,
  input: unknown,
) {
  return draftApi.recordCodexSecurityScanDraftViaWorkbench(
    context,
    input,
    async (args: string[]) => {
      const draft = await readJson(args[args.indexOf("--draft-path") + 1]);
      let rawContents = await fs.readFile(
        args[args.indexOf("--checkpoint-path") + 1],
        "utf8",
      );
      const checkpoint = JSON.parse(rawContents);
      const { complete, scope, threatModel } = draft.manifest.scan;
      const projected = {
        scanId: checkpoint.scanId,
        ...(complete === undefined ? {} : { complete }),
        ...(scope === undefined ? {} : { scope }),
        ...(threatModel === undefined ? {} : { threatModel }),
        findings: draft.findings.findings,
        reviewState: draft.reviewState,
      };
      if (context.mode === "deep") {
        checkpoint.publication = await publication(context.root);
        rawContents = JSON.stringify(checkpoint);
      }
      const destination = (...parts: string[]) =>
        artifactDestination(context, parts, "scan draft");
      const rawName = checkpointName(rawContents);
      await replaceArtifactText(
        await destination("checkpoints", rawName),
        rawContents,
      );
      await draftApi.saveScanDraftCheckpoint(
        { ...context, layout: "worker" },
        projected,
        false,
      );
      await replaceArtifactJson(await destination("checkpoint-head.json"), {
        checkpoint: checkpointName(JSON.stringify(projected)),
        ...(checkpoint.publication ? { inputCheckpoint: rawName } : {}),
      });
      // Retain the legacy file-authored layout for recovery compatibility tests.
      draft.manifest.scan.coverageRef = "coverage.json";
      for (const [key, name] of [
        ["findings", "findings.json"],
        ["reviewState", "coverage.json"],
        ["manifest", "scan-manifest.json"],
      ]) {
        await replaceArtifactJson(await destination(name), draft[key]);
      }
      if (!context.pluginRoot) return {};
      const root = openScanReadRoot(context.root, true);
      try {
        const warnings: string[] = [];
        publishScanModel(root, draft.manifest, warnings);
        return warnings.length ? { warnings } : {};
      } finally {
        root.close();
      }
    },
  );
}

export const scanId = "7b95abf2-dc04-47a9-9950-53b5c2057f49";
export const claimToken = "19bfba38-0913-4bd7-86ef-134e9a4d9a42";

type Layout = "standard" | "diff" | "deep" | "worker";

// Fixtures also exercise malformed and legacy inputs before runtime validation.
type DraftFixture = Omit<
  ScanDraftInput,
  "findings" | "reviewState" | "threatModel"
> & {
  findings: Record<string, unknown>[];
  reviewState: Record<string, unknown>;
  threatModel?: Record<string, unknown>;
};

export function draftFixture(root: string, layout: Layout) {
  const context: ArtifactContext = {
    root,
    repoRoot: root,
    scanId,
    layout: layout === "worker" ? "worker" : "scan",
    mode: layout,
    scope: ".",
    status: "running",
    ...(layout === "worker" ? {} : { handoffClaimToken: claimToken }),
    targetRevision: "1234567890abcdef",
    targetContract: {
      target: {
        allowedKinds: [layout === "diff" ? "git_diff" : "git_worktree"],
        targetId: "target_example",
        displayName: "example",
        ...(layout === "diff"
          ? {}
          : {
              requiredSnapshotDigest: `codex-security-snapshot/v1:sha256:${"a".repeat(64)}`,
            }),
      },
      scope: { requiredIncludePaths: ["."], requiredExcludePaths: [] },
      diffTarget:
        layout === "diff"
          ? {
              kind: "range",
              baseRevision: "a".repeat(40),
              headRevision: "b".repeat(40),
            }
          : null,
    },
  };
  const draft = (
    reviewState: { deferred?: unknown[]; [key: string]: unknown } = {},
    complete = false,
  ): DraftFixture => ({
    scanId,
    ...(layout === "worker" ? {} : { handoffClaimToken: claimToken }),
    complete,
    findings: [],
    reviewState: {
      surfaces: [],
      explicitExclusions: [],
      deferred: [],
      ...reviewState,
    },
  });
  const findingsDraft = (
    findings: DraftFixture["findings"],
    options: Pick<DraftFixture, "complete"> = {},
  ) => ({ ...draft({}, options.complete), findings });
  const write = (input: unknown) =>
    layout === "worker"
      ? draftApi.recordCodexSecurityWorkerScanDraft(context, input)
      : recordCodexSecurityScanDraft(context, input);
  return {
    root,
    context,
    draft,
    findingsDraft,
    headPath: path.join(root, "checkpoint-head.json"),
    checkpoints: path.join(root, "checkpoints"),
    finishReview: (review?: Parameters<typeof draft>[0]) =>
      write(draft(review, true)),
    findingsPath: path.join(
      root,
      layout === "worker" ? "result.json" : "findings.json",
    ),
    readComplete: async () =>
      layout === "worker"
        ? (await readJson(root, "result.json")).complete
        : (await readJson(root, "scan-manifest.json")).scan.complete,
    write,
    writeReviewState: (...args: Parameters<typeof draft>) =>
      write(draft(...args)),
    writeFindings: (
      findings: DraftFixture["findings"],
      options?: Pick<DraftFixture, "complete">,
    ) => write(findingsDraft(findings, options)),
    checkpoint: async (input: Record<string, unknown>) =>
      draftApi.saveScanDraftCheckpoint(
        context,
        layout === "deep" && input.complete !== false
          ? { ...input, publication: await publication(root) }
          : input,
        false,
      ),
    read: async () =>
      layout === "worker"
        ? (await readJson(root, "result.json")).reviewState
        : await readJson(root, "coverage.json"),
  };
}

export async function fixture(t: TestContext, layout: Layout) {
  const directory = await testDirectories(t).create("draft-recovery-");
  const root = path.join(directory, "output");
  await mkdir(root);
  return draftFixture(root, layout);
}

type Write = () => Promise<unknown>;

async function interruptRename(
  reject: (destination: string) => boolean,
  action: Write,
) {
  const rename = fs.rename;
  const failure = new Error("interrupted draft write");
  fs.rename = async (source, target) => {
    if (reject(String(target))) throw failure;
    return rename(source, target);
  };
  try {
    await assert.rejects(action(), (error) => error === failure);
  } finally {
    fs.rename = rename;
  }
}

export function interruptDraftWrite(destination: string, action: Write) {
  return interruptRename((target) => target === destination, action);
}

/** Stop after the admitted raw checkpoint and before the projected checkpoint. */
export function interruptDraftAfterRaw(action: Write) {
  let checkpoints = 0;
  return interruptRename(
    (target) =>
      path.basename(path.dirname(target)) === "checkpoints" &&
      ++checkpoints === 2,
    action,
  );
}

export const surfaceDisposition = ({
  id,
  disposition,
}: {
  id: string;
  disposition: string;
}) => ({ id, disposition });

export async function snapshotFiles(
  directory: string,
): Promise<[string, Buffer][]> {
  const files: [string, Buffer][] = [];
  for (const entry of await fs.readdir(directory, { withFileTypes: true })) {
    const filename = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...(await snapshotFiles(filename)));
    else files.push([filename, await fs.readFile(filename)]);
  }
  return files.sort(([left], [right]) => left.localeCompare(right));
}
