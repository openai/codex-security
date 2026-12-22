import { nodeErrorCode } from "./record.js";
import { randomUUID } from "node:crypto";
import { rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
  severityClassificationSchema,
  type SeverityClassification,
  type SeverityClassificationBinding,
  type SeverityClassificationCheckpoint,
} from "./classify-severity.js";
import type { ScanSeverityClassification } from "./classify-scan-severity.js";
import { z } from "zod";
import { CodexSecurityError } from "./errors.js";
import {
  canonicalizeModelSafePath,
  bundledPluginRoot,
  codexSecurityStateDirectory,
  workbenchEnvironment,
  requireOutputOutsideRepository,
  runWorkbench,
  type WorkbenchCommandOptions,
} from "./runtime.js";

const fields = severityClassificationSchema.shape;
const binding = {
  assessedAt: fields.assessedAt,
  classificationRuns: fields.classificationRuns.nullable(),
  rubricSha256: fields.rubricSha256,
  knowledgeBaseSha256: fields.knowledgeBaseSha256,
};
const { findingId, inputSha256 } = fields.assessments.element.shape;
// Stale decisions are discarded, but their digests still guard concurrent writes.
const storedRows = z.array(
  z.looseObject({ ...binding, findingId, inputSha256 }),
);
const savedClassification = z.object({
  ...binding,
  scanId: z.string(),
  findingIds: z.array(findingId),
  rubric: z
    .object({
      sha256: fields.rubricSha256,
      revision: fields.rubricRevision,
      pending: z.boolean().optional(),
    })
    .nullish(),
  assessments: storedRows,
});

/** @internal */
export class SeverityStore {
  private readonly reviewId = randomUUID();
  private options?: Promise<WorkbenchCommandOptions>;

  constructor(
    private readonly environment: NodeJS.ProcessEnv,
    private readonly scanDirectory: string,
    private readonly signal?: AbortSignal,
    private readonly protectedRoots: readonly string[] = [],
  ) {}

  checkpoint(
    scanId: string,
    findingIds: string[],
    reprocess: boolean,
  ): SeverityClassificationCheckpoint {
    const previousInputs = new Map<string, string>();
    return {
      load: async (result) => {
        const response = await this.run("severity-classification", {
          action: "begin",
          reprocess,
          scanId,
          findingIds,
          assessedAt: result.assessedAt,
          classificationRuns: result.classificationRuns,
          rubricSha256: result.rubricCheckpointSha256,
          rubric: {
            reviewId: this.reviewId,
            sha256: result.rubricSha256,
            revision: result.rubricRevision,
          },
          knowledgeBaseSha256: result.knowledgeBaseSha256,
        });
        const stored = storedRows.parse(response["assessments"]);
        const matched = matchingClassification(stored, findingIds, result);
        previousInputs.clear();
        for (const row of stored)
          previousInputs.set(row.findingId, row.inputSha256);
        return matched.assessments;
      },
      save: async (finding, assessment, result) => {
        await this.run("severity-classification", {
          action: "save",
          reviewId: this.reviewId,
          scanId,
          finding,
          previousInputSha256: previousInputs.get(finding.findingId) ?? null,
          assessment: {
            ...assessment,
            classificationRuns: result.classificationRuns,
            rubricSha256: result.rubricCheckpointSha256,
            knowledgeBaseSha256: result.knowledgeBaseSha256,
          },
        });
      },
    };
  }

  async finish(result: ScanSeverityClassification): Promise<void> {
    const temporary = join(
      this.scanDirectory,
      `.severity-classification-${randomUUID()}.json`,
    );
    try {
      await writeFile(temporary, `${JSON.stringify(result, null, 2)}\n`, {
        flag: "wx",
        mode: 0o600,
        signal: this.signal,
      });
      this.signal?.throwIfAborted();
      await this.run("severity-classification", {
        action: "finish",
        scanId: result.scanId,
        reviewId: this.reviewId,
        temporary,
      });
    } finally {
      await rm(temporary, { force: true });
    }
  }

  async read(scanId: string): Promise<SeverityClassification | undefined> {
    try {
      await stat(
        join(
          codexSecurityStateDirectory(this.environment),
          "workbench.sqlite3",
        ),
      );
    } catch (error) {
      if (nodeErrorCode(error) === "ENOENT") return undefined;
      throw error;
    }
    const response = await this.run("read-severity-classification", { scanId });
    if (!Object.keys(response).length) return undefined;
    const saved = savedClassification.parse(response);
    if (saved.scanId !== scanId)
      throw new CodexSecurityError(
        "Severity classification belongs to another scan.",
      );
    const { rubric, findingIds } = saved;
    const result = matchingClassification(saved.assessments, findingIds, {
      schemaVersion: 1,
      assessedAt: saved.assessedAt,
      classificationRuns: saved.classificationRuns ?? undefined,
      rubricSha256: rubric?.sha256 ?? saved.rubricSha256,
      ...(rubric?.revision === undefined
        ? {}
        : { rubricRevision: rubric.revision }),
      rubricCheckpointSha256: saved.rubricSha256,
      knowledgeBaseSha256: saved.knowledgeBaseSha256,
    });
    if (rubric?.pending || result.assessments.length !== findingIds.length) {
      throw new CodexSecurityError(
        "Severity classification is incomplete or its inputs changed. Rerun classify-severity before publishing.",
      );
    }
    return result;
  }

  private async run(command: string, input: object) {
    return runWorkbench(
      await (this.options ??= this.resolveOptions()),
      [command],
      JSON.stringify(input),
    );
  }

  private async resolveOptions(): Promise<WorkbenchCommandOptions> {
    const environment = workbenchEnvironment(this.environment);
    requireOutputOutsideRepository(
      this.scanDirectory,
      await canonicalizeModelSafePath(environment.CODEX_SECURITY_STATE_DIR),
      "runtime",
    );
    return {
      pluginRoot: await bundledPluginRoot(),
      environment,
      protectedRoot: [this.scanDirectory, ...this.protectedRoots],
      signal: this.signal,
      failureMessage: "Could not access severity assessments",
    };
  }
}

function matchingClassification(
  stored: z.infer<typeof storedRows>,
  findingIds: string[],
  { rubricCheckpointSha256, ...result }: SeverityClassificationBinding,
): SeverityClassification {
  const remaining = new Set(findingIds);
  if (
    remaining.size !== findingIds.length ||
    stored.some((row) => !remaining.delete(row.findingId))
  )
    throw new CodexSecurityError(
      "Unexpected or duplicate finding ID in severity classification.",
    );
  return severityClassificationSchema.parse({
    ...result,
    assessments: stored
      .filter(
        (row) =>
          (row.classificationRuns ?? undefined) === result.classificationRuns &&
          row.rubricSha256 === rubricCheckpointSha256 &&
          row.knowledgeBaseSha256 === result.knowledgeBaseSha256,
      )
      .map(
        ({
          assessedAt: _assessedAt,
          classificationRuns: _runs,
          rubricSha256: _rubric,
          knowledgeBaseSha256: _knowledge,
          ...assessment
        }) => assessment,
      ),
  });
}
