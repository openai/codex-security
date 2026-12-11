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
import type { JsonObject } from "./config.js";
import { gitProtectionRoots } from "./targets.js";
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

/** @internal */
export class SeverityStore {
  private readonly reviewId = randomUUID();
  private options?: Promise<Omit<WorkbenchCommandOptions, "python">>;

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
            pending: true,
            sha256: result.rubricSha256,
            revision: result.rubricRevision,
          },
          knowledgeBaseSha256: result.knowledgeBaseSha256,
        });
        // Even forced reviews must check for concurrent changes before saving.
        const stored = response["assessments"] as JsonObject[];
        for (const row of stored) {
          previousInputs.set(
            row["findingId"] as string,
            row["inputSha256"] as string,
          );
        }
        return reprocess
          ? []
          : matchingClassification(stored, result).assessments;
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
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
      throw error;
    }
    const saved = await this.run("read-severity-classification", { scanId });
    if (saved["scanId"] === undefined) return undefined;
    const rubric = saved["rubric"] as
      | { sha256: string | null; revision?: number; pending?: boolean }
      | null
      | undefined;
    const rubricCheckpointSha256 = saved["rubricSha256"] as string | null;
    const result = matchingClassification(
      saved["assessments"] as JsonObject[],
      {
        schemaVersion: 1,
        assessedAt: saved["assessedAt"] as string,
        classificationRuns: (saved["classificationRuns"] ?? undefined) as
          number | undefined,
        rubricSha256: rubric?.sha256 ?? rubricCheckpointSha256,
        ...(rubric?.revision === undefined
          ? {}
          : { rubricRevision: rubric.revision }),
        rubricCheckpointSha256,
        knowledgeBaseSha256: saved["knowledgeBaseSha256"] as string | null,
      },
    );
    const findingIds = saved["findingIds"] as string[];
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

  private async resolveOptions(): Promise<
    Omit<WorkbenchCommandOptions, "python">
  > {
    const environment = workbenchEnvironment(this.environment);
    requireOutputOutsideRepository(
      this.scanDirectory,
      await canonicalizeModelSafePath(environment.CODEX_SECURITY_STATE_DIR),
      "runtime",
    );
    return {
      pluginRoot: await bundledPluginRoot(),
      environment,
      protectedRoot: [
        this.scanDirectory,
        ...this.protectedRoots,
        ...(await gitProtectionRoots(process.cwd(), this.signal)),
        ...(await gitProtectionRoots(this.scanDirectory, this.signal)),
      ],
      signal: this.signal,
      failureMessage: "Could not access severity assessments",
    };
  }
}

function matchingClassification(
  stored: JsonObject[],
  { rubricCheckpointSha256, ...result }: SeverityClassificationBinding,
): SeverityClassification {
  return severityClassificationSchema.parse({
    ...result,
    assessments: stored
      .filter(
        (row) =>
          (row["classificationRuns"] ?? undefined) ===
            result.classificationRuns &&
          row["rubricSha256"] === rubricCheckpointSha256 &&
          row["knowledgeBaseSha256"] === result.knowledgeBaseSha256,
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
