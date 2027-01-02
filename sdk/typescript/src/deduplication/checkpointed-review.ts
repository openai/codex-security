import type { WorkflowSource } from "../finding-store.js";
import { canonicalDigest, nodeErrorCode } from "../record.js";
import type { JsonObject } from "../config.js";
import { configuredCodexHome } from "../auth.js";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { CodexSecurityError } from "../errors.js";
import type { FindingSearchScope } from "../finding-store.js";
import type { FindingWorkflow } from "../finding-workflow.js";
import { CODEX_EXECUTABLE_VERSION } from "../version.js";
import {
  codexSecurityCredentialHome,
  resolveCodexCommand,
} from "../runtime.js";
import type { CodexReview, CodexReviewRunner } from "./codex-review.js";
import {
  reviewSubmissionInstructions,
  sourceReviewInstructions,
} from "./deduplication-prompts.js";
import {
  emitDiagnostic,
  type DeduplicationDiagnosticObserver,
} from "./diagnostics.js";

// Increment when validation or review execution changes without a prompt/schema change.
const REVIEW_CONTRACT_VERSION = 6;

export async function reviewSettingsDigest(
  environment: NodeJS.ProcessEnv,
  modelConfiguration?: JsonObject,
): Promise<string> {
  const homes = new Set([
    configuredCodexHome(environment),
    codexSecurityCredentialHome(environment),
  ]);
  return canonicalDigest({
    configs: await Promise.all(
      [...homes].map(async (home) => {
        try {
          return await readFile(join(home, "config.toml"), "utf8");
        } catch (error) {
          if (nodeErrorCode(error) === "ENOENT") return null;
          throw error;
        }
      }),
    ),
    command: resolveCodexCommand(environment),
    baseUrl: environment["OPENAI_BASE_URL"],
    selectedModel: modelConfiguration?.["model"],
    selectedReasoningEffort: modelConfiguration?.["model_reasoning_effort"],
  });
}

export class CheckpointedReviewRunner {
  constructor(
    private readonly workflow: FindingWorkflow,
    private readonly runner: Pick<CodexReviewRunner, "run">,
    private readonly source: WorkflowSource,
    private readonly scope: FindingSearchScope,
    private readonly settingsDigest?: string,
    private readonly onDiagnostic?: DeduplicationDiagnosticObserver,
  ) {}

  async assertSourceUnchanged(): Promise<void> {
    const current = await this.workflow.sourceSnapshot(this.source.repository, {
      privateStatePaths: this.source.privateStatePaths ?? [],
    });
    if (canonicalDigest(current) !== canonicalDigest(this.source))
      throw new CodexSecurityError(
        "Source changed during deduplication. Restart the workflow to review the changed inputs.",
      );
  }

  async run<T>(review: CodexReview<T>): Promise<T> {
    const binding = {
      version: REVIEW_CONTRACT_VERSION,
      codexVersion: CODEX_EXECUTABLE_VERSION,
      source: this.source,
      scope: this.scope,
      stage: review.stage,
      model: review.model,
      effort: review.effort,
      settingsDigest: this.settingsDigest,
      promptDigest: canonicalDigest([
        reviewSubmissionInstructions,
        sourceReviewInstructions,
        review.prompt,
      ]),
      contractDigest: canonicalDigest(review.schema),
    };
    const key = canonicalDigest(binding);
    const saved = await this.workflow.getReview(key);
    if (saved !== null) {
      const result = review.validate(saved);
      emitDiagnostic(this.onDiagnostic, {
        event: "review.reused",
        stage: review.stage,
        model: review.model,
        effort: review.effort,
        details: { reviewKey: key },
      });
      return result;
    }
    const result = review.validate(await this.runner.run(review));
    await this.assertSourceUnchanged();
    await this.workflow.saveReview(key, binding, result);
    return result;
  }
}
