import { hash } from "node:crypto";
import { readFile, realpath, rm } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { errorMessage } from "./errors.js";
import { ScannerHttpError } from "./hosted-scanner-http.js";
import { commandGitProtectionRoots } from "./local-git-metadata.js";
import { withPublicationLock, writeAtomicJson } from "./publication-state.js";
import { isRecord } from "./record.js";
import {
  canonicalConfigPath,
  codexSecurityStateDirectory,
  requireOutputOutsideRepositories,
} from "./runtime.js";
import { nullIfMissingFile } from "./targets.js";
import type {
  TenzaiValidationContext,
  TenzaiValidationOptions,
} from "./tenzai-validation-provider.js";
import type { tenzaiConnection } from "./tenzai-api.js";
import type { ValidationProviderAssessment } from "./validation-provider.js";

const testId = z.guid().toLowerCase();
const receipt = z.object({
  testId,
  submittedAt: z.iso.datetime(),
  orgId: z.string().optional(),
});
export type TenzaiReceipt = z.infer<typeof receipt>;

function uncertain(path: string) {
  return `Tenzai may have accepted this test. Check the application before removing ${path} to authorize another paid test.`;
}

async function readReceipt(path: string, orgId?: string) {
  const saved = await readFile(path, "utf8").catch(nullIfMissingFile);
  if (saved == null) return;
  const data: unknown = JSON.parse(saved);
  if (isRecord(data) && data["pending"] === true)
    throw new Error(uncertain(path));
  const previous = receipt.parse(data);
  if ((previous.orgId || undefined) !== orgId)
    throw new Error(
      "Restore the original TENZAI_ORG_ID before resuming this test.",
    );
  return previous;
}

/** Serialize paid submissions per claim. Polling outside the lock must check for a replacement. */
export async function tenzaiSubmissions(
  api: ReturnType<typeof tenzaiConnection>,
  applicationId: string,
  {
    environment = process.env,
    stateDirectory = codexSecurityStateDirectory(environment),
  }: TenzaiValidationOptions,
  context: TenzaiValidationContext,
  now: () => Date,
) {
  const selected =
    context.selectedOccurrences && new Map(context.selectedOccurrences);
  const { checkOccurrence } = context;
  const { signal, orgId } = api;
  const repository = await realpath(context.repositoryPath);
  const state = await canonicalConfigPath(
    join(stateDirectory, "tenzai-submissions"),
  );
  const roots = await commandGitProtectionRoots(
    repository,
    environment,
    signal,
  );
  requireOutputOutsideRepositories([repository, ...roots], state, "state");

  return async (
    { itemId, lead }: { itemId: string; lead: object },
    refresh: (
      previous: TenzaiReceipt,
    ) => Promise<ValidationProviderAssessment | undefined>,
  ) => {
    // Keep the existing key so a changed organization cannot silently start a new test.
    const key = hash(
      "sha256",
      JSON.stringify([api.origin, applicationId, repository, itemId, lead]),
    );
    const path = join(state, `${key}.receipt.json`);
    const read = () => readReceipt(path, orgId);
    const accepted: TenzaiReceipt & {
      assessment?: ValidationProviderAssessment;
    } = await withPublicationLock(state, key, signal, async () => {
      const previous = await read();
      const approved = selected?.get(itemId);
      if (previous) {
        if (approved !== previous.testId) return previous;
        const assessment = await refresh(previous);
        if (!assessment?.record?.restartRequired)
          return { ...previous, assessment };
      } else if (approved !== undefined) {
        throw new Error(
          "No matching Tenzai submission. Restore the original host state, destination and finding before retrying.",
        );
      }

      if (!checkOccurrence || (selected && !selected.has(itemId)))
        throw new Error(
          "Select a saved finding with codex-security validate --scan before starting a paid Tenzai test.",
        );
      const submittedAt = now().toISOString();
      // There is no idempotency key. A lost response must block another POST.
      await writeAtomicJson(path, { pending: true, submittedAt });
      let sending = false;
      try {
        await checkOccurrence(signal, itemId);
        signal?.throwIfAborted();
        sending = true;
        const created = await api.call(
          `/v1/applications/${applicationId}/tests`,
          { profileConfig: lead },
        );
        const saved = {
          testId: z.object({ id: testId }).parse(created).id,
          submittedAt,
          orgId,
        };
        await writeAtomicJson(path, saved);
        return saved;
      } catch (error) {
        const rejected =
          error instanceof ScannerHttpError &&
          error.status >= 400 &&
          error.status < 500 &&
          error.status !== 408;
        if (!sending || rejected) {
          if (previous) await writeAtomicJson(path, previous);
          else await rm(path);
          throw error;
        }
        throw new Error(`${errorMessage(error)} ${uncertain(path)}`, {
          cause: error,
        });
      }
    });
    return {
      ...accepted,
      isCurrent: async () => (await read())?.testId === accepted.testId,
    };
  };
}
