import { hash } from "node:crypto";
import { readFile, rm } from "node:fs/promises";
import { z } from "zod";
import {
  continuumClient,
  continuumFindingId,
  singleRepositorySource,
  type ContinuumRequest,
} from "./continuum-collector.js";
import { readHostedGitRemotes } from "./hosted-git-remotes.js";
import { hostedRepositoryMatches } from "./hosted-git-repository.js";
import type { ValidationProviderContext } from "./validation-provider.js";
import { submissionState } from "./validation-batch.js";
import { writeAtomicJson } from "./publication-state.js";
import { gitMarkerRoot, nullIfMissingFile } from "./targets.js";

const receipt = z.object({
  findingId: continuumFindingId,
  findingArn: z.string(),
});
const accepted = receipt.extend({ time: z.int() });
const pending = z.object({
  ocsfDocument: z.object({ time: z.int() }),
});

export type ContinuumReceipt = z.infer<typeof receipt> & { submittedAt: Date };

/** Verify the target once per batch, before transferring any findings. */
export async function prepareContinuumSubmissions(
  request: ContinuumRequest,
  environmentId: string,
  { repositoryPath, signal, checkSubmissionTarget }: ValidationProviderContext,
) {
  const { repository, roots, receiptFor } = await submissionState(
    "continuum",
    repositoryPath,
    signal,
  );
  if ((await gitMarkerRoot(repository, signal, "nearest")) !== repository) {
    throw new Error(
      "Continuum validation requires a scan of the Git repository root.",
    );
  }
  const client = continuumClient(environmentId, request);
  const environment = await client.getEnvironment();
  const arn = z.string().parse(environment["environmentArn"]);
  if (!arn.endsWith(`:environments/${environmentId}`)) {
    throw new Error("Continuum returned a different environment.");
  }
  const source = await singleRepositorySource(
    environment,
    client.getIntegration,
  );
  if (!source.gitOnly)
    throw new Error(
      "Continuum validation requires a single Git source to match submitted file paths.",
    );
  const remotes = await readHostedGitRemotes(
    repository,
    roots,
    process.env,
    signal,
  );
  if (!remotes?.some((remote) => hostedRepositoryMatches(source, remote))) {
    throw new Error(
      `The Continuum repository ${source.url} does not match the scan checkout.`,
    );
  }
  let checked: Promise<void> | undefined;
  return async (
    document: Record<string, unknown>,
    now: Date,
  ): Promise<ContinuumReceipt> => {
    const file = receiptFor(arn, source.url, { ...document, time: 0 });
    return file.locked(async () => {
      const saved = await readFile(file.path, "utf8").catch(nullIfMissingFile);
      let result: z.infer<typeof accepted>;
      if (saved != null) result = accepted.parse(JSON.parse(saved));
      else {
        // Share the expensive scan snapshot check across new and replayed
        // requests. Accepted receipts can still be polled after a commit.
        if (checkSubmissionTarget)
          await (checked ??= checkSubmissionTarget(signal));
        const raw = await readFile(file.requestPath, "utf8").catch(
          nullIfMissingFile,
        );
        // AWS replays a token only with the identical document, including its time.
        const time =
          raw == null
            ? now.getTime()
            : pending.parse(JSON.parse(raw)).ocsfDocument.time;
        const ocsfDocument = { ...document, time };
        const clientToken = hash("sha256", JSON.stringify([file.key, time]));
        const input = { environmentId, clientToken, ocsfDocument };
        if (raw != null && raw !== JSON.stringify(input))
          throw new Error(
            "The saved Continuum request does not match this finding.",
          );
        if (raw == null) await writeAtomicJson(file.requestPath, input);
        const response = await request("create-code-finding", [
          "--cli-input-json",
          "file://" + file.requestPath,
        ]);
        result = { ...receipt.parse(response), time };
      }
      const { time, findingArn, findingId } = result;
      if (findingArn !== arn + "/code-findings/" + findingId)
        throw new Error(
          "Continuum returned a finding for a different environment.",
        );
      if (saved == null) await writeAtomicJson(file.path, result);
      await rm(file.requestPath, { force: true });
      return { findingArn, findingId, submittedAt: new Date(time) };
    });
  };
}
