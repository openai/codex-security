import { type FileVersions, openScanReadRoot } from "../scan-read-root";
import { hash } from "node:crypto";
import { posix } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import {
  readScan,
  remediationCheckoutSnapshot,
  requireMatchingPatchDigest,
} from "./remediation-checkout";
import {
  changed,
  versionedCredential,
  requireOpen,
  requireRequest,
  type Attempt,
} from "./remediation-requests";
import { remediationState } from "./remediation-options";
import {
  appliedDigest,
  applyNotRecorded,
  validateNewPatch,
} from "./reviewed-patch";
import { prepareReviewedPatch } from "./save-reviewed-patch";
import { optionalText, stripScanText } from "./scan-text";

export const workerUpdate = versionedCredential.extend({
  state: remediationState,
  assignedFinding: z.boolean().optional(),
  summary: z.string().optional(),
  verificationSummary: z.string().optional(),
  baseRevision: z.string().optional(),
  patchPath: z.string().optional(),
  patchDigest: z.string().optional(),
  patchStdin: z.boolean().optional(),
  patchBase64: z.string().optional(),
});
type Update = z.infer<typeof workerUpdate>;
const transitions: Record<Update["state"], [string | null, string[]]> = {
  generated: ["generate", ["requested", "generated", "failed"]],
  applied: ["apply", ["generated", "applied", "failed"]],
  verifying: ["verify", ["applied", "verifying", "verified", "failed"]],
  verified: ["verify", ["verifying", "verified", "failed"]],
  failed: [null, ["requested", "generated", "applied", "verifying", "failed"]],
};

function transition(current: Attempt, state: Update["state"]) {
  const [action, allowed] = transitions[state];
  if (!allowed.includes(current.state))
    throw new Error(
      `Finding remediation cannot move from ${current.state} to ${state}.`,
    );
  if (action && current.pending_action === null) {
    const prior = remediationState.validate(current.state)
      ? transitions[current.state][0]
      : undefined;
    if (current.state !== "failed" && action !== prior)
      throw new Error(
        `Request ${action} before recording remediation state ${state}.`,
      );
  } else if (action && action !== current.pending_action)
    throw new Error(
      `Pending remediation action ${current.pending_action} cannot record state ${state}.`,
    );
  return action;
}

function metadata(
  current: Attempt,
  request: Update,
  bytes: Buffer | undefined,
) {
  let path = request.patchPath;
  let digest = request.patchDigest;
  if (bytes) {
    if (
      request.state !== "generated" ||
      path !== undefined ||
      digest !== undefined
    )
      throw new Error(
        "Supply patch only for generation, without a patch path or digest.",
      );
    if (!/^[a-zA-Z0-9._-]+$/u.test(request.occurrenceId)) return;
    path =
      current.patch_path ??
      `artifacts/remediation/${request.occurrenceId}/${request.requestId}/${request.actionToken}.patch`;
    digest = "sha256:" + hash("sha256", bytes);
  } else {
    if (path !== undefined) {
      if ([...path].length > 4096)
        throw new Error("Text value must be no longer than 4096 characters.");
      if (
        !stripScanText(path) ||
        path.includes("\\") ||
        posix.isAbsolute(path) ||
        path.split("/").includes("..")
      )
        throw new Error("Patch path must identify a scan-local regular file.");
      path = posix.normalize(path);
    }
    if (digest !== undefined) {
      digest = optionalText(digest, 71) ?? "";
      if (!/^sha256:[0-9a-f]{64}$/u.test(digest))
        throw new Error(
          "patch-digest must use sha256:<64 lowercase hex characters>.",
        );
    }
  }
  if (
    path !== undefined &&
    current.patch_path !== null &&
    path !== current.patch_path
  )
    throw new Error(
      "A remediation attempt cannot replace its reviewed patch path.",
    );
  if (
    digest !== undefined &&
    current.patch_digest !== null &&
    digest !== current.patch_digest
  )
    throw new Error(
      "A remediation attempt cannot replace its reviewed patch digest.",
    );
  return {
    path: path ?? current.patch_path,
    digest: digest ?? current.patch_digest,
  };
}

export async function prepareWorker(
  database: DatabaseSync,
  scanId: string,
  request: Update,
) {
  const { state, requestId, occurrenceId, expectedVersion, actionToken } =
    request;
  const summary = optionalText(request.summary, 2400);
  const verification = optionalText(request.verificationSummary, 2400);
  requireOpen(database, occurrenceId);
  const current = requireRequest(database, request);
  if (current.version !== expectedVersion) throw new Error(changed);
  if (current.pending_action_claim_token === null)
    throw new Error(
      "This remediation attempt does not have an owned pending host request.",
    );
  if (current.pending_action_claim_token !== actionToken)
    throw new Error(
      "This remediation host request is owned by a different action token.",
    );
  const action = transition(current, state);
  if (Boolean(request.patchStdin) !== (request.patchBase64 !== undefined))
    return;
  const bytes =
    request.patchBase64 !== undefined
      ? Buffer.from(request.patchBase64, "base64")
      : undefined;
  if (bytes && bytes.toString("base64") !== request.patchBase64) return;
  const patch = metadata(current, request, bytes);
  if (!patch) return;
  if (state === "failed" && patch.path && current.patch_path === null) {
    // Check newly supplied paths. A recorded artifact may itself be unavailable.
    const root = openScanReadRoot(readScan(database, scanId).directory, true);
    try {
      if (!root.hasFile(patch.path))
        throw new Error("Patch path must identify a scan-local regular file.");
    } finally {
      root.close();
    }
  }
  const base = optionalText(request.baseRevision, 512);
  if (
    (action === "apply" || action === "verify") &&
    base !== current.base_revision
  )
    throw new Error(
      "The remediation base revision changed. Regenerate the patch before applying it.",
    );
  const versions: FileVersions = new Map();
  let replay = current.replay_paths_json;
  if (action === "generate" || action === "verify") {
    const generate = action === "generate";
    const reviewed =
      bytes ??
      (await requireMatchingPatchDigest(
        database,
        scanId,
        patch.path,
        patch.digest,
        generate ? versions : undefined,
      ));
    if (
      !(await remediationCheckoutSnapshot(
        database,
        scanId,
        current.base_revision,
        generate ? current.base_content_digest : current.applied_content_digest,
        generate ? null : replay,
      ))
    )
      return;
    if (generate) {
      if (!reviewed) return;
      replay = validateNewPatch(database, scanId, reviewed);
    }
  }
  if (state === "verified" && !verification)
    throw new Error("Verified remediation requires a verification summary.");
  const applied =
    action === "apply"
      ? await appliedDigest(database, scanId, current, versions)
      : current.applied_content_digest;
  if (applied === undefined) return;

  return {
    // Replay and rendering can outlive the patch we read. Check its name
    // and version just before commit, even for a response without a preview.
    verifyPatch() {
      if (!versions.size) return;
      try {
        const { directory } = readScan(database, scanId);
        const root = openScanReadRoot(directory, true, versions);
        try {
          root.verifyOutputs();
        } finally {
          root.close();
        }
      } catch (cause) {
        if (action === "apply") applyNotRecorded(cause);
        throw cause;
      }
    },
    record(time: string) {
      requireOpen(database, occurrenceId);
      const result = database
        .prepare(
          `
        UPDATE finding_remediation_attempts
        SET state=:state, version=version+1, patch_path=:path, patch_digest=:digest,
          applied_content_digest=:applied, replay_paths_json=:replay,
          pending_action=CASE WHEN :state IN ('verifying','failed') THEN pending_action END,
          pending_action_claimed_at=CASE WHEN :state='verifying' THEN pending_action_claimed_at END,
          pending_action_claim_token=CASE WHEN :state='verifying' THEN pending_action_claim_token END,
          pending_action_delivered_at=CASE WHEN :state='verifying' THEN pending_action_delivered_at END,
          summary=CASE WHEN state='failed' AND :state!='failed' THEN :summary ELSE coalesce(:summary,summary) END,
          verification_summary=coalesce(:verification,verification_summary),updated_at=:time
        WHERE request_id=:requestId AND occurrence_id=:occurrenceId
          AND version=:expectedVersion AND pending_action_claim_token=:actionToken
      `,
        )
        .run({
          state,
          ...patch,
          applied,
          replay,
          summary,
          verification,
          time,
          requestId,
          occurrenceId,
          expectedVersion,
          actionToken,
        });
      if (result.changes !== 1) throw new Error(changed);
    },
    publication: bytes
      ? await prepareReviewedPatch(
          database,
          scanId,
          patch.path!,
          bytes,
          current.patch_path !== null,
        )
      : undefined,
  };
}
