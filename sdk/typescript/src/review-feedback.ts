import { z } from "zod";
import { InvalidSubmission } from "./deduplication/review.js";

const failureKind = z.enum([
  "cancelled",
  "permanent_rejection",
  "transient_rejection",
  "invalid_decisions",
  "internal_failure",
  "uncertain_acceptance",
]);
const hostFailure = z.object({
  feedbackVersion: z.literal(1),
  kind: z.string(),
});
const serializableFailure = z.object({
  feedbackVersion: z.literal(1),
  kind: failureKind,
  message: z.string(),
  host: z.object({ code: z.number() }).optional(),
});

/** Per-run policy. Wire framing is fixed before any review can negotiate errors. */
export class ReviewFeedback {
  enabled = false;
  constructor(readonly lineFeedOnly: boolean) {}

  rejection(host: { code: number; message: string; data?: unknown }) {
    const detail = hostFailure.safeParse(host.data).data;
    this.enabled ||= detail !== undefined;
    if (!this.enabled) return;
    const kind =
      failureKind.safeParse(detail?.kind).data ?? "uncertain_acceptance";
    return {
      feedbackVersion: 1,
      kind,
      message: host.message,
      host: { code: host.code, data: host.data },
    };
  }

  validate(check: (value: unknown) => void, value: unknown) {
    try {
      check(value);
      return { valid: true };
    } catch (error) {
      if (!(error instanceof InvalidSubmission)) throw error;
      return { valid: false, failure: this.failure(error).data };
    }
  }

  failure(error: unknown) {
    const invalid = error instanceof InvalidSubmission;
    const message = error instanceof Error ? error.message : "Review failed.";
    return {
      code: invalid ? -32602 : -32603,
      data: {
        feedbackVersion: 1,
        kind: invalid ? "invalid_decisions" : "internal_failure",
        message:
          invalid && error.detail ? `${message} ${error.detail}` : message,
      },
    };
  }

  transportError(code: number, message: string, outstanding: boolean) {
    if (!this.enabled && !(this.lineFeedOnly && code === -32000 && outstanding))
      return undefined;
    const kind =
      code === -32800
        ? "cancelled"
        : outstanding
          ? "uncertain_acceptance"
          : "internal_failure";
    return { feedbackVersion: 1, kind, message };
  }

  // Keep the host's code and outcome even if its nested diagnostics cannot be encoded.
  withoutDiagnostics(data: unknown) {
    return serializableFailure.safeParse(data).data;
  }
}
