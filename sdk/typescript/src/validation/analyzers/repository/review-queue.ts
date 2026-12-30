import { dependencyRecordHash } from "../../record-hash.js";
import { text, digest } from "../../schemas.js";
import {
  bindReceiptSelections,
  dependencyCitationRangeSchema,
  dependencyReceiptSelectionSchema,
} from "../../evidence.js";
import { z } from "zod";
import type { LedgerEntry, Premise } from "./claim-schemas.js";
import type { DependencyAttemptStore } from "../../attempt-store.js";
import { readDependencySourceCitation } from "../../source-identity.js";
import { CodexSecurityError, errorMessage } from "../../../errors.js";
import type { Claim } from "./claims.js";
import type { ReceiptLookup } from "../../evidence-sources.js";

export const reviewSchema = z.strictObject({
  decisions: z.array(
    z.strictObject({
      id: text,
      revision: z.number().int().positive(),
      hash: text,
      approved: z.boolean(),
      evidenceKeys: z
        .array(text)
        .describe(
          "Choose only the source, receipt or approved premise IDs that decided this claim. Use [] for a coverage-only decision.",
        ),
      reason: text,
    }),
  ),
});

export type Decision = z.infer<typeof reviewSchema>["decisions"][number];

export const dependencyPremiseRefSchema = z.strictObject({
  id: text,
  revision: z.int().positive(),
  hash: digest,
});
export type PremiseRef = z.infer<typeof dependencyPremiseRefSchema>;
export function reference({ id, revision, hash }: PremiseRef) {
  return { id, revision, hash };
}
// Callers look up the ID first. Its revision and content hash must both agree.
export function sameRevision(a: PremiseRef, b: PremiseRef) {
  return a.revision === b.revision && a.hash === b.hash;
}
export const premiseKey = ({ id, revision, hash }: PremiseRef) =>
  "claim:" + JSON.stringify([id, revision, hash]);

const submission = z.strictObject({
  id: text.describe(
    "A stable name for this premise, unique within the investigation.",
  ),
  expectedRevision: z
    .int()
    .nonnegative()
    .describe(
      "Use 0 for a new premise or its last revision when correcting it.",
    ),
  scope: text,
  statement: text,
  sources: z.array(dependencyCitationRangeSchema.omit({ commit: true })),
  receiptIds: z.array(text),
  receiptSelections: z.array(dependencyReceiptSelectionSchema).optional(),
  dependencies: z.array(dependencyPremiseRefSchema),
});
export const submitPremisesSchema = z.strictObject({
  claims: z.array(submission).min(1),
});
export const queryClaimsSchema = z.strictObject({
  ids: z.array(text).optional(),
  wait: z.boolean().optional(),
});
export function isReviewClaim(row: LedgerEntry): row is Claim {
  return row.value.kind !== "note";
}

export function claimFinding(value: Claim["value"]) {
  if (value.kind === "use") return value.use;
  if (value.kind === "disposition") return value.disposition;
}

export function claimDependencies({ value }: Claim): PremiseRef[] {
  return value.kind === "premise"
    ? value.dependencies
    : (claimFinding(value)?.premises ?? []);
}

/** An approval is reusable only while the exact claim and all its prerequisites remain current. */
export function currentApproval(
  store: DependencyAttemptStore,
  ref: PremiseRef,
  cache = new Map<string, Decision | undefined>(),
): Decision | undefined {
  const key = premiseKey(ref);
  if (cache.has(key)) return cache.get(key);
  // An unresolved cycle cannot establish an independent premise.
  cache.set(key, undefined);
  const decision = store.get("dependency-review", ref.id);
  if (!decision?.approved || !sameRevision(decision, ref)) return;
  const current = store.claim(ref.id);
  if (
    current &&
    isReviewClaim(current) &&
    sameRevision(current, ref) &&
    claimDependencies(current).every((dep) =>
      currentApproval(store, dep, cache),
    )
  ) {
    cache.set(key, decision);
    return decision;
  }
}

export function premiseProblem(
  store: DependencyAttemptStore,
  refs: readonly PremiseRef[],
  cache = new Map<string, Decision | undefined>(),
) {
  const missing = refs.find(
    (ref) =>
      !ref.id.startsWith("premise:") || !currentApproval(store, ref, cache),
  );
  if (missing)
    return "An exact, currently approved premise is required: " + missing.id;
}

export function assertReviewedPremises(
  store: DependencyAttemptStore,
  refs: readonly PremiseRef[],
  cache?: Map<string, Decision | undefined>,
) {
  const problem = premiseProblem(store, refs, cache);
  if (problem) throw new CodexSecurityError(problem);
}

const MAX_REVIEW_BATCHES = 16;
const REVIEW_BATCH_SIZE = 100;

export type RejectClaim = (claim: Claim, reason: string) => void;

export function createPremiseQueue(options: {
  store: DependencyAttemptStore;
  directory: string;
  revision: string;
  signal: AbortSignal;
  records: ReceiptLookup;
  review: (claims: Claim[], reject: RejectClaim) => Promise<void>;
  assertWritable: () => void;
}) {
  const { store, directory, signal, records, revision } = options;
  const pending = new Map<string, Claim>();
  const failures = new Map<string, string>();
  const running = new Map<string, number>();
  const batches = new Set<Promise<void>>();
  const reject: RejectClaim = (claim, reason) => {
    failures.set(premiseKey(claim), reason);
  };
  function schedule() {
    while (pending.size && batches.size < MAX_REVIEW_BATCHES) {
      const batch: Claim[] = [];
      for (const [id, claim] of pending) {
        // A correction waits for its own reviewer, never an unrelated one.
        if (running.has(id)) continue;
        pending.delete(id);
        running.set(id, claim.revision);
        batch.push(claim);
        if (batch.length === REVIEW_BATCH_SIZE) break;
      }
      if (!batch.length) break;
      const task = Promise.resolve()
        .then(() => options.review(batch, reject))
        .catch((error: unknown) => {
          for (const claim of batch) reject(claim, errorMessage(error));
        })
        .finally(() => {
          for (const claim of batch) running.delete(claim.id);
          batches.delete(task);
          schedule();
        });
      batches.add(task);
    }
  }
  async function drain(ids?: string[]) {
    while (
      batches.size &&
      (!ids || ids.some((id) => pending.has(id) || running.has(id)))
    )
      await Promise.race(batches);
  }
  function status(c: Claim, approvals?: Map<string, Decision | undefined>) {
    const base = { ...reference(c), payload: c.value };
    const decision = currentApproval(store, c, approvals);
    if (decision) return { ...base, state: "approved", decision };
    const reason = failures.get(premiseKey(c));
    if (reason !== undefined) return { ...base, state: "rejected", reason };
    const reviewed = store.get("dependency-review", c.id);
    if (reviewed && sameRevision(reviewed, c))
      return {
        ...base,
        state: "rejected",
        reason: reviewed.approved
          ? "A premise changed. Submit current references."
          : reviewed.reason,
      };
    return { ...base, state: "pending" };
  }
  function enqueue(stored: Claim[]) {
    for (const c of stored) {
      if (running.get(c.id) === c.revision || currentApproval(store, c))
        continue;
      failures.delete(premiseKey(c));
      pending.set(c.id, c);
    }
    schedule();
    return stored.map((c) => status(c));
  }
  return {
    drain,
    enqueue,
    status,
    async submit(input: unknown) {
      const { claims } = submitPremisesSchema.parse(input);
      const values = await preparePremises(
        claims,
        directory,
        revision,
        signal,
        records,
      );
      options.assertWritable();
      const stored = store.transaction(() =>
        values.map(({ id, expectedRevision, value }) => {
          assertReviewedPremises(store, value.dependencies);
          if (value.dependencies.some((d) => d.id === id))
            throw new CodexSecurityError("A claim cannot depend on itself.");
          return store.recordClaim(id, value, expectedRevision);
        }),
      );
      return enqueue(stored);
    },
    async query(input: unknown, mayWait = true) {
      const { ids, wait } = queryClaimsSchema.parse(input);
      // A reviewer can be querying the batch it must finish.
      if (wait && mayWait) await drain(ids);
      return store.read(() => {
        const approvals = new Map<string, Decision | undefined>();
        const result = [];
        for (const c of store.claims(ids))
          if (
            isReviewClaim(c) &&
            (c.value.kind === "premise" ||
              c.value.kind === "disposition" ||
              c.id.startsWith("assessment:"))
          )
            result.push(status(c, approvals));
        return result;
      });
    },
  };
}

export async function preparePremises(
  claims: z.infer<typeof submitPremisesSchema>["claims"],
  directory: string,
  revision: string,
  signal: AbortSignal,
  records: ReceiptLookup,
) {
  return Promise.all(
    claims.map(async (c) => {
      const { sources, receiptIds, receiptSelections, dependencies } = c;
      if (
        !sources.length &&
        !receiptIds.length &&
        !receiptSelections?.length &&
        !dependencies.length
      )
        throw new CodexSecurityError(
          "A premise must cite its supporting evidence.",
        );
      // An imported ID predates wrapping, so bind the actual record the premise saw.
      const receiptHashes = Object.fromEntries(
        receiptIds.map((id) => {
          const record = records.get(id);
          if (!record) throw new CodexSecurityError("Unknown premise receipt.");
          return [id, dependencyRecordHash(record)];
        }),
      );
      const boundReceipts = bindReceiptSelections(
        receiptSelections ?? [],
        (id) => records.get(id),
      );
      const verified = await Promise.all(
        sources.map((s) =>
          readDependencySourceCitation(directory, revision, s, signal),
        ),
      );
      return {
        id: "premise:" + c.id.replace(/^premise:/u, ""),
        expectedRevision: c.expectedRevision,
        value: {
          kind: "premise",
          scope: c.scope,
          statement: c.statement,
          sources: verified,
          receiptIds,
          ...(receiptIds.length && { receiptHashes }),
          ...(boundReceipts.length && { boundReceipts }),
          dependencies,
        } satisfies Premise,
      };
    }),
  );
}
