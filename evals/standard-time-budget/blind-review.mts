import { randomUUID } from "node:crypto";

interface Delivery {
  visibleMs: number;
  finding: {
    title: string;
    locations: { path: string; startLine: number; endLine?: number | null }[];
  };
}

interface Arm {
  armId: string;
  deliveries: Delivery[];
}

interface Decision {
  id: string;
  issueId: string;
  confirmed: boolean;
  reviewMinutes: number;
}

function nonempty(value: string) {
  return typeof value === "string" && value.trim().length > 0;
}

/** One matched revision per packet. Keep the key with the evaluator. */
export function prepareReview(
  arms: Arm[],
  deadlineMs: number,
  reviewThroughMs = deadlineMs,
) {
  if (!Number.isFinite(deadlineMs) || deadlineMs < 0)
    throw new Error("Expected a nonnegative review deadline.");
  if (!Number.isFinite(reviewThroughMs) || reviewThroughMs < deadlineMs)
    throw new Error("The review window must cover the delivery deadline.");
  const seen = new Set<string>();
  const packet: (Delivery["finding"] & { id: string })[] = [];
  const key = arms.map(({ armId, deliveries }) => {
    if (!nonempty(armId) || seen.has(armId))
      throw new Error("Each arm needs a distinct ID.");
    seen.add(armId);
    const items = deliveries.flatMap(({ visibleMs, finding }, index) => {
      if (!Number.isFinite(visibleMs) || visibleMs < 0)
        throw new Error("Expected elapsed time to first visibility.");
      if (visibleMs > reviewThroughMs) return [];
      const id = randomUUID();
      const { title, locations } = finding;
      if (!nonempty(title)) throw new Error("Expected a finding title.");
      packet.push({
        id,
        title,
        locations: locations.map(({ path, startLine, endLine }) => {
          if (
            !nonempty(path) ||
            !Number.isInteger(startLine) ||
            startLine < 1 ||
            (endLine != null &&
              (!Number.isInteger(endLine) || endLine < startLine))
          )
            throw new Error("Invalid finding location.");
          return { path, startLine, endLine };
        }),
      });
      return [{ id, index, visibleMs }];
    });
    return { armId, items };
  });

  // Random IDs also give a stable display order unrelated to arm or arrival.
  packet.sort((a, b) => a.id.localeCompare(b.id));
  return { packet, key };
}

/** Join only after the reviewer has locked a decision for every item. */
export function adjudicate(
  key: ReturnType<typeof prepareReview>["key"],
  decisions: Decision[],
) {
  const pending = new Map<string, Decision>();
  const verdicts = new Map<string, boolean>();
  for (const decision of decisions) {
    const { id, issueId, confirmed, reviewMinutes } = decision;
    if (pending.has(id)) throw new Error("Duplicate review ID.");
    if (
      !nonempty(issueId) ||
      typeof confirmed !== "boolean" ||
      !Number.isFinite(reviewMinutes) ||
      reviewMinutes < 0
    )
      throw new Error("Incomplete review decision.");
    if (verdicts.has(issueId) && verdicts.get(issueId) !== confirmed)
      throw new Error("Conflicting decisions for the same issue.");
    verdicts.set(issueId, confirmed);
    pending.set(id, decision);
  }

  const arms = key.map(({ armId, items }) => {
    const reviews = items.map(({ id, visibleMs }) => {
      const decision = pending.get(id);
      if (!decision) throw new Error("Missing review decision.");
      pending.delete(id);
      const { issueId, confirmed, reviewMinutes } = decision;
      return { issueId, confirmed, visibleMs, reviewMinutes };
    });
    return { armId, reviews };
  });
  if (pending.size) throw new Error("Unknown review ID.");
  return arms;
}
