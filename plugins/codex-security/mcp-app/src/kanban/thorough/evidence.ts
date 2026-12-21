import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import type { z } from "zod";
import type { Entry, Inventory } from "./contracts.ts";
import { source } from "./inventory.ts";
import {
  assumptionDiscoveryReceipt,
  challengeDecision,
  discoveryReceipt,
  model,
} from "./schemas.ts";
import type { challengeTask } from "./board-plan.ts";
import type { Assumption } from "./schemas.ts";
import type { attack, delivery, evidence, validation } from "./schemas.ts";

function deliveredBytes(bytes: Buffer, pages: z.infer<typeof delivery>) {
  const spans: [number, number][] = [];
  for (const { startByte, endByte, sha256: digest } of pages.toSorted(
    (a, b) => a.startByte - b.startByte,
  )) {
    if (
      startByte > endByte ||
      endByte > bytes.length ||
      digest !== sha256(bytes.subarray(startByte, endByte))
    )
      throw Error("Source reader delivery differs from pinned bytes.");
    const last = spans.at(-1);
    if (last && startByte <= last[1]) last[1] = Math.max(last[1], endByte);
    else spans.push([startByte, endByte]);
  }
  // Even an empty file requires one observed read.
  return (view: Buffer) => {
    const start = view.byteOffset - bytes.byteOffset;
    if (!spans.some(([a, b]) => a <= start && b >= start + view.length))
      throw Error(
        "Use read_source to read all pages before claiming coverage.",
      );
  };
}
// One index per audit. A blob cache with repository-wide retention would
// make reconciliation memory proportional to total source bytes.
export class Evidence {
  readonly inv: Inventory;
  readonly files: Map<string, Entry>;
  readonly paths: Map<string, Entry>;
  constructor(inv: Inventory) {
    this.inv = inv;
    this.files = new Map(inv.files.map((e) => [e.key, e]));
    this.paths = new Map(
      inv.files.filter((e) => !e.unsupported).map((e) => [e.path, e]),
    );
  }

  async citations(items: z.infer<typeof evidence>) {
    const groups = Map.groupBy(items, (item) => item.path);
    for (const [path, anchors] of groups) {
      const entry = this.paths.get(path);
      if (!entry)
        throw Error(
          "Citation outside reviewable source: " + JSON.stringify(path),
        );
      const view = lineView(await source(this.inv, entry));
      for (const a of anchors) {
        if (!view(a.start, a.end).includes(Buffer.from(a.quote)))
          throw Error("Citation does not match source at " + path);
      }
    }
  }

  async model(value: unknown) {
    const result = model.parse(value);
    if (
      !result.evidence.length &&
      this.inv.files.some((e) => !e.unsupported && e.lines)
    )
      throw Error("A threat model must cite available source.");
    await this.citations(result.evidence);
    return result;
  }

  async review(entry: Entry, value: unknown) {
    const result: z.infer<typeof discoveryReceipt> & {
      assumptions?: Assumption[];
    } = this.inv.plan.assumptionPolicy
      ? assumptionDiscoveryReceipt.parse(value)
      : discoveryReceipt.parse(value);
    const bytes = await source(this.inv, entry);
    if (
      result.path !== entry.path ||
      result.blob !== entry.oid ||
      result.sha256 !== sha256(bytes)
    )
      throw Error("Review identifies a different source file.");
    const view = lineView(bytes);
    // Deferred reviews may return partial evidence. They receive no full-file credit.
    const partial = result.deferred.length > 0;
    const requireDelivery = deliveredBytes(bytes, result.delivery);
    if (!partial) requireDelivery(bytes);
    let next = 1;
    for (const r of result.ranges) {
      if (r.start < next || (!partial && r.start !== next))
        throw Error("Overlapping or missing source ranges.");
      const range = view(r.start, r.end);
      if (partial) requireDelivery(range);
      if (r.sha256 !== sha256(range))
        throw Error("Range digest does not match source bytes.");
      next = r.end + 1;
    }
    if (!partial && next !== entry.lines + 1)
      throw Error("Review did not reach the end of the file.");
    const remaining = new Set(entry.functions.map((f) => f.id));
    for (const f of result.functions) {
      if (!remaining.delete(f.id)) throw Error("Unknown or repeated function.");
      const [start, end] = f.id.split(":").map(Number);
      const span = bytes.subarray(start, end);
      if (partial) requireDelivery(span);
      if (!span.includes(Buffer.from(f.quote)))
        throw Error("Function quote is outside its byte span.");
    }
    if (!partial && remaining.size)
      throw Error("Missing function evidence for " + [...remaining][0]);

    const seen = new Set<string>();
    const assumptions = result.assumptions ?? [];
    for (const a of assumptions) {
      if (a.at.path !== entry.path)
        throw Error(
          "Assumption must identify an operation in the assigned file.",
        );
      const operation = view(a.at.start, a.at.end);
      if (!operation.includes(Buffer.from(a.at.quote)))
        throw Error("Assumption quote does not match the operation.");
      if (partial) requireDelivery(operation);
      const key = JSON.stringify([a.at, a.condition]);
      if (seen.has(key))
        throw Error("Duplicate assumption at the same operation.");
      seen.add(key);
    }
    await this.citations(
      assumptions.flatMap((a) => (a.status === "supported" ? a.evidence : [])),
    );

    const unique = new Set<string>();
    for (const s of result.suspicions) {
      if (
        s.at.path !== entry.path ||
        !view(s.at.start, s.at.end).includes(Buffer.from(s.at.quote))
      )
        throw Error("Suspicious path not anchored in the assigned file.");
      const key = JSON.stringify([s.title, s.at.start, s.at.end]);
      if (unique.has(key)) throw Error("Duplicate candidate.");
      unique.add(key);
    }
    return result;
  }

  async challenge(task: ReturnType<typeof challengeTask>, value: unknown) {
    const result = challengeDecision.parse(value);
    if (result.challengeId !== task.id)
      throw Error("Decision for another assumption.");
    if (!result.evidence.length && result.status !== "deferred")
      throw Error("Resolving an assumption requires source evidence.");
    await this.citations(result.evidence);
    if ((result.status === "counterexample") !== (result.suspicion !== null))
      throw Error("Supply a suspicion only and always for a counterexample.");
    if (
      result.suspicion &&
      !isDeepStrictEqual(result.suspicion.at, task.assumption.at)
    )
      throw Error("Counterexample must identify the original operation.");
    return result;
  }

  async decision<T extends typeof validation | typeof attack>(
    schema: T,
    id: string,
    value: unknown,
  ): Promise<z.infer<T>> {
    const result = schema.parse(value);
    if (result.candidateId !== id)
      throw Error("Decision for another candidate.");
    if (!result.evidence.length && result.status !== "deferred")
      throw Error("Decision needs source evidence.");
    await this.citations(result.evidence);
    if (
      "severity" in result &&
      (result.status === "reportable") !== (result.severity !== null)
    )
      throw Error("Only reportable findings receive a severity.");
    return result as z.infer<T>;
  }
}

const sha256 = (b: Buffer) => createHash("sha256").update(b).digest("hex");

// Include line terminators verbatim so the digest accounts for every byte.
function lineView(bytes: Buffer) {
  const offsets = [0];
  for (let p = bytes.indexOf(10); p !== -1; p = bytes.indexOf(10, p + 1))
    offsets.push(p + 1);
  if (offsets.at(-1) !== bytes.length) offsets.push(bytes.length);
  return (start: number, end: number) => {
    if (start < 1 || end < start || end >= offsets.length)
      throw Error("Range outside source lines.");
    return bytes.subarray(offsets[start - 1], offsets[end]);
  };
}
