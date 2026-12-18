import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { z } from "zod";
import type { BoardConnection } from "../index.ts";
import type { Ticket } from "../types.ts";
import { callers, paths, pin } from "./fixture.ts";

const text = z.string().min(1);
export const citation = z.strictObject({ path: z.enum(paths), quote: text });
const anchor = citation.extend({
  start: z.number().int(),
  end: z.number().int(),
  sha256: text,
  fileSha256: text,
});

export const belief = z.strictObject({
  assumption: text,
  origin: z.enum(["inferred", "documented"]),
  confidence: z.enum(["low", "medium", "high"]),
  evidence: z.array(citation),
  leads: z.array(z.strictObject({ call: citation, question: text })),
});
export const assessment = z.strictObject({
  path: z.enum(callers),
  conditions: text,
  enforcement: text,
  verdict: z.enum(["holds", "violated", "unresolved"]),
  evidence: z.array(citation),
});
export const decision = z.strictObject({
  path: z.enum(callers),
  disposition: z.enum(["confirmed", "rejected", "unresolved"]),
  scenario: text,
  reason: text,
  consequence: text,
  nextStep: text,
  evidence: z.array(citation),
});
export const validation = z.strictObject({ decisions: z.array(decision) });

const taskRef = z.strictObject({ id: text, revision: z.number().int() });
export const ref = ({ id, revision }: Ticket) => ({ id, revision });
const body = z.discriminatedUnion("kind", [
  belief.extend({
    kind: z.literal("belief"),
    evidence: z.array(anchor),
    leads: z.array(z.strictObject({ call: anchor, question: text })),
  }),
  assessment.extend({
    kind: z.literal("assessment"),
    evidence: z.array(anchor),
  }),
  validation.extend({
    kind: z.literal("validation"),
    decisions: z.array(decision.extend({ evidence: z.array(anchor) })),
  }),
]);
export type Body = z.infer<typeof body>;
export type Mode = "live" | "offline";
const receipt = z.strictObject({
  snapshot: z.literal(pin),
  mode: z.enum(["live", "offline"]),
  method: z.literal("static source trace"),
  assignmentSha256: text,
  publication: taskRef,
  inputs: z.array(taskRef),
  body,
});
export type Receipt = z.infer<typeof receipt>;

const recordName = "evidence.json";
const promptName = "assignment.txt";
async function withRecord<T>(fn: (path: string) => Promise<T>) {
  const dir = await mkdtemp(join(tmpdir(), "intent-audit-"));
  try {
    return await fn(join(dir, recordName));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
export function attach(
  connection: BoardConnection,
  prompt: string,
  result: Omit<Receipt, "assignmentSha256">,
  signal?: AbortSignal,
) {
  return withRecord(async (path) => {
    const input = join(dirname(path), promptName);
    await writeFile(input, prompt);
    const assignment = await connection.put(input, signal);
    const record: Receipt = { ...result, assignmentSha256: assignment.digest };
    await writeFile(path, JSON.stringify(record, null, 2) + "\n");
    return [assignment, await connection.put(path, signal)];
  });
}

export function readReceipt(
  connection: BoardConnection,
  ticket: Ticket,
  mode: Mode,
  signal?: AbortSignal,
) {
  const report = ticket.reports?.find((r) => r.revision === ticket.revision);
  const file = report?.files?.find((f) => f.name === recordName);
  if (!file)
    throw new Error(
      `No ${recordName} for ${ticket.id} at revision ${ticket.revision}.`,
    );
  return withRecord(async (path) => {
    await connection.get(file, path, signal);
    const result = receipt.parse(JSON.parse(await readFile(path, "utf8")));
    const assignment = report?.files?.find((f) => f.name === promptName);
    if (assignment?.digest !== result.assignmentSha256)
      throw new Error(
        "Published assignment does not match the evidence on " + ticket.id,
      );
    if (
      result.publication.id !== ticket.id ||
      result.publication.revision !== ticket.revision ||
      result.mode !== mode
    )
      throw new Error(
        "Evidence belongs to a different review or revision of " + ticket.id,
      );
    return result;
  });
}
type Anchor = z.infer<typeof anchor>;
const sites = (anchors: Anchor[]) =>
  anchors
    .map(
      (a) =>
        "\`" +
        a.path +
        ":" +
        a.start +
        (a.end === a.start ? "" : "-" + a.end) +
        "\`",
    )
    .join(", ");
export function report(record: Body) {
  switch (record.kind) {
    case "belief":
      return [
        record.assumption,
        `${record.origin} · ${record.confidence} confidence · ${sites(record.evidence)}`,
        ...record.leads.map((l) => `${sites([l.call])} — ${l.question}`),
      ].join("\n\n");
    case "assessment":
      return [
        `### Assumption ${record.verdict}`,
        record.conditions,
        record.enforcement,
        sites(record.evidence),
      ].join("\n\n");
    case "validation":
      return record.decisions
        .map((d) =>
          [
            `### ${d.disposition} · ${d.path}`,
            d.scenario,
            d.reason,
            d.consequence,
            d.nextStep,
            sites(d.evidence),
          ].join("\n\n"),
        )
        .join("\n\n");
  }
}
