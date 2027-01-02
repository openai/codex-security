// Decode only contract fields. A proposal supplied by a worker cannot set
// server-maintained fields such as parent, reports, status or confidentiality.
import { z } from "zod";
import { bad, zeroTime } from "./store-sql.ts";
import type { Request } from "./types.ts";

const text = z
  .string()
  .nullish()
  .transform((v) => v ?? "");
const number = z
  .number()
  .int()
  .nullish()
  .transform((v) => v ?? 0);
const flag = z
  .boolean()
  .nullish()
  .transform((v) => v ?? false);
const optionalText = text.transform((v) => v || undefined);
const optionalFlag = flag.transform((v) => v || undefined);
const optionalNumber = number.transform((v) => v || undefined);
const list = <T extends z.ZodType>(item: T) =>
  z
    .array(item)
    .nullish()
    .transform((v) => v ?? []);
const optionalList = <T extends z.ZodType>(item: T) =>
  list(item).transform((v) => (v.length ? v : undefined));
// Null in a value-type field is its zero value on the wire.
const record = <T extends z.ZodRawShape>(shape: T) =>
  z.preprocess((v) => v ?? {}, z.object(shape));

const file = record({ name: text, digest: text });
const link = record({
  source: text,
  kind: text,
  target: text,
  revision: optionalNumber,
});
const proposal = record({
  ref: optionalText,
  title: text,
  assignment: text,
  stage: text,
  files: optionalList(file),
  dependencies: optionalList(text),
});
const stage = record({
  name: text,
  prompt: optionalText,
  verifier: optionalText,
  final: optionalFlag,
  confidential: optionalFlag,
});
const board = record({
  id: optionalText,
  revision: optionalNumber,
  name: text,
  prompt: optionalText,
  stages: z.array(stage).nullish(),
});
const instant = z.iso
  .datetime({ offset: true })
  .nullish()
  .transform((v) => v ?? zeroTime);
const schema = record({
  employee_id: text,
  role: text,
  grant_id: text,
  isolated: flag,
  board_id: text,
  template: text,
  name: text,
  ticket_id: text,
  expected: number,
  request_id: text,
  board,
  ticket: proposal,
  tickets: list(proposal),
  claim_id: text,
  worker: text,
  kind: text,
  text,
  stage: text,
  files: list(file),
  dependencies: list(text),
  prepared: list(proposal),
  links: list(link),
  search: text,
  board_order: flag,
  limit: number,
  offset: number,
  revision: number,
  from: instant,
  to: instant,
  cursor: number,
  upper: number,
  detail_part: text,
  activity_id: text,
  progress: record({ phase: text, event: optionalText, idle_ms: number })
    .nullish()
    .transform((v) => v ?? undefined),
}).transform(
  (q) =>
    ({
      ...q,
      hasStages: q.board.stages != null,
      board: { ...q.board, stages: q.board.stages ?? [] },
    }) satisfies Request & { hasStages: boolean },
);

export type DecodedRequest = z.output<typeof schema>;

// Clients use MaxInt64 as a request for an exhausted page. Read the original
// decimal token before JS rounds it. Saturating a page size/offset above
// MAX_SAFE_INTEGER is lossless for paging: a SQLite file cannot hold that
// many rows. Leave out-of-range values to normal schema rejection.
function pageInteger(
  key: string,
  value: unknown,
  context?: { source?: string },
) {
  if (
    (key === "offset" || key === "limit") &&
    typeof value === "number" &&
    !Number.isSafeInteger(value) &&
    context?.source &&
    /^-?\d{1,19}$/.test(context.source)
  ) {
    const n = BigInt(context.source);
    if (n >= -(1n << 63n) && n < 1n << 63n)
      return n < 0n ? Number.MIN_SAFE_INTEGER : Number.MAX_SAFE_INTEGER;
  }
  return value;
}

export function parseRequest(body: unknown) {
  let raw: Buffer, value: unknown;
  try {
    raw =
      body instanceof Uint8Array
        ? Buffer.from(body)
        : Buffer.from(typeof body === "string" ? body : JSON.stringify(body));
    value = JSON.parse(raw.toString(), pageInteger);
  } catch (e) {
    throw bad("invalid request: " + String(e));
  }
  const result = schema.safeParse(value);
  if (!result.success) {
    const first = result.error.issues[0];
    throw bad(`invalid request: ${first.path.join(".")} ${first.message}`);
  }
  return { raw, q: result.data };
}
