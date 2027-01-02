import { parse } from "yaml";
import { z } from "zod";
import type { Board, Request } from "./types.ts";

const stage = z.strictObject({
  name: z.string(),
  prompt: z.string().optional(),
  verifier: z.string().optional(),
  final: z.boolean().optional(),
  confidential: z.boolean().optional(),
});
const definition = z.strictObject({
  name: z.string(),
  prompt: z.string().optional(),
  stages: z.array(stage),
});
export function readDefinition(source: string): Board {
  const result = definition.safeParse(parse(source));
  if (!result.success) throw new Error(z.prettifyError(result.error));
  return result.data;
}

/**
 * Operator mutation receipts bind the ID to exact wire bytes. Keep the field
 * order, zero values and JSON escaping used by previously issued CLI requests.
 * Browser forms and raw RPCs already retain their exact bytes for replay.
 */
export function encodeCliMutation(q: Request): string {
  const b = q.board,
    t = q.ticket;
  const encoded = {
    board_id: q.board_id || undefined,
    template: q.template || undefined,
    name: q.name || undefined,
    ticket_id: q.ticket_id || undefined,
    expected: q.expected || undefined,
    request_id: q.request_id || undefined,
    board: {
      name: b?.name ?? "",
      prompt: b?.prompt || undefined,
      stages:
        b?.stages?.map((s) => ({
          name: s.name ?? "",
          prompt: s.prompt || undefined,
          verifier: s.verifier || undefined,
          final: s.final || undefined,
          confidential: s.confidential || undefined,
        })) ?? null,
    },
    ticket: {
      ref: t?.ref || undefined,
      title: t?.title ?? "",
      assignment: t?.assignment ?? "",
      stage: t?.stage ?? "",
      files: t?.files?.length
        ? t.files.map((f) => ({ name: f.name, digest: f.digest }))
        : undefined,
      dependencies: t?.dependencies?.length ? t.dependencies : undefined,
    },
    claim_id: q.claim_id || undefined,
    stage: q.stage || undefined,
    from: "0001-01-01T00:00:00Z",
    to: "0001-01-01T00:00:00Z",
  };
  return JSON.stringify(encoded).replace(
    /[<>&\u2028\u2029]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}
