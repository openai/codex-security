import { z } from "zod";

export const FINDINGS_ERROR_STATUS = {
  invalid_request: 400,
  finding_conflict: 409,
  embedding_unavailable: 503,
  embedding_failed: 502,
  finding_not_indexed: 404,
  not_found: 404,
  internal_error: 500,
} as const;

export type FindingsErrorCode = keyof typeof FINDINGS_ERROR_STATUS;

const errorResponse = z.object({
  error: z
    .string()
    .refine((key): key is FindingsErrorCode =>
      Object.hasOwn(FINDINGS_ERROR_STATUS, key),
    ),
  message: z.string().exactOptional(),
});

export interface FindingsErrorResponse extends z.infer<typeof errorResponse> {}

export function parseFindingsErrorResponse(
  value: unknown,
): FindingsErrorResponse | undefined {
  return errorResponse.safeParse(value).data;
}
