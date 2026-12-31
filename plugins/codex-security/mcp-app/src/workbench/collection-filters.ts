import * as z from "zod/v4";

export const scanChoices = {
  sort: ["started_desc", "started_asc", "name_desc", "name_asc"],
  status: ["running", "complete", "failed", "canceled"],
  mode: ["diff", "standard", "deep"],
} as const;
export const repositoryChoices = {
  sort: ["updated_desc", "updated_asc", "name_desc", "name_asc"],
  status: ["scanned", "not_scanned", "open_findings"],
} as const;
export const findingChoices = {
  severity: ["critical", "high", "medium", "low", "informational"],
  status: ["open", "closed"],
} as const;
export const severityOrder: readonly string[] = findingChoices.severity;
export function severityRank(level: string) {
  const index = severityOrder.indexOf(level);
  return index < 0 ? severityOrder.length : index;
}
export const findingPreviewLimit = 20;
export const findingSort = ["severity_asc", "severity_desc"] as const;

export const scanMode = z.enum(scanChoices.mode);
export const findingStatus = z.enum(findingChoices.status);
export const findingCloseReason = z.enum([
  "already_fixed",
  "wont_fix",
  "false_positive",
]);
const limit = z.number().int().positive();
const offset = z.number().int().nonnegative().optional();
// Internal callers can request larger pages than the MCP tools.
export const pagination = z.object({ limit: limit.optional(), offset });
const query = z.string().trim().max(512).optional();
const targetId = z.string().trim().min(1).max(256).optional();
const page = { limit: limit.max(50).optional(), offset };
const findingFilters = {
  query,
  severity: z.enum(findingChoices.severity).optional(),
  status: findingStatus.optional(),
};
export const findings = {
  occurrenceHash: z
    .string()
    .regex(/^[a-f0-9]{64}$/)
    .optional(),
  sort: z.enum(findingSort).optional(),
  ...page,
  ...findingFilters,
};
export const globalFindings = {
  ...findingFilters,
  limit: limit.max(findingPreviewLimit).optional(),
  offset,
  targetId,
};
// Bulk reads have no global or paged variant, including over the JSON helper.
export const repositoryFindings = z
  .strictObject({
    targetId,
    repository: z.string().optional(),
    status: findingFilters.status,
  })
  .refine(
    ({ targetId, repository }) =>
      (targetId === undefined) !== (repository === undefined),
  );

export const scans = {
  sort: z.enum(scanChoices.sort).optional(),
  ...page,
  query,
  targetId,
  mode: scanMode.optional(),
  status: z.enum(scanChoices.status).optional(),
};
export const repositories = {
  sort: z.enum(repositoryChoices.sort).optional(),
  ...page,
  query,
  targetId,
  status: z.enum(repositoryChoices.status).optional(),
};

export type Fields<S extends z.ZodRawShape> = z.output<z.ZodObject<S>>;
