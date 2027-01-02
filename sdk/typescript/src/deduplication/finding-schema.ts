import { readFileSync } from "node:fs";
import Ajv2020 from "ajv/dist/2020.js";
import type { ValidateFunction } from "ajv/dist/2020.js";
import { z } from "zod";
import { InvalidSubmission } from "./review.js";
import { isRecord } from "../record.js";
import type { FindingNeighborhood } from "../finding-store.js";
import { CodexSecurityError } from "../errors.js";
import type { Finding } from "../models.js";

type FindingSchema = {
  type: string;
  properties: Record<string, object> & { locations: object };
  required: string[];
  $defs: Record<string, object>;
};

const scannerFields = [
  "ruleId",
  "identity",
  "taxonomy",
  "remediation",
] as const;
type ScannerField = (typeof scannerFields)[number];
export type ImportedFinding = Pick<
  Finding,
  | "findingId"
  | "occurrenceId"
  | "fingerprints"
  | "title"
  | "summary"
  | "severity"
  | "confidence"
  | "provenance"
> &
  Partial<Pick<Finding, ScannerField>> & {
    locations: Finding["locations"][number][];
    [extension: string]: unknown;
  };

let schema: FindingSchema | undefined;

// Read the bundled schema and compile each variant only when first used.
function lazyValidator<T>(getSchema: () => FindingSchema) {
  let validate: ValidateFunction<T> | undefined;
  return () =>
    (validate ??= new Ajv2020({ strict: false }).compile<T>(getSchema()));
}

function findingValidator<T>(getSchema: () => FindingSchema) {
  const validator = lazyValidator<T>(getSchema);
  return z.custom<T>((value) => validator()(value));
}

function requiredFinding<T>(getSchema: () => FindingSchema, message: string) {
  const validator = lazyValidator<T>(getSchema);
  return (value: unknown): T => {
    const validate = validator();
    if (validate(value)) return value;
    // Read the first error before the cached validator checks another record.
    const issue = validate.errors?.[0];
    throw new InvalidSubmission(
      message,
      issue &&
        `${issue.instancePath || "/"}: ${issue.message ?? "invalid value"}`,
    );
  };
}

export function findingSchema(): FindingSchema {
  if (schema) return schema;
  const document = JSON.parse(
    readFileSync(
      new URL(
        "../../_bundled_plugin/schemas/findings.schema.json",
        import.meta.url,
      ),
      "utf8",
    ),
  ) as {
    properties: { findings: { items: Omit<FindingSchema, "$defs"> } };
    $defs: FindingSchema["$defs"];
  };
  return (schema = {
    ...document.properties.findings.items,
    $defs: document.$defs,
  });
}

/** Findings services may assign opaque IDs, including URL-encoded path segments. */
function serviceFindingSchema() {
  const native = findingSchema();
  return {
    ...native,
    properties: {
      ...native.properties,
      findingId: { type: "string", minLength: 1 },
    },
  };
}

export const requireFinding = requiredFinding<Finding>(
  findingSchema,
  "Record must satisfy the Finding schema, including provenance.",
);

/** Imports retain their source evidence even when no scanner classified or located it. */
export function importedFindingSchema(): FindingSchema {
  const native = findingSchema();
  return {
    ...native,
    required: native.required.filter(
      (name) => !scannerFields.some((field) => field === name),
    ),
    properties: {
      ...native.properties,
      locations: { ...native.properties.locations, minItems: 0 },
    },
  };
}

export const requireImportedFinding = requiredFinding<ImportedFinding>(
  importedFindingSchema,
  "Record must satisfy the imported finding schema, including source provenance.",
);

// z.record skips "__proto__", a supported opaque ID. Check every own value in place.
export function findingIdMap<T>(schema: z.ZodType<T, T>) {
  return z.custom<Record<string, T>>(
    (value) =>
      isRecord(value) &&
      Object.values(value).every((item) => schema.validate(item)),
  );
}

// Historical local bodies can omit fields. Validate the fields that are present
// without rewriting the evidence or requiring the complete service contract.
export type StoredFinding = Pick<Finding, "findingId"> & Partial<Finding>;
export const storedBody = findingValidator<StoredFinding>(() => ({
  ...serviceFindingSchema(),
  required: ["findingId"],
}));

export const serviceFinding = findingValidator<Finding>(serviceFindingSchema);
export const serviceNeighborhood = z.object({
  finding: serviceFinding,
  potentialDuplicates: z.array(serviceFinding),
  repositoryIds: findingIdMap(z.array(z.string())).optional(),
  sourceSnapshots: findingIdMap(
    z.looseObject({
      repositoryId: z.string().nullable(),
      revision: z.string(),
      snapshotDigest: z.string().nullable(),
    }),
  ).optional(),
}) satisfies z.ZodType<FindingNeighborhood>;

export const localNeighborhood = serviceNeighborhood.extend({
  finding: storedBody,
  potentialDuplicates: z.array(storedBody),
}) satisfies z.ZodType<FindingNeighborhood<StoredFinding>>;

// Check the response in place to preserve the source evidence and its serialized order.
export function requireNeighborhood<T extends StoredFinding>(
  body: unknown,
  findingId: string,
  neighborhoodSchema: z.ZodType<FindingNeighborhood<T>>,
): asserts body is FindingNeighborhood<T> {
  const neighborhood = neighborhoodSchema.safeParse(body);
  if (!neighborhood.success)
    throw new CodexSecurityError(
      `Potential-duplicates lookup for ${findingId} returned an invalid neighborhood.`,
      { cause: neighborhood.error },
    );
  if (neighborhood.data.finding.findingId !== findingId)
    throw new CodexSecurityError(
      `Potential-duplicates lookup for ${findingId} returned a different finding.`,
    );
}

export const storedGroups = z.object({
  groups: z.array(
    z.object({
      groupId: z.string().min(1),
      findingIds: z.array(z.string().min(1)),
      createdAt: z.string().min(1),
    }),
  ),
});

// The workbench coalesces duplicate members and duplicate groups. Require one
// acknowledgment for each distinct set, regardless of either ordering.
export function matchesStoredGroups(
  body: unknown,
  submitted: readonly string[][],
): body is z.infer<typeof storedGroups> {
  if (!storedGroups.validate(body)) return false;
  const expected = new Set(
    submitted.map((ids) => JSON.stringify([...new Set(ids)].sort())),
  );
  return (
    body.groups.length === expected.size &&
    body.groups.every(({ findingIds }) =>
      expected.delete(JSON.stringify([...findingIds].sort())),
    )
  );
}
