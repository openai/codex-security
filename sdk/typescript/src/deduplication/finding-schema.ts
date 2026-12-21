import { readFileSync } from "node:fs";
import Ajv2020, { type ValidateFunction } from "ajv/dist/2020.js";
import { z } from "zod";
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
let importedValidator: ValidateFunction<ImportedFinding> | undefined;
let validator: ValidateFunction<Finding> | undefined;
let serviceValidator: ValidateFunction<Finding> | undefined;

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
  );
  return (schema = {
    ...document.properties.findings.items,
    $defs: document.$defs,
  });
}

/** Findings services may assign opaque IDs, including URL-encoded path segments. */
export function isServiceFinding(value: unknown): value is Finding {
  if (!serviceValidator) {
    const native = findingSchema();
    serviceValidator = new Ajv2020({ strict: false }).compile<Finding>({
      ...native,
      properties: {
        ...native.properties,
        findingId: { type: "string", minLength: 1 },
      },
    });
  }
  return serviceValidator(value);
}

export function requireFinding(value: unknown): Finding {
  validator ??= new Ajv2020({ strict: false }).compile<Finding>(
    findingSchema(),
  );
  if (!validator(value))
    throw new Error(
      "Record must satisfy the Finding schema, including provenance.",
    );
  return value;
}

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

export function requireImportedFinding(value: unknown): ImportedFinding {
  importedValidator ??= new Ajv2020({ strict: false }).compile<ImportedFinding>(
    importedFindingSchema(),
  );
  if (!importedValidator(value))
    throw new Error(
      "Record must satisfy the imported finding schema, including source provenance.",
    );
  return value;
}

// z.record skips "__proto__", a supported opaque ID. Check every own value in place.
export function findingIdMap<T>(schema: z.ZodType<T, T>) {
  return z.custom<Record<string, T>>(
    (value) =>
      isRecord(value) &&
      Object.values(value).every((item) => schema.safeParse(item).success),
  );
}

export const serviceFinding = z.custom<Finding>(isServiceFinding);
const neighborhoodSchema = z.object({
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

// Check the response in place to preserve the source evidence and its serialized order.
export function requireNeighborhood(
  body: unknown,
  findingId: string,
): asserts body is FindingNeighborhood {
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
