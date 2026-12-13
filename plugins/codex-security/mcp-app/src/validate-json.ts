import { SealedContractError } from "./contract-values.js";
import { isRecord } from "./record.js";

// A publication error can reach the caller before its field names are trusted.
export function validateParsedJson(
  value: unknown,
  context: string,
  mode: "document" | "numbers" | "publication" = "document",
): void {
  const publication = mode === "publication";
  function fail(reason: string): never {
    const message = `${context}: ${reason}`;
    if (publication) throw new Error(message);
    throw new SealedContractError(message + ".");
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value))
      fail("non-finite JSON numbers are not supported");
    if (Number.isInteger(value) && !Number.isSafeInteger(value))
      fail("unsafe integer-valued JSON numbers are not supported");
  } else if (typeof value === "string") {
    if (mode !== "numbers" && !value.isWellFormed())
      fail("expected well-formed Unicode JSON strings");
  } else if (Array.isArray(value)) {
    for (const [index, item] of value.entries())
      validateParsedJson(item, `${context}[${index}]`, mode);
  } else if (isRecord(value)) {
    for (const [key, item] of Object.entries(value)) {
      if (mode !== "numbers" && !key.isWellFormed())
        fail(
          `expected well-formed Unicode JSON ${publication ? "strings" : "keys"}`,
        );
      const property = publication ? ".<property>" : `[${JSON.stringify(key)}]`;
      validateParsedJson(item, context + property, mode);
    }
  }
}
