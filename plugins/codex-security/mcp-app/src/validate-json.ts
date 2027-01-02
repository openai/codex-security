import { SealedContractError } from "./contract-values.js";
import { isRecord } from "./record.js";

export function validateParsedJson(
  value: unknown,
  context: string,
  mode: "document" | "numbers" = "document",
): void {
  function fail(reason: string): never {
    throw new SealedContractError(`${context}: ${reason}.`);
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
        fail("expected well-formed Unicode JSON keys");
      validateParsedJson(item, `${context}[${JSON.stringify(key)}]`, mode);
    }
  }
}
