import { SealedContractError } from "./contract-values.js";
import { isRecord } from "./record.js";

// Legacy finding details may be dropped before the string checks, but numbers
// must be representable without losing precision on the first read.
export function validateParsedJson(
  value: unknown,
  context: string,
  validateStrings = true,
): void {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new SealedContractError(
        `${context}: non-finite JSON numbers are not supported.`,
      );
    }
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
      throw new SealedContractError(
        `${context}: unsafe integer-valued JSON numbers are not supported.`,
      );
    }
    return;
  }
  if (typeof value === "string") {
    if (validateStrings && !value.isWellFormed()) {
      throw new SealedContractError(
        `${context}: expected well-formed Unicode JSON strings.`,
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const [index, item] of value.entries()) {
      validateParsedJson(item, `${context}[${index}]`, validateStrings);
    }
    return;
  }
  if (isRecord(value)) {
    for (const [key, item] of Object.entries(value)) {
      if (validateStrings && !key.isWellFormed()) {
        throw new SealedContractError(
          `${context}: expected well-formed Unicode JSON keys.`,
        );
      }
      validateParsedJson(
        item,
        `${context}[${JSON.stringify(key)}]`,
        validateStrings,
      );
    }
  }
}
