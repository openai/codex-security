import { isIP } from "node:net";
import { isRecord } from "./record.js";
import {
  SealedContractError,
  hasRequiredFindingText,
  safeRelativePath,
} from "./contract-values.js";
import { isWindowsUnsafePathComponent } from "./windows-path.js";

/** Preserve the historical meaning of these immutable schema fields. */
export function adaptTrackingSchema(
  filename: string,
  schema: Record<string, unknown>,
  profile: "tracking" | "threat-model",
): void {
  const findingProperties = ["properties", "findings", "items", "properties"];
  const scanProperties = ["properties", "scan", "properties"];
  function adapt(path: (string | number)[], before: string, after: string) {
    let field: unknown = schema;
    for (const key of path) {
      field =
        typeof key === "number" && Array.isArray(field)
          ? field[key]
          : isRecord(field)
            ? field[key]
            : undefined;
    }
    if (isRecord(field) && field["pattern"] === before) {
      field["pattern"] = after;
    }
  }

  if (filename === "findings.json") {
    adapt(
      [...findingProperties, "codeEvidence", "items", "properties", "id"],
      "^[a-z0-9][a-z0-9._/-]*$",
      "^[a-z0-9][a-z0-9._/-]*(?:\\n)?$",
    );
    adapt(
      [...findingProperties, "writeup", "properties", "reportPath"],
      "^findings/([a-z0-9][a-z0-9._-]*)/\\1\\.md$",
      "^findings/([a-z0-9][a-z0-9._-]*)/\\1\\.md(?:\\n)?$",
    );
  } else if (filename === "scan-manifest.json") {
    adapt(
      [...scanProperties, "artifacts", "items", "properties", "path"],
      "^(?!/)(?!.*(?:^|/)\\.\\.(?:/|$))(?!.*\\\\).+$",
      "^(?!/)(?![^\\n]*(?:^|/)\\.\\.(?:/|$))(?![^\\n]*\\\\)[^\\n]+$",
    );
    adapt(
      [...scanProperties, "target", "properties", "snapshotDigest"],
      "^codex-security-snapshot/v1:sha256:[a-f0-9]{64}$",
      "^codex-security-snapshot/v1:sha256:[a-f0-9]{64}(?:\\n)?$",
    );
    if (profile === "tracking")
      adapt(
        [...scanProperties, "threatModel", "anyOf", 1, "properties", "content"],
        "^[\\s\\S]*\\S[\\s\\S]*$",
        "^[\\s\\S]*[^\\p{White_Space}\\u001c-\\u001f][\\s\\S]*$",
      );
  } else if (filename === "coverage.json") {
    adapt(
      ["properties", "surfaces", "items", "properties", "receiptRefs", "items"],
      "^(?!.*(?:^|/)\\.\\.(?:/|$))(?!.*\\\\)artifacts/.+$",
      "^(?![^\\n]*(?:^|/)\\.\\.(?:/|$))(?![^\\n]*\\\\)artifacts/[^\\n]+$",
    );
  }
}

/** Preserve tracking's whitespace and reserved-name checks on the original path. */
export function trackingPortableRelativePath(
  value: string,
  context: string,
): string {
  const normalized = safeRelativePath(value, context);
  // Use the legacy case-insensitive dotted and dotless I rule. Dot excludes only LF.
  const reserved =
    /^(?:con|prn|aux|nul|con[i\u0130\u0131]n\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³])(?:\.[^\n]*)?$/iu;
  if (
    !hasRequiredFindingText(value) ||
    value
      .split("/")
      .some(
        (component) =>
          isWindowsUnsafePathComponent(component) || reserved.test(component),
      )
  ) {
    throw new SealedContractError(
      `${context}: expected a safe scan-relative POSIX path.`,
    );
  }
  return normalized;
}

/** Preserve tracking's raw authority checks without URL host normalization. */
export function isTrackingRemoteAuthority(authority: string): boolean {
  // The historical parser rejects separators introduced by NFKC normalization.
  const normalized = authority.replace(/[@:#?]/gu, "").normalize("NFKC");
  if (/[/?#@:]/u.test(normalized)) return false;

  const bracketed = authority.startsWith("[");
  const parts = bracketed
    ? /^\[([^\]]+)\](?::(.*))?$/u.exec(authority)
    : /^([^:[\]]+)(?::(.*))?$/u.exec(authority);
  if (parts === null) return false;
  const hostname = parts[1]!;
  const port = parts[2] ?? "";
  if (bracketed) {
    const [address, scope, extra] = hostname.split("%");
    if (isIP(address!) !== 6 || scope === "" || extra !== undefined) {
      return false;
    }
  }
  return (
    !/[\p{White_Space}\u001c-\u001f<>^|]/u.test(hostname) &&
    (port === "" || (/^[0-9]+$/u.test(port) && Number(port) <= 65535))
  );
}

/** The legacy timestamp parser carries excess offset minutes into the hour. */
export function isTrackingDateTime(
  value: string,
  validRfc3339DateTime: (value: string) => boolean,
): boolean {
  if (validRfc3339DateTime(value)) return true;
  const offset = /([+-])(\d{2}):(\d{2})$/u.exec(value);
  if (offset === null || Number(offset[3]) < 60) return false;
  const minutes = Number(offset[2]) * 60 + Number(offset[3]);
  if (minutes >= 24 * 60) return false;
  const normalized = `${offset[1]}${String(Math.floor(minutes / 60)).padStart(2, "0")}:${String(minutes % 60).padStart(2, "0")}`;
  return validRfc3339DateTime(value.slice(0, -6) + normalized);
}
