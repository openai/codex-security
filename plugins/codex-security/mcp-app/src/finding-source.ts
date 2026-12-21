import { posix } from "node:path";
import { setImmediate } from "node:timers/promises";
import { normalizedScanRelativePath } from "./contract-values.js";
import { findingPathMatcher, type FindingPathScope } from "./finding-scope.js";
import { isSourceMetadata } from "./helpers/inventory-paths.js";
import { bomEncoding } from "./helpers/source-preview.js";
import type { FindingLocation } from "./models.js";
import {
  openScanReadRoot,
  sameVersion,
  type ScanFile,
} from "./scan-read-root.js";
import { isWindowsUnsafePathComponent } from "./windows-path.js";

// Stop as soon as the last cited line exists. A trailing newline ends the
// preceding line, including when a CRLF pair straddles two reads.
async function lineCountIfShort(file: ScanFile, last: number) {
  const before = file.stat();
  let decoder: TextDecoder | undefined;
  let lines = 0;
  let start = true;
  let cr = false;
  for (const bytes of file.chunks(Buffer.allocUnsafe(64 * 1024))) {
    decoder ??= new TextDecoder(bomEncoding(bytes), { fatal: true });
    const text = decoder.decode(bytes, { stream: true });
    if (text.includes("\0")) return;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (cr && c === "\n") {
        cr = false;
        continue;
      }
      if (start) {
        lines++;
        if (lines >= last) return;
      }
      cr = c === "\r";
      start = cr || c === "\n";
    }
    await setImmediate();
  }
  decoder?.decode();
  if (sameVersion(before, file.stat())) return lines;
}

type CitedFinding = {
  locations: readonly FindingLocation[];
  codeEvidence?: readonly FindingLocation[];
};

/** Check active references against the bound checkout without changing saved evidence. */
export async function sourceReferenceWarnings(
  root: string,
  findings: readonly CitedFinding[] | ReadonlyMap<number, CitedFinding>,
  scope?: FindingPathScope,
): Promise<string[]> {
  const selected = scope && findingPathMatcher(scope);
  const citations = new Map<string, { field: string; line: number }[]>();
  for (const [index, finding] of findings.entries()) {
    if (
      selected &&
      !finding.locations.some(({ path }) => selected(posix.normalize(path)))
    )
      continue;
    for (const key of ["locations", "codeEvidence"] as const) {
      for (const [i, location] of (finding[key] ?? []).entries()) {
        const path = normalizedScanRelativePath(location.path);
        if (
          !path ||
          isSourceMetadata(path.toLowerCase()) ||
          (process.platform === "win32" &&
            path.split("/").some(isWindowsUnsafePathComponent)) ||
          (selected && !selected(path))
        )
          continue;
        const group = citations.get(path) ?? [];
        group.push({
          field: `findings[${index}].${key}[${i}]`,
          line: location.endLine ?? location.startLine,
        });
        citations.set(path, group);
      }
    }
  }
  if (!citations.size) return [];
  const warnings: string[] = [];
  let reader;
  try {
    reader = openScanReadRoot(root, true);
  } catch {
    // An unavailable checkout does not establish a broken citation.
    return [];
  }
  try {
    for (const [path, refs] of citations) {
      let lines;
      try {
        const file = reader.openFile(path);
        if (!file) {
          warnings.push(
            `${refs.map((r) => r.field).join(", ")}: ${JSON.stringify(path)} not found in the scan checkout.`,
          );
          continue;
        }
        try {
          lines = await lineCountIfShort(
            file,
            refs.reduce((end, r) => Math.max(end, r.line), 0),
          );
        } finally {
          file.close();
        }
      } catch {
        // Skip unreadable files, links and unsupported encodings.
        continue;
      }
      if (lines === undefined) continue;
      for (const { field, line } of refs) {
        if (line > lines)
          warnings.push(
            `${field}: ${JSON.stringify(path)} cites line ${line} but the file has ${lines} line${lines === 1 ? "" : "s"}.`,
          );
      }
    }
  } finally {
    reader.close();
  }
  return warnings;
}
