import type { DatabaseSync } from "node:sqlite";
import { truncateUtf8 } from "../helpers/source-preview";
import { folded } from "./scan-text";

export const locationLimit = 8;
export function previewText(item: { title: string; summary: string }) {
  return {
    title: truncateUtf8(item.title, 512),
    summary: truncateUtf8(item.summary, 2000),
  };
}
export const previewPath = (path: string) => truncateUtf8(path, 2048);

// Search every location, even when a different path is preferred for display.
export function findingSearch(
  database: DatabaseSync,
  decoder: TextDecoder,
  query: string,
) {
  database.function("finding_matches", { deterministic: true }, (value) => {
    const text = folded(decoder.decode(value as Uint8Array));
    return Number(text.includes(query));
  });
  return `(finding_matches(CAST(o.title AS BLOB)) OR finding_matches(CAST(o.summary AS BLOB))
        OR EXISTS (SELECT 1 FROM finding_locations l WHERE l.occurrence_id = o.id
          AND finding_matches(CAST(l.relative_path AS BLOB))))`;
}
