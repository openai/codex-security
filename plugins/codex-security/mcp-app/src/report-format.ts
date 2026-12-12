import { text, pathText as renderPath } from "./threat-model-format";
import { escapeMarker } from "./threat-model-render";
export { text, escapeMarker };

export const pathText = (value: string) => renderPath(value, false);

export function cell(value: unknown) {
  return text(value, "none").replaceAll("|", "\\|").replaceAll("\n", "<br>");
}

export function blockText(value: unknown, fallback = "") {
  return escapeMarker(text(value, fallback));
}

export function heading(value: unknown, fallback = "") {
  return text(value, fallback).replace(/(?<!\S)(#*)#$/u, "$1\\#");
}

export function strings(value: unknown): string[] {
  const items: unknown[] = Array.isArray(value) ? value : [value];
  return items.map((item) => text(item)).filter(Boolean);
}

export function bulletSection(heading: string, items: string[]) {
  return items.length
    ? ["", heading, ...items.map((item) => "- " + escapeMarker(item))]
    : [];
}
export {
  pathLabel,
  codeFence,
  collapse as normalized,
} from "./threat-model-format";
