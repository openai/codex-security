import stringWidth from "string-width";

export const graphemes = new Intl.Segmenter();

export function fitLine(
  text: string,
  width: number,
  overflowMarker: "" | "…" = "…",
): string {
  if (overflowMarker && stringWidth(text) <= width) return text;
  const available = width - overflowMarker.length;
  let columns = 0;
  for (const { segment, index } of graphemes.segment(text)) {
    columns += stringWidth(segment);
    if (columns > available) return text.slice(0, index) + overflowMarker;
  }
  return text;
}

export function fitCell(
  text: string,
  width: number,
  overflowMarker: "" | "…" = "…",
): string {
  const fitted = fitLine(text, width, overflowMarker);
  return fitted + " ".repeat(width - stringWidth(fitted));
}

// Wrap plain text before adding terminal styles, keeping each grapheme intact.
export function wrapLine(
  text: string,
  width: number,
  preserveSpaces = false,
): string[] {
  if (stringWidth(text) <= width) return [text];
  const lines: string[] = [];
  while (text.length > 0) {
    const fitting = fitLine(text, Math.max(2, width), "");
    const space =
      fitting.length === text.length || text[fitting.length] === " "
        ? -1
        : fitting.lastIndexOf(" ");
    const split =
      space > 0 && fitting.slice(0, space).trim()
        ? space
        : fitting.length ||
          graphemes.segment(text).containing(0)!.segment.length;
    lines.push(text.slice(0, split));
    text = text.slice(split);
    if (!preserveSpaces) text = text.trimStart();
  }
  return lines;
}
