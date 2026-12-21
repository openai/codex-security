import { stripVTControlCharacters } from "node:util";
import stringWidth from "string-width";

export const graphemes = new Intl.Segmenter();

export function fitLine(
  text: string,
  width: number,
  overflowMarker: "" | "…" = "…",
): string {
  const plain = stripVTControlCharacters(text);
  if (plain.length <= width && stringWidth(plain) <= width) return text;
  // Keep the original styling on an exact fit. Reserve the marker only for overflow.
  const available = width - overflowMarker.length;
  let end = 0;
  let columns = 0;
  for (const { segment, index } of graphemes.segment(plain)) {
    columns += stringWidth(segment);
    if (columns > width)
      return width > 0 ? plain.slice(0, end) + overflowMarker : "";
    if (columns <= available) end = index + segment.length;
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
