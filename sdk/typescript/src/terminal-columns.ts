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

// Wrap plain text before adding terminal styles, keeping each grapheme intact.
export function wrapLine(
  text: string,
  width: number,
  preserveSpaces = false,
): string[] {
  const available = Math.max(2, width);
  const wrapped: string[] = [];
  const segments = /^[\x20-\x7e]*$/u.test(text)
    ? null
    : graphemes.segment(text);
  let remaining = text;
  do {
    let end = available;
    if (segments) {
      // Segment a long line once, even when it wraps across many rows.
      const start = text.length - remaining.length;
      let columns = 0;
      end = 0;
      while (end < remaining.length) {
        const { index, segment } = segments.containing(start + end)!;
        const nextEnd = index + segment.length - start;
        columns += stringWidth(segment);
        if (end > 0 && columns > available) break;
        end = nextEnd;
      }
    }

    const boundary =
      remaining.length <= end ? -1 : remaining.lastIndexOf(" ", end);
    const split =
      boundary > 0 && remaining.slice(0, boundary).trim().length > 0
        ? boundary
        : end;
    wrapped.push(remaining.slice(0, split));
    remaining = remaining.slice(split);
    if (!preserveSpaces) remaining = remaining.trimStart();
  } while (remaining.length > 0);
  return wrapped;
}
