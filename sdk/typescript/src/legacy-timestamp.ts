/* Generated from plugin workbench/legacy-timestamp.ts. Run `pnpm generate:models`. */
// Old scan producers used compact ISO dates and offsets with seconds.
export function legacyTimestampParts(value: string) {
  const parts =
    /^(\d{4})(-?)(\d\d)\2(\d\d).([\d:,.]+)([Zz]|[+-][\d:,.]+)$/su.exec(value);
  if (!parts) return null;
  const [, year, , month, day] = parts;
  const time = parts[5]!;
  const zone = parts[6]!;
  // Clock and offset separators must agree within each component.
  const clock = /^(\d\d)(?:(:?)(\d\d)(?:\2(\d\d))?)?(?:[.,](\d+))?$/u;
  const current = clock.exec(time);
  const shift = clock.exec(zone.length === 1 ? "00" : zone.slice(1));
  if (!current || !shift) return null;
  const [, hour, , minute = "00", second = "00", fraction = ""] = current;
  const [, h, , m = "00", s = "00", sub = ""] = shift;
  return {
    year,
    month,
    day,
    hour,
    minute,
    second,
    zone,
    fraction,
    h,
    m,
    s,
    sub,
  };
}
