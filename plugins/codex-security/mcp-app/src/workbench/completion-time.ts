type CompletionTime = { second: number; fraction: string };

export function completionTime(value: unknown): CompletionTime | null {
  if (typeof value !== "string") return null;
  const match =
    /^(\d{4}-\d\d-\d\d)[Tt ](\d\d:\d\d:\d\d)(?:\.(\d+))?([Zz]|[+-]\d\d:\d\d)$/u.exec(
      value,
    );
  if (!match) return null;
  const date = match[1]!;
  const clock = match[2]!;
  const fraction = match[3] ?? "";
  const zone = match[4]!;
  const local = date + "T" + clock;
  const millis = Date.parse(local + "Z");
  if (
    !Number.isFinite(millis) ||
    date.startsWith("0000") ||
    !new Date(millis).toISOString().startsWith(local)
  )
    return null;
  const minutes =
    zone.length === 1
      ? 0
      : Number(zone.slice(1, 3)) * 60 + Number(zone.slice(4));
  if (minutes >= 24 * 60) return null;
  return {
    second: millis / 1000 + (zone[0] === "-" ? minutes : -minutes) * 60,
    fraction: fraction.replace(/(?<!0)0+$/u, ""),
  };
}

// Old scan producers also used compact ISO dates and offsets with seconds.
// Keep these conversions local to persisted history, where exact ordering
// matters even below the millisecond precision provided by Date.
export function historicalTime(value: unknown): CompletionTime | null {
  if (typeof value !== "string") return null;
  const result = completionTime(value);
  if (result) return result;
  const parts =
    /^(\d{4})(-?)(\d\d)\2(\d\d).([\d:,.]+)([Zz]|[+-][\d:,.]+)$/su.exec(value);
  if (!parts) return null;
  const [, year, , month, day] = parts;
  const time = parts[5]!;
  const zone = parts[6]!;
  // Hours, minutes and seconds may be compact or colon-separated. Both
  // separators must agree within each clock or UTC offset.
  const clock = /^(\d\d)(?:(:?)(\d\d)(?:\2(\d\d))?)?(?:[.,](\d+))?$/u;
  const current = clock.exec(time);
  const shift = clock.exec(zone.length === 1 ? "00" : zone.slice(1));
  if (!current || !shift) return null;
  const [, hour, , minute = "00", second = "00", fraction = ""] = current;
  const [, h, , m = "00", s = "00", sub = ""] = shift;
  const local = completionTime(
    `${year}-${month}-${day}T${hour}:${minute}:${second}Z`,
  );
  if (!local) return null;
  const offset = Number(h) * 3600 + Number(m) * 60 + Number(s);
  if (offset >= 86400) return null;
  const direction = zone[0] === "-" ? 1 : -1;
  const secondAtOffset = local.second + direction * offset;
  if (!sub)
    return {
      second: secondAtOffset,
      fraction: fraction.replace(/(?<!0)0+$/u, ""),
    };

  const width = Math.max(fraction.length, sub.length);
  const unit = 10n ** BigInt(width);
  const delta =
    BigInt(fraction.padEnd(width, "0")) +
    BigInt(direction) * BigInt(sub.padEnd(width, "0"));
  const seconds = delta < 0n ? -1 : delta >= unit ? 1 : 0;
  return {
    second: secondAtOffset + seconds,
    fraction: String(delta - BigInt(seconds) * unit)
      .padStart(width, "0")
      .replace(/(?<!0)0+$/u, ""),
  };
}

export function predatesHistory(
  predates: (time: bigint) => boolean,
  timestamps: unknown[],
) {
  return timestamps.every((value) => {
    const time = historicalTime(value);
    return (
      time !== null &&
      predates(
        BigInt(time.second) * 1_000_000_000n +
          BigInt(time.fraction.slice(0, 9).padEnd(9, "0")),
      )
    );
  });
}
