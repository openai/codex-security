export type TestTimings = Record<
  string,
  Partial<Record<NodeJS.Platform, number>>
>;

export function partitionTests(
  files: readonly string[],
  count: number,
  timings: TestTimings,
  platform: NodeJS.Platform,
): string[][] {
  return partitionSlowestFirst(
    files,
    count,
    (file) => timings[file]?.[platform],
  ).map((shard) => shard.sort());
}

export function partitionSlowestFirst(
  files: readonly string[],
  count: number,
  duration: (file: string) => number | undefined,
): string[][] {
  const ordered = [...files].sort();
  const known = ordered
    .map(duration)
    .filter((seconds) => seconds !== undefined);
  // Snapshots use tenths of a second. Scale by the sample count so the
  // average for an unmeasured file also has an exact integer weight.
  const totalTenths = known.reduce((sum, seconds) => sum + seconds * 10, 0);
  const exact =
    Number.isSafeInteger(totalTenths * files.length) &&
    known.every((seconds) => Number.isSafeInteger(seconds * 10));
  const fallback = exact
    ? totalTenths
    : known.reduce((sum, seconds) => sum + seconds, 0) / known.length;
  const weight = (file: string) => {
    const seconds = duration(file);
    if (seconds === undefined) return fallback;
    return exact ? seconds * 10 * known.length : seconds;
  };
  const shards = Array.from({ length: count }, () => ({
    files: [] as string[],
    weight: 0,
  }));
  ordered.sort((left, right) => weight(right) - weight(left));
  for (const file of ordered) {
    const shard = shards.reduce((least, candidate) => {
      if (candidate.weight !== least.weight)
        return candidate.weight < least.weight ? candidate : least;
      return candidate.files.length < least.files.length ? candidate : least;
    });
    shard.files.push(file);
    shard.weight += weight(file);
  }
  return shards.map((shard) => shard.files);
}
