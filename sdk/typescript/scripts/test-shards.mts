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
  const samples = [...files]
    .sort()
    .map((file) => ({ file, seconds: duration(file) }));
  const known = samples.flatMap(({ seconds }) => seconds ?? []);
  // Snapshots use tenths of a second. Scale by the sample count so the
  // average for an unmeasured file also has an exact integer weight.
  const totalTenths = known.reduce((sum, seconds) => sum + seconds * 10, 0);
  const exact =
    Number.isSafeInteger(totalTenths * files.length) &&
    known.every((seconds) => Number.isSafeInteger(seconds * 10));
  const fallback = exact
    ? totalTenths
    : known.reduce((sum, seconds) => sum + seconds, 0) / known.length;
  const weighted = samples.map(({ file, seconds }) => {
    if (seconds === undefined) return { file, weight: fallback };
    return { file, weight: exact ? seconds * 10 * known.length : seconds };
  });
  const shards = Array.from({ length: count }, () => ({
    files: [] as string[],
    weight: 0,
  }));
  weighted.sort((left, right) => right.weight - left.weight);
  for (const { file, weight } of weighted) {
    const shard = shards.reduce((a, b) =>
      (a.weight - b.weight || a.files.length - b.files.length) <= 0 ? a : b,
    );
    shard.files.push(file);
    shard.weight += weight;
  }
  return shards.map((shard) => shard.files);
}
