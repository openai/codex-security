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
  const ordered = [...files].sort();
  const known = ordered.flatMap((file) => {
    const seconds = timings[file]?.[platform];
    return seconds === undefined ? [] : [seconds];
  });
  // Snapshots use tenths of a second. Scale by the sample count so the
  // average for an unmeasured file also has an exact integer weight.
  const totalTenths = known.reduce((sum, seconds) => sum + seconds * 10, 0);
  const weight = (file: string) => {
    const seconds = timings[file]?.[platform];
    return seconds === undefined ? totalTenths : seconds * 10 * known.length;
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
  return shards.map((shard) => shard.files.sort());
}
