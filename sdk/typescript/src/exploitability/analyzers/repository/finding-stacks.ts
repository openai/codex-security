import { captureObservations, readStackCaptures } from "../stacks/packet.js";

/** Share the observed calls across findings without assuming a dependency or sink. */
export async function prepareFindingStacks(
  input: string,
  signal: AbortSignal,
  repository = process.cwd(),
  nonSourcePaths?: Set<string>,
) {
  const { captures, paths } = await readStackCaptures(
    input,
    repository,
    signal,
  );
  for (const path of paths) nonSourcePaths?.add(path);
  return {
    frameOrder: "leaf-first",
    captures: captures.map((capture, index) => {
      const observations = captureObservations(capture, index, []);
      // Even an empty query has an observation ID and a coverage disposition.
      const first = observations[0]!;
      return {
        ...capture,
        status: first.status,
        ...(first.stack === null && { id: first.id }),
        // Keep locations, source revisions and build IDs as reported. A frame
        // is not a verified citation into the checkout under investigation.
        stacks: observations.flatMap(({ id, stack }) =>
          stack ? [{ id, ...stack }] : [],
        ),
      };
    }),
  };
}
