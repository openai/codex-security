import { z } from "zod";

const pathName = z.string().min(1);
const repositoryTarget = z.object({
  kind: z.literal("repository"),
  paths: z.array(pathName).length(0),
});
const pathsTarget = z.object({
  kind: z.literal("paths"),
  paths: z.tuple([pathName], pathName),
});
const diffTarget = z.object({
  kind: z.enum(["refs", "working_tree"]),
  paths: z.array(pathName).length(0),
  base: z.string(),
  head: z.string(),
  baseRef: z.string(),
  headRef: z.string(),
});

/** The SDK always resolves both endpoints, including HEAD for working trees. */
export const resolvedTargetSchema = z.discriminatedUnion("kind", [
  repositoryTarget,
  pathsTarget,
  diffTarget,
]);
export type ResolvedTarget = z.infer<typeof resolvedTargetSchema>;

// Historical recipes may have only a base revision, without the original ref names.
export const savedTargetSchema = z.discriminatedUnion("kind", [
  repositoryTarget,
  pathsTarget,
  diffTarget.partial({ base: true, head: true, baseRef: true, headRef: true }),
]);
