import { nonempty as text } from "./schemas.js";
import { z } from "zod";
import { safeRelativePath } from "../contract-values.js";

export const dependencyScopeSchema = z
  .strictObject({
    instructions: text
      .optional()
      .describe("Caller-provided investigation boundaries and assumptions."),
    exclude_paths: z
      .array(text)
      .optional()
      .describe(
        "Literal checkout-relative paths to omit from broad discovery. Exact source or build evidence can reopen a path.",
      ),
  })
  .optional();

export const defaultDependencyCallerScope =
  "Assess production services, jobs (including distributed job executors), workers, scheduled or background workloads, and code they deploy or import at runtime. Independent test runners and CI or build surfaces are outside this scope unless the production runtime invokes them.";

export function dependencyExclusions(paths: readonly string[] = []): string[] {
  return [
    ...new Set(
      paths.map((path) =>
        safeRelativePath(path, "validation.scope.exclude_paths entry"),
      ),
    ),
  ];
}

export const endpointScopeSchema = z.strictObject({
  sources: z.array(text).optional(),
  sinks: z.array(text).optional(),
});
export type EndpointScope = z.infer<typeof endpointScopeSchema>;

export function endpointScope(
  options: EndpointScope,
): EndpointScope | undefined {
  const names = (values: string[]) => [...new Set(values)].sort();
  if (!options.sources && !options.sinks) return;
  return {
    ...(options.sources && { sources: names(options.sources) }),
    ...(options.sinks && { sinks: names(options.sinks) }),
  };
}

export function endpointFunctions(scope?: EndpointScope) {
  const named = (name: string) => ({ function: name });
  return {
    ...(scope?.sources && { sources: scope.sources.map(named) }),
    ...(scope?.sinks && { sinks: scope.sinks.map(named) }),
  };
}

export function scopeAssumptions(
  callerScope: string | undefined,
  endpoints: ReturnType<typeof endpointFunctions>,
  excludedSourcePaths?: string[],
) {
  const assumptions = callerScope ? [callerScope] : [];
  for (const [label, value] of [
    ["Operator-supplied complete source boundary", endpoints.sources],
    ["Operator-supplied complete sink boundary", endpoints.sinks],
    ["Paths excluded from broad source searches", excludedSourcePaths],
  ] as const)
    if (value !== undefined)
      assumptions.push(label + ": " + JSON.stringify(value));
  return assumptions.length ? [assumptions.join("\n")] : [];
}
