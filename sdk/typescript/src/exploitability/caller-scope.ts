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
