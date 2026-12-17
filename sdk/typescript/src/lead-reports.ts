import { z } from "zod";
import type { DependencyAlert } from "./dependency-leads.js";
import { findingGroupRoots } from "./finding-catalogue.js";
import type { SourceSite } from "./sarif-leads.js";

type LeadResult = {
  result: number;
  ruleId: string | null;
  package?: string;
  versions?: string[];
  linkedIds?: string[];
  sites?: SourceSite[];
};

export type LeadReport = { runs: LeadResult[][] } & (
  | { sha256: string }
  | { hasScores: boolean; matches: Pick<DependencyAlert, "ids" | "copies">[] }
);

export const leadReference = z.strictObject({
  report: z.string(),
  run: z.int().nonnegative(),
  result: z.int().nonnegative(),
  ruleId: z.string().nullable(),
});
type Reference = z.infer<typeof leadReference>;

/** Resolve staged citations back to input results and known OSV issues. */
export function indexLeadReports(reports: Map<string, LeadReport>) {
  const inputs = [...reports.values()];
  const matches = inputs.flatMap((input) =>
    "matches" in input ? input.matches : [],
  );
  const roots = findingGroupRoots(
    matches.map(({ ids }) => ids.map((id) => id.toUpperCase())),
  );

  // An imported finding may cite several defects. That doesn't make them aliases.
  function issues({ ruleId, linkedIds = [] }: LeadResult) {
    const found = new Set<string>();
    for (const id of [ruleId, ...linkedIds]) {
      const root = id && roots.get(id.toUpperCase());
      if (root) found.add(root);
    }
    return found;
  }

  function resolve({ report, run, result, ruleId }: Reference) {
    const input = reports.get(report);
    const alert = input?.runs[run]?.[result];
    if (!input || !alert || alert.ruleId !== ruleId)
      throw new Error(
        `Check the staged report name, zero-based result and original rule ID for ${report} runs[${run}].results[${result}].`,
      );
    const { linkedIds, sites, ...original } = alert;
    return {
      citation: {
        report,
        run,
        ...original,
        ...("sha256" in input && { sha256: input.sha256 }),
      },
      issues: issues(alert),
      sites,
      copies:
        "matches" in input ? (input.matches[result]?.copies ?? []) : undefined,
    };
  }

  function resolveChain(refs: Reference[]) {
    const seenResults = new Set<string>();
    const seenIssues = new Set<string>();
    const steps = refs.map(resolve);
    for (const { citation, issues } of steps) {
      // Equal scanner rules can describe independent bugs at different sites.
      const key = JSON.stringify([
        citation.report,
        citation.run,
        citation.result,
      ]);
      if (seenResults.has(key))
        throw new Error("Cite each result only once in a chain.");
      seenResults.add(key);
      for (const issue of issues) {
        if (seenIssues.has(issue))
          throw new Error("Do not count the same advisory twice in a chain.");
        seenIssues.add(issue);
      }
    }
    return steps;
  }

  return {
    reports,
    resolveChain,
    hasDependencies: matches.length > 0,
  };
}

export type LeadInputs = ReturnType<typeof indexLeadReports>;
