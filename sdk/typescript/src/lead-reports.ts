import { z } from "zod";
import type { DependencyAlert } from "./dependency-leads.js";
import { cveIdSchema } from "./exploitability/package.js";
import { findingGroupRoots } from "./finding-catalogue.js";
import { isGhsaId } from "./github-identifiers.js";
import type { SarifLeadContext } from "./sarif-leads.js";

type LeadResult = {
  result: number;
  ruleId: string | null;
  package?: string;
  versions?: string[];
  context?: SarifLeadContext;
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

function normalize(id: string) {
  // Advisory IDs are ASCII. Avoid folding Unicode lookalikes into real IDs.
  return id.trim().replace(/[a-z]+/gu, (letters) => letters.toUpperCase());
}

function isAdvisoryId(id: string) {
  return isGhsaId(id) || cveIdSchema.safeParse(id).success;
}

/** Resolve staged citations back to input results and known OSV issues. */
export function indexLeadReports(reports: Map<string, LeadReport>) {
  const inputs = [...reports.values()];
  const matches = inputs.flatMap((input) =>
    "matches" in input ? input.matches : [],
  );
  const results = inputs.flatMap((input) => input.runs.flat());
  const groups = matches
    .map(({ ids }) => ids)
    .concat(results.flatMap((row) => row.context?.aliasGroups ?? []));
  const roots = findingGroupRoots(groups.map((group) => group.map(normalize)));
  const aliases = Map.groupBy(roots.keys(), (id) => roots.get(id)!);

  // An imported finding may cite several defects. That doesn't make them aliases.
  function issues({ ruleId, context = {} }: LeadResult) {
    const { advisoryIds = [], aliasGroups = [], citedRules = [] } = context;
    const ids = advisoryIds.concat(aliasGroups.flat()).map(normalize);
    for (const rule of [ruleId, ...citedRules]) {
      if (!rule) continue;
      const id = normalize(rule);
      if (roots.has(id) || isAdvisoryId(id)) ids.push(id);
    }
    return new Set(ids.map((id) => roots.get(id) ?? id));
  }

  function resolve({ report, run, result, ruleId }: Reference) {
    const input = reports.get(report);
    const alert = input?.runs[run]?.[result];
    if (!input || !alert || alert.ruleId !== ruleId)
      throw new Error(
        `Check the staged report name, zero-based result and original rule ID for ${report} runs[${run}].results[${result}].`,
      );
    const { context, ...original } = alert;
    const found = issues(alert);
    // Retain aliases learned from other inputs so the export can stand alone.
    const ids = [...found].flatMap((id) => aliases.get(id) ?? [id]);
    return {
      citation: {
        report,
        run,
        ...original,
        ...(ids.length > 0 && { advisoryIds: ids.sort() }),
        ...("sha256" in input && { sha256: input.sha256 }),
      },
      issues: found,
      sites: context?.sites,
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
