import { z } from "zod";
import type { DependencyAlert } from "./dependency-leads.js";
import { cveIdSchema } from "./validation/package.js";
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

  function issues({ ruleId, context = {} }: LeadResult) {
    const { aliasGroups = [], citedRules = [], findingLeadId } = context;
    const direct = findingLeadId === undefined ? [ruleId] : [];
    const found = new Set<string>();
    for (const name of [...direct, ...citedRules, ...aliasGroups.flat()]) {
      if (!name) continue;
      const id = normalize(name);
      const root = roots.get(id);
      if (root) found.add(root);
      else if (isAdvisoryId(id)) found.add(id);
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
    const { context, ...original } = alert;
    const found = issues(alert);
    const imported = context?.findingLeadId !== undefined;
    const label = imported ? context.findingLeadId : ruleId;
    const parsed = cveIdSchema.safeParse(label?.toUpperCase());
    const cves = parsed.success ? [parsed.data] : [];
    // Retain aliases learned from other inputs so the export can stand alone.
    const groups = [...found].map((id) => aliases.get(id) ?? [id]);
    const ids = groups.flat();
    const advisoryAliasGroups = groups.filter((group) => group.length > 1);
    return {
      citation: {
        report,
        run,
        ...original,
        // Explicit empty lists preserve the distinction when re-exported.
        ...(imported && { cveIds: cves }),
        ...((imported || ids.length > 0) && { advisoryIds: ids.sort() }),
        ...(advisoryAliasGroups.length > 0 && { advisoryAliasGroups }),
        ...("sha256" in input && { sha256: input.sha256 }),
      },
      cves,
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

  // Start only if a dependency issue and a distinct second lead are citable.
  const id = matches[0]?.ids[0];
  const first = id && roots.get(normalize(id));
  const canChain =
    first !== undefined && results.some((result) => !issues(result).has(first));
  return {
    reports,
    resolveChain,
    hasDependencies: matches.length > 0,
    canChain,
  };
}

export type LeadInputs = ReturnType<typeof indexLeadReports>;

export function citeChain(
  steps: ReturnType<LeadInputs["resolveChain"]>,
  chainDescription?: string,
) {
  const [lead, ...chain] = steps.map((step) => step.citation);
  if (!chain.length) return lead;
  return {
    ...lead,
    chain,
    cveIds: [...new Set(steps.flatMap((step) => step.cves))],
    chainDescription,
  };
}
