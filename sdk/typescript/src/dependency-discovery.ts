import { ConfigurationError } from "./errors.js";
import { exploitabilityBatchSchema } from "./exploitability/batch.js";
import { exploitabilityReportSchema } from "./exploitability/report/schema.js";
import { readDependencyTarget } from "./exploitability/source-identity.js";

export interface DependencyDiscoveryOptions {
  /** Parsed JSON from `cs exploitability check` for this checkout and commit. */
  exploitability: unknown;
}

export type DependencyIntake = Awaited<
  ReturnType<typeof buildDependencyPackets>
>;

/** Forward open questions and reviewed callers, never a raw inventory or an analyzer transcript. */
export async function buildDependencyPackets(
  input: DependencyDiscoveryOptions,
  repository: string,
  signal?: AbortSignal,
) {
  const parsed = exploitabilityBatchSchema
    .or(exploitabilityReportSchema)
    .safeParse(input?.exploitability);
  if (!parsed.success)
    throw new ConfigurationError(
      "dependencyDiscovery.exploitability requires a JSON report from cs exploitability check.",
    );
  const document = parsed.data;
  const batch = "checks" in document ? document : undefined;
  const target = await readDependencyTarget(repository, signal);
  const checks =
    "checks" in document ? document.checks : [{ report: document, purls: [] }];
  if (
    !target ||
    !document.target ||
    [document.target, ...checks.map(({ report }) => report.target)].some(
      (identity) =>
        identity &&
        (identity.repository !== target.repository ||
          identity.sha !== target.sha),
    )
  )
    throw new ConfigurationError(
      "Exploitability evidence must match the current repository and Git revision.",
    );

  const coverage = {
    target,
    ruledOut: 0,
    ruledOutCallers: 0,
    blocked: 0,
    unreviewed: 0,
    pending: batch?.pending.length ?? 0,
    skippedComponents: batch?.skippedComponents ?? [],
  };
  const packets = checks.flatMap(({ report, purls }, checkIndex) => {
    if (report.status === "blocked") coverage.blocked++;
    return report.vulnerabilities.flatMap((issue, vulnerabilityIndex) => {
      if (
        issue.status !== "complete" ||
        issue.result.review.status !== "approved"
      ) {
        coverage.unreviewed++;
        return [];
      }
      const { verdict, reason, questions } = issue.result;
      if (verdict === "ruled_out") {
        coverage.ruledOut++;
        return [];
      }
      const callers = issue.findings.flatMap((use) => {
        if (use.verdict === "ruled_out") {
          coverage.ruledOutCallers++;
          return [];
        }
        const {
          analyzer,
          component,
          version,
          location,
          verdict,
          reason,
          proof,
          evidence,
          trace,
          place,
        } = use;
        return [
          {
            analyzer,
            component,
            version,
            location,
            verdict,
            reason,
            proof,
            evidence: evidence.map(
              ({ path, startLine, endLine, supports }) => ({
                path,
                startLine,
                endLine,
                supports,
              }),
            ),
            trace,
            deployment: use.deployment,
            selection: place.dependencySelection,
            questions: place.unresolvedQuestions,
          },
        ];
      });
      const unresolved = issue.analyses.flatMap(({ coverage }) =>
        (coverage?.dispositions ?? [])
          .filter((item) => item.kind === "unresolved")
          .map(({ location, reason, evidence, handoff, trace }) => ({
            location,
            reason,
            evidence,
            handoff,
            trace,
          })),
      );
      return [
        {
          source: {
            checkIndex,
            vulnerabilityIndex,
            subject: report.subject,
            purls,
            ...(issue.kind === "advisory"
              ? { advisoryId: issue.id }
              : { description: issue.description }),
          },
          verdict,
          reason,
          questions,
          callers,
          unresolved,
        },
      ];
    });
  });
  return { packets, coverage };
}
