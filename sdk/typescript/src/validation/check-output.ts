import { randomUUID } from "node:crypto";
import { stripVTControlCharacters } from "node:util";
import { closeSync, fstatSync, openSync, writeFileSync } from "node:fs";
import { lstat, open, stat, unlink } from "node:fs/promises";
import { dirname, join } from "node:path";
import { Formatter } from "incur";
import * as reachability from "./reachability.js";
import * as schema from "./report/schema.js";
import { parseSubject } from "./package.js";
import { publishExclusive } from "../runtime.js";
import { formatSecurityPolicyText } from "../security-policy.js";
import { asRecord } from "../record.js";
import { CodexSecurityError, errorMessage } from "../errors.js";
import type { DependencyTarget } from "./source-identity.js";

type BlockedCheck = {
  target?: DependencyTarget;
  status: "blocked";
  code: "INVESTIGATION_BLOCKED";
  reason: string;
};
export class DependencyInvestigationBlockedError extends CodexSecurityError {
  constructor(
    readonly outcome: BlockedCheck &
      Partial<reachability.DependencyBlockDetails> & { cve?: string },
    cause: unknown,
    readonly halt = false,
  ) {
    super(`Dependency investigation blocked: ${outcome.reason}`, { cause });
  }
}

async function existing(path: string) {
  return lstat(path).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "ENOENT") throw error;
    return undefined;
  });
}

export type DependencyProgressSink = (
  type: string,
  subject?: string,
  details?: Record<string, unknown>,
) => void;

export type AnalyzerName = schema.ExploitabilityAnalysis["analyzer"];
type VulnerabilityDraft = schema.ExploitabilityVulnerabilityDraft;
export type VulnerabilityIdentity = schema.VulnerabilityIdentity;
export interface AnalyzerBatch {
  target?: DependencyTarget;
  status: "complete" | "blocked";
  vulnerabilities: VulnerabilityDraft[];
  reason?: string;
  /** An operational failure or safeguard prevents any further model calls. */
  halt?: boolean;
}
export interface PreparedAnalyzer {
  name: AnalyzerName;
  run: (emit: DependencyProgressSink) => Promise<AnalyzerBatch>;
}

export function blockedCheckFromError(error: unknown): BlockedCheck {
  return error instanceof DependencyInvestigationBlockedError
    ? error.outcome
    : {
        status: "blocked",
        code: "INVESTIGATION_BLOCKED",
        reason: errorMessage(error),
      };
}

export function incompleteVulnerability(
  identity: VulnerabilityIdentity,
  analyzer: AnalyzerName,
  outcome: { block: BlockedCheck } | { pending: string },
): VulnerabilityDraft {
  const analysis = (
    "block" in outcome
      ? {
          analyzer,
          status: "blocked",
          reason: outcome.block.reason,
          audit: outcome,
        }
      : { analyzer, status: "pending", reason: outcome.pending }
  ) satisfies schema.ExploitabilityAnalysis;
  return {
    ...identity,
    status: analysis.status,
    result: null,
    analyses: [analysis],
    findings: [],
  };
}

export function completedVulnerability(
  identity: VulnerabilityIdentity,
  analysis: import("zod").z.input<
    typeof schema.exploitabilityAnalysisSchema
  > & {
    status: "complete";
  },
  findings: reachability.ReviewedDependencyUse[],
): VulnerabilityDraft {
  return {
    ...identity,
    status: "complete",
    result: null,
    analyses: [schema.exploitabilityAnalysisSchema.parse(analysis)],
    findings: findings.map((use) => ({ ...use, analyzer: analysis.analyzer })),
  };
}

export function assembleExploitabilityReport(
  subject: string,
  batches: readonly AnalyzerBatch[],
  skipped: readonly AnalyzerName[] = [],
): schema.ExploitabilityReportDraft {
  const identity = parseSubject(subject);
  const report: schema.ExploitabilityReportDraft = {
    schemaVersion: 4,
    subject: identity,
    status: "complete",
    vulnerabilities: [],
  };
  const byKind = new Map<
    VulnerabilityDraft["kind"],
    Map<string, VulnerabilityDraft>
  >([
    ["advisory", new Map()],
    ["hypothesis", new Map()],
  ]);
  for (const batch of batches) {
    if (batch.target) {
      if (
        report.target &&
        (report.target.repository !== batch.target.repository ||
          report.target.sha !== batch.target.sha)
      )
        throw new CodexSecurityError(
          "Analyzers reported different checkout identities.",
        );
      report.target = batch.target;
    }
    if (batch.status === "blocked") {
      report.status = "blocked";
      report.reason ??= batch.reason;
    }
    for (const vulnerability of batch.vulnerabilities) {
      if (
        identity.kind === "advisory" &&
        (vulnerability.kind !== "advisory" ||
          vulnerability.id.toUpperCase() !== identity.id)
      )
        throw new CodexSecurityError("Analyzer reported a different advisory.");
      const { kind } = vulnerability;
      // Unknown entries must reach report validation without merging.
      const index = byKind.get(kind);
      const key =
        kind === "advisory" ? vulnerability.id : vulnerability.description;
      const existing = index?.get(key);
      if (existing) {
        existing.analyses.push(...vulnerability.analyses);
        existing.findings.push(...vulnerability.findings);
        if (
          existing.status !== "blocked" &&
          vulnerability.status !== "complete"
        )
          existing.status = vulnerability.status;
      } else {
        const first = {
          ...vulnerability,
          analyses: [...vulnerability.analyses],
          findings: [...vulnerability.findings],
        };
        index?.set(key, first);
        report.vulnerabilities.push(first);
      }
    }
  }
  for (const vulnerability of report.vulnerabilities)
    for (const analyzer of skipped)
      vulnerability.analyses.push({
        analyzer,
        status: "skipped",
        reason: "No analyzer input was supplied.",
      });
  return report;
}

export async function runPreparedAnalyzers(
  plans: readonly PreparedAnalyzer[],
  subject: string,
  emit: DependencyProgressSink,
  signal: AbortSignal,
  options: {
    skipped?: readonly AnalyzerName[];
    vulnDescription?: string;
    synthesize: (
      vulnerability: VulnerabilityDraft,
    ) => Promise<schema.ExploitabilityResult>;
  },
): Promise<schema.ExploitabilityReport> {
  if (!plans.length)
    throw new CodexSecurityError(
      "No analyzer has input. Supply --analyzer-input stacks=PATH or enable the repository analyzer.",
    );
  const batches: AnalyzerBatch[] = [];
  for (const { name, run } of plans) {
    signal.throwIfAborted();
    let batch: AnalyzerBatch;
    try {
      batch = await run((type, target, details) =>
        emit(type, target, { ...details, analyzer: name }),
      );
    } catch (error) {
      signal.throwIfAborted();
      const block = blockedCheckFromError(error);
      const identity = parseSubject(subject);
      const vulnerability: VulnerabilityIdentity | undefined =
        identity.kind === "advisory"
          ? identity
          : options.vulnDescription
            ? { kind: "hypothesis", description: options.vulnDescription }
            : undefined;
      batch = {
        status: "blocked",
        reason: block.reason,
        halt: true,
        vulnerabilities: vulnerability
          ? [incompleteVulnerability(vulnerability, name, { block })]
          : [],
      };
    }
    batches.push(batch);
    if (batch.halt) break;
  }
  let halted = batches.at(-1)?.halt ?? false;
  const pending = plans.slice(batches.length).map((plan) => plan.name);
  const report = assembleExploitabilityReport(
    subject,
    batches,
    options.skipped,
  );
  for (const vulnerability of report.vulnerabilities) {
    for (const analyzer of pending)
      vulnerability.analyses.push({
        analyzer,
        status: "pending",
        reason: "An earlier analyzer stopped the investigation.",
      });
    if (vulnerability.status !== "complete") continue;
    if (halted) {
      vulnerability.status = "pending";
      continue;
    }
    try {
      vulnerability.result = await options.synthesize(vulnerability);
    } catch (error) {
      signal.throwIfAborted();
      vulnerability.status = "blocked";
      report.status = "blocked";
      report.reason = [report.reason, errorMessage(error)]
        .filter(Boolean)
        .join("\n");
      halted =
        !(error instanceof DependencyInvestigationBlockedError) || error.halt;
    }
  }
  return schema.exploitabilityReportSchema.parse(report);
}

const stages: Record<string, string> = {
  advisory_lookup: "Looking up advisories",
  supplied_advisory: "Using the supplied vulnerability description",
  investigate: "Starting source investigation",
  review: "Reviewing evidence",
  review_follow_up: "Investigating questions raised by review",
};
const verdictNames = Object.fromEntries(
  Object.entries(reachability.dependencyVerdictLabels).map(([key, label]) => [
    key,
    label.toLowerCase(),
  ]),
);

function progressParts(...parts: unknown[]) {
  return parts.filter(Boolean).join(" · ");
}

function progressLine(type: string, fields: Record<string, unknown>) {
  switch (type) {
    case "stage":
      return stages[String(fields["stage"])];
    case "reviewed":
      return progressParts(
        verdictNames[String(fields["verdict"])],
        fields["location"],
        fields["scope"],
        fields["reason"],
      );
    case "report_ready": {
      const counts = Object.entries(asRecord(fields["verdicts"]) ?? {}).filter(
        ([, n]) => typeof n === "number" && n > 0,
      );
      return progressParts(
        "Investigation summary",
        ...counts.map(([key, n]) => `${n} ${verdictNames[key]}`),
        !counts.length &&
          (fields["subjectKind"] === "findings"
            ? "0 findings"
            : "0 reviewed uses"),
        fields["limitations"] && `${fields["limitations"]} limitations`,
        fields["path"] && `Report saved · ${fields["path"]}`,
      );
    }
    case "finished":
      if (fields["outcome"] !== "completed")
        return `Investigation ${fields["outcome"]}`;
  }
}

function reportSummary(report: schema.CheckReport) {
  const verdicts = {
    exploitable: 0,
    potentially_exploitable: 0,
    ruled_out: 0,
    unknown: 0,
  };
  let limitations = 0;
  for (const vulnerability of report.vulnerabilities) {
    if (vulnerability.result) verdicts[vulnerability.result.verdict]++;
    if (vulnerability.kind === "finding") continue;
    for (const analysis of vulnerability.analyses)
      limitations += analysis.coverage?.limitations.length ?? 0;
  }
  return {
    verdicts,
    limitations,
    ...(report.subject.kind === "findings" && { subjectKind: "findings" }),
  };
}

type ReportFileFormat = Formatter.Format | "html";

export async function writeDependencyReportFile(
  reportFile: string,
  result: unknown,
  signal: AbortSignal,
  format: ReportFileFormat = "json",
) {
  signal.throwIfAborted();
  const content =
    format === "html"
      ? (await import("./report/renderer.js")).renderDependencyReport(result)
      : format === "md"
        ? (await import("./report/text.js")).renderDependencyReportMarkdown(
            result,
          )
        : Formatter.format(result, format);
  signal.throwIfAborted();
  const body = content.endsWith("\n") ? content : content + "\n";
  const temporary = join(dirname(reportFile), `.report-${randomUUID()}.tmp`);
  const file = await open(temporary, "wx", 0o600);
  try {
    await file.writeFile(body).finally(() => file.close());
    signal.throwIfAborted();
    // The exclusive copy fallback can expose the path before the save finishes.
    await publishExclusive(temporary, reportFile);
  } finally {
    await unlink(temporary).catch(() => {});
  }
}

export async function withDependencyCheckOutput<T extends schema.CheckReport>(
  options: {
    subject: string;
    display?: (line: string) => void;
    reportFile?: string;
    reportFormat?: ReportFileFormat;
    progressEvents?: string;
    signal: AbortSignal;
    warn: (message: string) => void;
  },
  run: (emit: DependencyProgressSink, progressPath?: string) => Promise<T>,
): Promise<T> {
  const { reportFile, progressEvents, signal } = options;
  if (reportFile) {
    if (await existing(reportFile))
      throw new CodexSecurityError(
        `Report destination already exists: ${reportFile}`,
      );
    if (!(await stat(dirname(reportFile))).isDirectory())
      throw new CodexSecurityError(
        "Report destination requires an existing parent directory.",
      );
  }
  let fd: number | undefined;
  let failedProgress = false;
  function warn(error: unknown) {
    if (failedProgress) return;
    failedProgress = true;
    try {
      options.warn(
        `Could not write dependency progress: ${errorMessage(error)}`,
      );
    } catch {}
  }
  if (progressEvents) {
    try {
      fd = openSync(progressEvents, "wx", 0o600);
    } catch (error) {
      warn(error);
    }
  }
  const started = Date.now();
  function emit(
    type: string,
    subject = options.subject,
    details?: Record<string, unknown>,
  ) {
    if (options.display) {
      // Optional terminal progress must not change whether the report is saved.
      try {
        const label = progressLine(type, details ?? {});
        if (label)
          options.display(
            formatSecurityPolicyText(
              progressParts(subject, details?.["analyzer"], label),
            ),
          );
      } catch {}
    }
    if (fd === undefined || failedProgress) return;
    try {
      writeFileSync(
        fd,
        JSON.stringify({
          schemaVersion: 1,
          elapsedMs: Math.max(0, Date.now() - started),
          timestamp: new Date().toISOString(),
          type,
          subject,
          ...details,
        }) + "\n",
      );
    } catch (error) {
      warn(error);
    }
  }
  try {
    // Compare the new file itself so directory aliases and case folding work.
    if (fd !== undefined && progressEvents && reportFile) {
      const target = await existing(reportFile);
      if (target) {
        const progress = fstatSync(fd);
        if (target.dev === progress.dev && target.ino === progress.ino) {
          closeSync(fd);
          fd = undefined;
          await unlink(progressEvents);
          throw new CodexSecurityError(
            "Report and progress files must have different paths.",
          );
        }
      }
    }
    signal.throwIfAborted();
    const result = await run(
      emit,
      fd === undefined ? undefined : progressEvents,
    );
    signal.throwIfAborted();
    if (result.status === "blocked") {
      emit("finished", options.subject, { outcome: "blocked" });
      return result;
    }
    if (reportFile)
      await writeDependencyReportFile(
        reportFile,
        result,
        signal,
        options.reportFormat,
      );
    emit("report_ready", options.subject, {
      ...reportSummary(result),
      ...(reportFile && { path: reportFile }),
    });
    emit("finished", options.subject, { outcome: "completed" });
    return result;
  } catch (error) {
    const outcome = signal.aborted
      ? "interrupted"
      : error instanceof DependencyInvestigationBlockedError
        ? "blocked"
        : "failed";
    emit("finished", options.subject, { outcome });
    throw error;
  } finally {
    if (fd !== undefined)
      try {
        closeSync(fd);
      } catch (error) {
        warn(error);
      }
  }
}

function oneLine(value: string): string {
  return formatSecurityPolicyText(
    stripVTControlCharacters(value)
      .replaceAll(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\s]+/gu, " ")
      .trim(),
  );
}

export function emitReviewed(
  emit: DependencyProgressSink | undefined,
  subject: string,
  use: Pick<
    reachability.ReviewedDependencyUse,
    "verdict" | "component" | "version" | "location" | "proof"
  >,
  reason: string,
) {
  const site = use.proof?.sink?.callSite;
  emit?.("reviewed", subject, {
    location: oneLine(site ? site.path + ":" + site.line : use.location),
    verdict: use.verdict,
    component: oneLine(use.component),
    ...(use.version && { version: oneLine(use.version) }),
    reason: oneLine(reason),
  });
}
