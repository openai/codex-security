import { text, filePath } from "./schemas.js";
import { endpointScope } from "./caller-scope.js";
import { investigationSubject } from "./package.js";
import { Cli, type Formatter, z } from "incur";
import type { CyberAccessProgram } from "@openai/codex-sdk";
import {
  analyzerInputOptions,
  htmlReportFilename,
  investigationOptions,
  reportFileOption,
  type ReportPrefix,
} from "./options.js";
import type { FindingInput } from "./analyzers/repository/findings.js";
import { readUtf8InputFile } from "../prompt-files.js";
import { environmentEntry } from "../auth.js";
import { resolveConfigPath } from "../config-path.js";
import {
  withDependencyCheckOutput,
  writeDependencyReportFile,
  runPreparedAnalyzers,
  type AnalyzerName,
  type PreparedAnalyzer,
} from "./check-output.js";
import { checkReportSchema } from "./report/schema.js";
import { synthesizeVulnerabilityResult } from "./report/synthesis.js";
import { formatSecurityPolicyText } from "../security-policy.js";
import { prepareDependencyReport } from "./report/model.js";
import {
  summarizeDependencyReport,
  renderDependencyReportMarkdown,
} from "./report/text.js";
import { CodexSecurityError } from "../errors.js";
import {
  readProjectConfig,
  projectValidation,
  type ProjectConfigSource,
} from "../project-config.js";
import { dependencyAnalyzersSchema } from "../project-config-schema.js";
import {
  enclosingGitWorktreeRoot,
  gitMarkerRoot,
  gitProtectionRoots,
  normalizeRepository,
  resolveRepositoryPath,
} from "../targets.js";
import { isWithin } from "../trusted-executable.js";
import type { InvestigationToolFactory } from "./investigation-session.js";
import type { ScanTokenUsage } from "../cost-model.js";
import {
  selectDependencyEvidenceServers,
  type DependencyEvidenceRecord,
  type DependencyEvidenceFailure,
} from "./evidence-sources.js";
import { investigationSkill } from "./instructions.js";

import { executeInvestigationRun, investigationCommands } from "./hosted.js";
import { SHORT_CLI_NAME } from "../version.js";

export interface DependencyAgentRequest {
  prompt: string;
  outputSchemaPath?: string;
  directory: string;
  signal: AbortSignal;
  model?: string;
  effort?: string;
  codex?: string[];
  cyberAccessProgram?: CyberAccessProgram;
  stackTarget?: string;
  readOnly?: boolean;
  coordinator?: boolean;
  onCoordinatorAnswer?: (answer: string) => Promise<string | undefined>;
  investigationTools?: InvestigationToolFactory;
  onUsage?: (usage: ScanTokenUsage) => void;
  onEvidence?: (record: DependencyEvidenceRecord) => void;
  onEvidenceFailure?: (
    call: DependencyEvidenceFailure,
    result?: Record<string, unknown>,
  ) => void;
  onEvidenceStartup?: (
    server: string,
    status: import("./analyzers/repository/blocked-evidence.js").DependencyStartupStatus,
    required: boolean,
    error: unknown,
  ) => void;
  abortInvestigation?: (args: unknown, thread: string) => unknown;
  onEvidenceDiagnostic?: (message: string) => void;
}

export type InvestigationAgent = (
  request: DependencyAgentRequest,
) => Promise<string>;

export interface DependencyCliContext {
  outputFilters: readonly (string | undefined)[];
  htmlReportRequested?(): boolean;
  reportPrefix: ReportPrefix;
  environment: NodeJS.ProcessEnv;
  stderr: Pick<NodeJS.WritableStream, "write">;
  setExitCode(code: number, format: Formatter.Format): void;
  currentDirectory(): string;
  recordsInput: AsyncIterable<Buffer | string>;
  withSignal<T>(run: (signal: AbortSignal) => Promise<T>): Promise<T>;
  createAgent(
    project: ProjectConfigSource | undefined,
    checkoutOwned: boolean,
  ): Promise<InvestigationAgent>;
}

function stackInputPath(
  values: string[],
  enabled: readonly AnalyzerName[],
  cwd: string,
) {
  let path: string | undefined;
  for (const value of values) {
    const separator = value.indexOf("=");
    if (separator < 1 || !value.slice(separator + 1).trim())
      throw new CodexSecurityError("Use --analyzer-input NAME=PATH.");
    const name = value.slice(0, separator).trimStart();
    const analyzer = dependencyAnalyzersSchema.keyof().safeParse(name);
    if (!analyzer.success || !enabled.includes(analyzer.data))
      throw new CodexSecurityError(
        `Analyzer "${name}" is unknown or disabled in validation.analyzers.`,
      );
    if (name === "repository")
      throw new CodexSecurityError(
        "The repository analyzer uses the checkout and takes no input path.",
      );
    if (path !== undefined)
      throw new CodexSecurityError(`Duplicate --analyzer-input for ${name}.`);
    path = resolveConfigPath(cwd, value.slice(separator + 1));
  }
  return path;
}

function dependencyReportDestination(
  cwd: string,
  requested: string | undefined,
  context: DependencyCliContext,
  format: Formatter.Format | undefined,
) {
  const html = context.htmlReportRequested?.();
  const path =
    requested ??
    (html
      ? htmlReportFilename(
          context.reportPrefix,
          new Date().toISOString().replace(/[-:.]/gu, ""),
        )
      : undefined);
  return {
    reportFile: path && resolveConfigPath(cwd, path),
    reportFormat: html ? "html" : (format ?? "json"),
  } as const;
}

function presentDependencyResult<T>(
  result: T,
  context: DependencyCliContext,
  format: string,
  options: { summary?: boolean; savedPath?: string } = {},
): T | string {
  // Older validation scripts select the assessment text by name. Only
  // materialize it for that selector, keeping the JSON report unchanged.
  if (context.outputFilters.includes("report"))
    return {
      ...result,
      report: renderDependencyReportMarkdown(result).trimEnd(),
    };
  if (context.outputFilters.length) return result;
  if (
    context.htmlReportRequested?.() ||
    (format === "md" && options.savedPath)
  ) {
    const summary = summarizeDependencyReport(prepareDependencyReport(result));
    // A blocked investigation has no completed artifact to link.
    return options.savedPath
      ? summary + "\n\n" + formatSecurityPolicyText(options.savedPath)
      : summary;
  }
  if (format === "md") return renderDependencyReportMarkdown(result).trimEnd();
  if (options.summary && format === "toon")
    return summarizeDependencyReport(prepareDependencyReport(result));
  return result;
}

const checkOptions = z.object({
  ...investigationOptions.shape,
  model: text.optional().describe("Model used for the investigation."),
  effort: text.optional().describe("Reasoning effort for the investigation."),
  config: filePath
    .optional()
    .describe("Codex Security project configuration file."),
  codex: z
    .array(text)
    .default([])
    .describe("Pass a Codex model or provider configuration override."),
  vulnDescription: text
    .optional()
    .describe("Describe the vulnerability to investigate for a named package."),
});

type InvestigationTarget =
  | { kind: "dependency"; subject: string; description?: string }
  | {
      kind: "findings";
      inputs: FindingInput[];
      context?: string;
      contextPaths?: string[];
      knowledgeBasePath?: string;
    };

export async function runInvestigation(
  context: DependencyCliContext,
  target: InvestigationTarget,
  options: z.infer<typeof checkOptions>,
  format: Formatter.Format,
  formatExplicit: boolean,
) {
  // Keep free-form finding text out of progress events.
  const subject = target.kind === "dependency" ? target.subject : "findings";
  const description =
    target.kind === "dependency" ? target.description : undefined;
  const cwd = context.currentDirectory();
  return context.withSignal(async (signal) => {
    const dir = await normalizeRepository(cwd, signal);
    const repository = await enclosingGitWorktreeRoot(dir, signal, {
      requireIfPresent: true,
    });
    if (!repository)
      throw new CodexSecurityError(
        "This investigation requires a Git checkout.",
      );
    const selectedConfig =
      options.config ??
      environmentEntry(
        context.environment ?? process.env,
        "CODEX_SECURITY_PROJECT_CONFIG",
      );
    const config =
      selectedConfig === undefined
        ? undefined
        : resolveConfigPath(cwd, selectedConfig);
    const project = config ? await readProjectConfig(config, cwd) : undefined;
    // Check both the location the caller selected and the file it resolves to.
    const checkoutOwned =
      project?.path !== undefined &&
      ((await gitProtectionRoots(project.directory, signal, true)).length > 0 ||
        (await gitMarkerRoot(project.path, signal, "nearest", true)) !== null);
    const runAgent = await context.createAgent(project, checkoutOwned);
    const settings = {
      model: options.model,
      effort: options.effort,
      codex: options.codex,
      cyberAccessProgram:
        options.cyberAccessProgram ?? project?.input.scan?.cyber_access_program,
    };
    const destination = dependencyReportDestination(
      cwd,
      options.reportFile,
      context,
      formatExplicit ? format : undefined,
    );
    const display = (line: string) => context.stderr.write(line + "\n");
    const progressEvents =
      options.progressEvents && resolveConfigPath(cwd, options.progressEvents);
    const result = await withDependencyCheckOutput(
      {
        subject,
        display,
        warn: display,
        signal,
        ...destination,
        progressEvents,
      },
      async (emit) => {
        const check = projectValidation(project?.input);
        const scope = check?.scope;
        // Config limits eligibility. Only analyzers whose inputs are
        // available prepare a run. Validate them all before the first call.
        const configured = check?.analyzers;
        const enabled = configured
          ? (Object.keys(configured) as AnalyzerName[])
          : dependencyAnalyzersSchema.keyof().options;

        const override = stackInputPath(options.analyzerInput, enabled, cwd);
        const capture = configured?.stacks?.input;
        const stackInput =
          override ??
          (capture && resolveConfigPath(project?.directory ?? cwd, capture));
        if (
          checkoutOwned &&
          !override &&
          stackInput &&
          !isWithin(repository, stackInput)
        )
          throw new CodexSecurityError(
            "A checkout project file cannot select external stack captures. Supply --analyzer-input stacks=PATH or use a trusted project file outside Git worktrees.",
          );
        if (target.kind === "findings") {
          if (!enabled.includes("repository"))
            throw new CodexSecurityError(
              "Checking findings requires the repository analyzer.",
            );
          const { checkFindings } =
            await import("./analyzers/repository/findings.js");
          return checkFindings({
            ...settings,
            directory: repository,
            sourceRoot: dir,
            nonSourcePaths: [
              ...target.inputs.map((input) => input.path),
              ...(target.contextPaths ?? []),
              project?.path,
              stackInput,
              destination.reportFile,
              progressEvents,
            ].filter((path): path is string => path !== undefined),
            inputs: target.inputs,
            context: target.context,
            knowledgeBasePath: target.knowledgeBasePath,
            stackInput,
            scope,
            sources: options.sources,
            sinks: options.sinks,
            signal,
            emit,
            runAgent,
          });
        }
        const endpoints = endpointScope(options);
        const plans: PreparedAnalyzer[] = [];
        const skipped: AnalyzerName[] = [];
        for (const name of enabled) {
          if (name === "repository") {
            // The repository launch checks its servers. If another analyzer
            // would run first, catch the configuration error before it starts.
            const evidenceSources = check?.evidence_sources;
            if (plans.length && evidenceSources?.length)
              selectDependencyEvidenceServers(
                evidenceSources,
                project?.input.codex?.["mcp_servers"],
              );
            const { runReviewedDependencyCheck } =
              await import("./analyzers/repository/check.js");
            plans.push({
              name,
              run: (onProgress) =>
                runReviewedDependencyCheck(
                  {
                    directory: repository,
                    subject,
                    vulnDescription: description,
                    scope: scope?.instructions,
                    excludePaths: scope?.exclude_paths,
                    endpointScope: endpoints,
                    evidenceSources,
                    onProgress,
                    signal,
                    ...settings,
                  },
                  { runAgent },
                ),
            });
            continue;
          }
          const input = stackInput;
          if (!input) {
            skipped.push("stacks");
            continue;
          }
          const { prepareStackAnalyzer } =
            await import("./analyzers/stacks/launcher.js");
          const runStack = await prepareStackAnalyzer({
            subject,
            input,
            vulnDescription: description,
            callerScope: scope?.instructions,
            endpointScope: endpoints,
            repository,
            signal,
            runAgent: (request) => runAgent({ ...request, ...settings }),
          });
          plans.push({
            name,
            run: runStack,
          });
        }
        return runPreparedAnalyzers(plans, subject, emit, signal, {
          skipped,
          vulnDescription: description,
          synthesize: (vulnerability) =>
            synthesizeVulnerabilityResult(vulnerability, {
              directory: repository,
              signal,
              ...settings,
              runAgent,
            }),
        });
      },
    );
    if (result.status === "blocked") context.setExitCode(2, format);
    return presentDependencyResult(result, context, format, {
      summary: !formatExplicit,
      savedPath:
        result.status === "complete" ? destination.reportFile : undefined,
    });
  });
}

export function createLegacyCheckCli(context: DependencyCliContext) {
  const group = Cli.create("exploitability", {
    description: `Deprecated. Use ${SHORT_CLI_NAME} validate.`,
  });
  return group.command("check", {
    description: `Deprecated. Use ${SHORT_CLI_NAME} validate.`,
    alias: { config: "c" },
    destructive: false,
    mcp: false,
    args: z.object({
      subject: text.describe(
        "A CVE ID, an ecosystem-qualified package such as npm:example, or a .json file containing one finding, a list, or a findings export.",
      ),
    }),
    options: checkOptions.extend({
      reportFile: reportFileOption(context.reportPrefix),
    }),
    output: z.union([checkReportSchema, z.string()]),
    async run({ args, options, format, formatExplicit }) {
      const { subject } = args;
      // Qualified packages such as npm:example.json remain dependency subjects.
      if (
        /\.json$/iu.test(subject) &&
        !/^[a-z][a-z0-9. -]*:[^/\\]/iu.test(subject)
      ) {
        if (options.vulnDescription)
          throw new CodexSecurityError(
            "Findings files cannot be combined with --vuln-description.",
          );
        const cwd = context.currentDirectory();
        const path = resolveConfigPath(cwd, subject);
        const contents = await readUtf8InputFile(path, cwd);
        return runInvestigation(
          context,
          { kind: "findings", inputs: [{ contents, json: true, path }] },
          options,
          format,
          formatExplicit,
        );
      }
      return runInvestigation(
        context,
        { kind: "dependency", subject, description: options.vulnDescription },
        options,
        format,
        formatExplicit,
      );
    },
  });
}

export function createValidationSessionCli(
  context: DependencyCliContext,
  name: "session" | "run" = "session",
) {
  const session = Cli.create(name, {
    description:
      "Manage a dependency validation session with your own agent. Commands return JSON by default.",
  });
  session.command("skill", {
    description: "Print the dependency investigation skill as Markdown.",
    format: "md",
    output: z.string(),
    mcp: false,
    run: () => investigationSkill(),
  });
  const pathOptions = z.object({
    state: filePath.describe("Path to the investigation SQLite file."),
  });
  for (const tool of investigationCommands) {
    const needsInput = "schema" in tool || "workspace" in tool;
    const options =
      tool.name === "init"
        ? pathOptions.extend({
            ...analyzerInputOptions.shape,
            repo: filePath.describe("Target Git checkout."),
            vulnDescription: text
              .optional()
              .describe(
                "Vulnerability question for the package. Required when the subject is a package.",
              ),
            jsonStdin: z
              .boolean()
              .optional()
              .describe(
                "Read optional investigation metadata from standard input.",
              ),
          })
        : tool.name === "finalize" || tool.name === "draft"
          ? pathOptions.extend({
              reportFile: reportFileOption(context.reportPrefix),
            })
          : needsInput
            ? pathOptions.extend({
                jsonStdin: z
                  .boolean()
                  .describe("Read one JSON document from standard input."),
              })
            : pathOptions;
    session.command(tool.name, {
      description: tool.description,
      format: "json",
      ...(tool.name === "init" && {
        args: z.object({
          subject: text.describe(
            "CVE ID or ecosystem-qualified package paired with --vuln-description.",
          ),
        }),
      }),
      options,
      mcp: false,
      async run({ args, options: opts, format, formatExplicit }) {
        return context.withSignal(async (signal) => {
          const dir = context.currentDirectory();
          let input: unknown;
          if ("jsonStdin" in opts && opts.jsonStdin) {
            const chunks: Buffer[] = [];
            for await (const data of context.recordsInput)
              chunks.push(Buffer.from(data));
            input = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          } else if (needsInput && tool.name !== "init") {
            throw new CodexSecurityError(
              "Use --json-stdin to provide input for " + tool.name + ".",
            );
          }
          const subject =
            tool.name === "init"
              ? investigationSubject(
                  args.subject!,
                  "vulnDescription" in opts &&
                    typeof opts.vulnDescription === "string"
                    ? opts.vulnDescription
                    : undefined,
                  SHORT_CLI_NAME,
                )
              : undefined;
          const analyzer =
            tool.name === "init" ? analyzerInputOptions.parse(opts) : undefined;
          const options = {
            state: resolveConfigPath(dir, opts.state),
            subject,
            signal,
            input,
            ...(analyzer && {
              stackInput: stackInputPath(
                analyzer.analyzerInput,
                ["stacks"],
                dir,
              ),
              sources: analyzer.sources,
              sinks: analyzer.sinks,
            }),
            ...("repo" in opts &&
              typeof opts.repo === "string" && {
                repo: resolveRepositoryPath(opts.repo, dir),
              }),
          };
          if (tool.name !== "finalize" && tool.name !== "draft")
            return executeInvestigationRun(tool.name, options);
          const operation = await executeInvestigationRun(tool.name, options);
          const result = operation.report;
          const { reportFile: path, reportFormat } =
            dependencyReportDestination(
              dir,
              "reportFile" in opts && typeof opts.reportFile === "string"
                ? opts.reportFile
                : undefined,
              context,
              formatExplicit ? format : undefined,
            );
          if (path) {
            await writeDependencyReportFile(path, result, signal, reportFormat);
            if (reportFormat !== "html" && reportFormat !== "md")
              context.stderr.write(
                "Report saved · " + formatSecurityPolicyText(path) + "\n",
              );
          }
          if (format === "json" && !context.htmlReportRequested?.())
            return operation;
          return presentDependencyResult(result, context, format, {
            savedPath: path,
          });
        });
      },
    });
  }
  return session;
}
