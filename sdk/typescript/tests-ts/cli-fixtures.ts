import type { FindingPatch } from "../src/remediation.js";
import { join, resolve } from "node:path";
import { writeJson } from "./support/json.js";
import { mkdir, realpath, writeFile } from "node:fs/promises";
import { patchGitBinding, type main } from "../src/cli.js";
import type {
  CodexSecurity,
  CodexSecurityConfig,
  CoverageDocument,
  Finding,
  FindingsDocument,
  JsonObject,
  ScanActivity,
  ScanCost,
  ScanManifest,
  ScanOptions,
  ScanPreflight,
  ScanProgress,
  ScanWorkerStatus,
  SeverityLevel,
  ValidationOptions,
  ValidationResult,
} from "../src/index.js";
import { CodexSecurityError, ScanResult } from "../src/index.js";
import { measurementFromUsage } from "../src/scan-measurement.js";
import type { UpdateNotice } from "../src/version.js";
import { throwing } from "./support/errors.js";

type MainDependencies = NonNullable<Parameters<typeof main>[3]>;

export type OnCodex = (
  ...arguments_: Parameters<MainDependencies["runCodex"]>
) => number | Promise<number>;

export const SYNTHETIC_CREDENTIALS =
  "Authorization: Bearer sk-proj-SYNTHETIC_KEY_123 OPENAI_API_KEY=synthetic https://example.test/?token=SYNTHETIC_QUERY_123";

export async function installStaleSkill(dataHome: string, name: string) {
  const path = join(dataHome, "skills", name);
  const manifest = join(dataHome, "incur");
  await mkdir(manifest, { recursive: true });
  await mkdir(path, { recursive: true });
  await writeFile(join(path, "SKILL.md"), "Previously installed skill.");
  await writeJson(join(manifest, "codex-security.json"), {
    hash: "previous-command-hash",
    skills: [name],
    paths: [path],
  });
}

export function capture(isTTY: boolean | null = false): {
  stream: Pick<NodeJS.WriteStream, "write"> &
    Partial<Pick<NodeJS.WriteStream, "isTTY">>;
  text(): string;
} {
  let value = "";
  return {
    stream: {
      ...(isTTY === null ? {} : { isTTY }),
      write(chunk: string | Uint8Array): boolean {
        value += chunk.toString();
        return true;
      },
    },
    text: () => value,
  };
}

export function fakePreflight(
  repository = "/current/repository",
): ScanPreflight {
  return {
    repository,
    target: { kind: "repository", paths: [] },
    mode: "standard",
    outputDir: null,
    authentication: { method: "stored_credentials", verified: false },
    model: "gpt-5.6-sol",
    reasoningEffort: "xhigh",
  };
}

export const savedRecipe = (
  config: JsonObject = {},
  target: JsonObject = { kind: "repository", paths: [] },
) => ({
  scanId: "scan-original",
  recipe: {
    repository: "/original/repository",
    target,
    mode: "standard",
    config,
  },
});

export function fakeResult(
  severityLevels: readonly SeverityLevel[] = [],
  completeness?: "complete" | "partial" | "unknown",
  usage: unknown = null,
): ScanResult {
  const manifest = {
    documentType: "codex-security.scan-manifest",
    schemaVersion: "1.0",
    scan: {
      id: "scan",
      producer: { name: "codex-security-plugin", version: "1.2.3" },
      status: "completed",
      startedAt: "2026-01-01T00:00:00Z",
      completedAt: "2026-01-01T00:00:01Z",
      target: {
        kind: "directory_snapshot",
        snapshotDigest: `codex-security-snapshot/v1:sha256:${"0".repeat(64)}`,
        targetId: "id",
        displayName: "repo",
      },
      scope: { includePaths: ["."], excludePaths: [] },
      coverageRef: "coverage.json",
      findingsRef: "findings.json",
      artifacts: [],
    },
  } satisfies ScanManifest;
  const findings = {
    documentType: "codex-security.findings",
    schemaVersion: "1.0",
    scanId: "scan",
    findings: severityLevels.map((level) => ({
      severity: { level },
    })) as FindingsDocument["findings"],
  } satisfies FindingsDocument;
  const coverage = {
    documentType: "codex-security.coverage",
    schemaVersion: "1.0",
    scanId: "scan",
    mode: "repository",
    ...(completeness === undefined ? {} : { completeness }),
    inventoryStrategy: "repository",
    includePaths: ["."],
    excludePaths: [],
    surfaces: [],
    explicitExclusions: [],
    deferred: [],
  } satisfies CoverageDocument;
  return new ScanResult({
    manifest,
    findings,
    coverage,
    scanDir: "/tmp/scan",
    threadId: "thread-1",
    turnResult: {
      status: "completed",
      model: "gpt-5.6-sol",
      finalResponse: "done",
      usage,
    },
  });
}

export class FakeSignals {
  readonly listeners = new Map<string, Set<() => void>>();

  public add(signal: string, listener: () => void): void {
    const listeners = this.listeners.get(signal) ?? new Set();
    listeners.add(listener);
    this.listeners.set(signal, listeners);
  }

  public remove(signal: string, listener: () => void): void {
    this.listeners.get(signal)?.delete(listener);
  }

  public emit(signal: string): void {
    for (const listener of this.listeners.get(signal) ?? []) listener();
  }
}

// The default patch response and synthetic Git diff describe the same edit.
const patchFile = "src/finding-1.ts";

export function dependencies(
  options: {
    onConfig?: (config: CodexSecurityConfig) => void;
    onTurn?: (repository: string, options: ScanOptions) => void;
    onRun?: () => void;
    onInterrupt?: () => void;
    onClose?: () => void | Promise<void>;
    onValidate?: (options: ValidationOptions) => Promise<ValidationResult>;
    onCodex?: OnCodex;
    linearClient?: MainDependencies["linearClient"];
    importGitHubAlerts?: MainDependencies["importGitHubAlerts"];
    importGitHubAdvisories?: MainDependencies["importGitHubAdvisories"];
    onRepositoryCommand?: (
      ...arguments_: Parameters<MainDependencies["runRepositoryCommand"]>
    ) => string | Promise<string>;
    onWorkbench?: (
      args: readonly string[],
      input?: string,
      signal?: AbortSignal,
    ) => JsonObject | Promise<JsonObject>;
    readSavedFindings?: MainDependencies["readSavedFindings"];
    onMatch?: MainDependencies["matchFindings"];
    onUpdateCheck?: (signal: AbortSignal) => Promise<UpdateNotice | undefined>;
    currentDirectory?: string;
    preflight?: ScanPreflight;
    environment?: NodeJS.ProcessEnv;
    signals?: FakeSignals;
    result?: ScanResult;
    activities?: ScanActivity[];
    costUpdates?: ScanCost[];
    scanProgress?: ScanProgress[];
    workerStatuses?: ScanWorkerStatus[];
  } = {},
): MainDependencies {
  const signals = options.signals ?? new FakeSignals();
  const result = options.result ?? fakeResult();
  let scannedRepository: string | undefined;
  const security = {
    run: async (repository: string, runOptions: ScanOptions) => {
      scannedRepository = repository;
      options.onTurn?.(repository, runOptions);
      const signal = runOptions.signal;
      signal?.addEventListener("abort", () => options.onInterrupt?.(), {
        once: true,
      });
      options.onRun?.();
      if (!signal?.aborted) {
        runOptions.onScanStarted?.();
        for (const activity of options.activities ?? []) {
          runOptions.onActivity?.(activity);
        }
        for (const cost of options.costUpdates ?? []) {
          const { usage, pricingContext } = result.turnResult;
          const measurement = measurementFromUsage(
            usage,
            cost.model,
            pricingContext,
          );
          runOptions.onMeasurement?.(measurement);
          if (measurement.usage) runOptions.onUsage?.(measurement.usage);
          runOptions.onCost?.(cost);
        }
        for (const progress of options.scanProgress ?? []) {
          runOptions.onProgress?.(progress);
        }
        for (const status of options.workerStatuses ?? []) {
          runOptions.onWorkerStatus?.(status);
        }
      }
      return result;
    },
    preflight: async (repository: string, { maxCostUsd }: ScanOptions = {}) =>
      options.preflight ?? {
        ...fakePreflight(repository),
        ...(maxCostUsd === undefined ? {} : { maxCostUsd }),
      },
    validate: async (validationOptions: ValidationOptions) =>
      options.onValidate?.(validationOptions) ?? {
        disposition: "deferred",
        report: "Additional evidence is needed.",
        outputDir: "/tmp/validation",
        threadId: "validation-thread",
      },
    close: async () => await options.onClose?.(),
  } as Pick<CodexSecurity, "run" | "preflight" | "validate" | "close">;
  return {
    createSecurity: (config) => {
      options.onConfig?.(config);
      return security;
    },
    environment: options.environment ?? {},
    checkForUpdate: async (signal) => await options.onUpdateCheck?.(signal),
    currentDirectory: () => options.currentDirectory ?? "/current/repository",
    now: () => 0,
    setInterval: fakeInterval,
    clearInterval: () => {},
    addSignalListener: (signal, listener) => signals.add(signal, listener),
    removeSignalListener: (signal, listener) =>
      signals.remove(signal, listener),
    writeSynchronously: (stream, value) => stream.write(value),
    forceExit: () => {},
    runCodex: async (...args) => (await options.onCodex?.(...args)) ?? 0,
    patchGitBinding: async (repository) =>
      [resolve("/current/repository"), resolve("/saved/repository")].includes(
        resolve(repository),
      )
        ? undefined
        : patchGitBinding(repository),
    runRepositoryCommand: async (command, args, repository, commandOptions) =>
      (await options.onRepositoryCommand?.(
        command,
        args,
        repository,
        commandOptions,
      )) ?? (args.includes("--name-only") ? patchFile + "\0" : ""),
    ...(options.linearClient === undefined
      ? {}
      : { linearClient: options.linearClient }),
    ...(options.importGitHubAdvisories === undefined
      ? {}
      : { importGitHubAdvisories: options.importGitHubAdvisories }),
    ...(options.importGitHubAlerts === undefined
      ? {}
      : { importGitHubAlerts: options.importGitHubAlerts }),
    runWorkbench: async (args, input, signal) =>
      (await options.onWorkbench?.(args, input, signal)) ??
      (args[0] === "get-scan" &&
      args.includes("--check-target") &&
      scannedRepository !== undefined
        ? { scan: { targetPath: await realpath(scannedRepository) } }
        : { scans: [] }),
    readSavedFindings:
      options.readSavedFindings ?? (async () => result.findings.findings),
    matchFindings: async (input, comparisonOptions) =>
      (await options.onMatch?.(input, comparisonOptions)) ?? {
        matches: [],
        uncertain: [],
      },
    exportFindings: async (arguments_) =>
      new TextEncoder().encode(
        arguments_.format === "csv"
          ? "occurrence_id,finding_id\n"
          : arguments_.format === "json"
            ? '{"documentType":"codex-security.findings"}\n'
            : '{"version":"2.1.0"}\n',
      ),
  };
}

export const mustNotInitializeCodex = throwing("must not initialize Codex");

export function fakeSecurity(run: CodexSecurity["run"]) {
  return {
    ...dependencies().createSecurity({}),
    run,
    preflight: async () => fakePreflight(),
  };
}

export function failingSecurity(message: string) {
  return fakeSecurity(async () => {
    throw new CodexSecurityError(message);
  });
}

export function fakeInterval(_callback: () => void): NodeJS.Timeout {
  return {} as NodeJS.Timeout;
}

export const warningResult =
  (message: string, targetChanged = false) =>
  async (_repository: string, options?: ScanOptions) => {
    if (targetChanged)
      options?.onWarning?.(message, { kind: "target_changed" });
    else options?.onWarning?.(message);
    return fakeResult();
  };

export function resultWithFindings(severities: readonly SeverityLevel[]) {
  const result = fakeResult(severities);
  result.findings.findings.forEach((finding, index) => {
    Object.assign(finding, {
      findingId: `csf_${index + 1}`,
      occurrenceId: `occ_${index + 1}`,
      title: `Finding ${index + 1}`,
      summary: `Summary ${index + 1}`,
      locations: [
        { path: `src/finding-${index + 1}.ts`, startLine: index + 1 },
      ],
    });
  });
  return result;
}

export function savedScan(
  result: ScanResult,
  scanId = "scan-1",
  targetPath = resolve("/saved/repository"),
): JsonObject {
  return {
    scan: {
      scanId,
      targetPath,
      findings: result.findings.findings as unknown as JsonObject[],
    },
  };
}

/** Answer one saved-finding patch task and return the input the model actually received. */
export function completePatch(
  output: Parameters<OnCodex>[1],
  patch: Partial<FindingPatch> = {},
): Finding {
  const findings: Finding[] = JSON.parse(
    output!.appServer!.prompt.split("\n").at(-1)!,
  );
  if (findings.length !== 1)
    throw new Error("Expected one finding in each patch task");
  const finding = findings[0]!;
  output!.stdout.write(
    JSON.stringify({
      patches: [
        {
          occurrenceId: finding.occurrenceId,
          status: "verified",
          files: [patchFile],
          verification: "Focused checks pass.",
          ...patch,
        },
      ],
    }),
  );
  return finding;
}
