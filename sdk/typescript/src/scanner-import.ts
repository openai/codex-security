import { AsyncLocalStorage } from "node:async_hooks";
import { hash } from "node:crypto";
import { readFile, type FileHandle } from "node:fs/promises";
import { posix } from "node:path";
import { promisify } from "node:util";
import { gunzip } from "node:zlib";
import validSemver from "semver/functions/valid.js";
import { z } from "zod";
import { CodexSecurityError, errorMessage } from "./errors.js";
import {
  validateExternalEvidence,
  type ExternalImportTarget,
} from "./external-import-contract.js";
import type { ExternalFinding, ExternalFindings } from "./external-findings.js";
import { REPORTABLE_SEVERITIES, SCAN_SEVERITIES } from "./scan-settings.js";
import { asRecord, isRecord } from "./record.js";
import { abortable } from "./targets.js";
import { xmlEncoding } from "./xml-encoding.js";

export function record(value: unknown, label: string): Record<string, unknown> {
  if (!isRecord(value)) throw new Error(`${label} must be an object.`);
  return value;
}

export function array(value: unknown, label: string): unknown[] {
  if (!Array.isArray(value)) throw new Error(`${label} must be an array.`);
  return value;
}

export function optionalArray(value: unknown, label: string): unknown[] {
  return value === undefined ? [] : array(value, label);
}

// Both components and descriptors use indexes and GUIDs. Only descriptors have IDs.
function sarifReferences<T>(
  entries: unknown[],
  select: (entry: Record<string, unknown>) => T,
  first = 0,
) {
  const refs = new Map<string | number, T>();
  entries.forEach((entry, index) => {
    if (!isRecord(entry)) return;
    const item = select(entry);
    refs.set(index + first, item);
    if (typeof entry["guid"] === "string")
      refs.set("guid:" + entry["guid"].toLowerCase(), item);
    if (typeof entry["id"] === "string") refs.set("id:" + entry["id"], item);
  });
  return (ref: unknown) => {
    const { index, guid, id } = asRecord(ref) ?? {};
    if (typeof index === "number" && index >= 0) return refs.get(index);
    if (typeof guid === "string") return refs.get("guid:" + guid.toLowerCase());
    if (first === -1) return refs.get(-1);
    return typeof id === "string" ? refs.get("id:" + id) : undefined;
  };
}

function notificationDescriptors(value: unknown) {
  const tool = asRecord(value);
  // The driver is the default component (-1); extension indexes start at 0.
  const component = sarifReferences(
    [
      tool?.["driver"],
      ...optionalArray(tool?.["extensions"], "SARIF tool extensions"),
    ],
    (owner) => ({
      name: owner["name"],
      descriptor: sarifReferences(
        optionalArray(owner["notifications"], "SARIF notification descriptors"),
        (entry) => entry,
      ),
    }),
    -1,
  );
  return (ref: SarifObject) => {
    const target = asRecord(ref["toolComponent"]);
    const owner = component(target);
    // SARIF 2.1.0 §3.54. A name must agree with the selected component.
    // Without an index or GUID, even a named reference selects the driver.
    if (target?.["name"] !== undefined && target["name"] !== owner?.name)
      throw new Error(
        `Inconsistent SARIF notification component name: ${JSON.stringify(target)}`,
      );
    return owner?.descriptor(ref);
  };
}

export function acceptedSarifSuppression(value: unknown) {
  const status = record(value, "Suppression")["status"];
  return status === undefined || status === "accepted";
}

export function validateSarifRun(
  run: Record<string, unknown>,
  producer: string,
): void {
  if (requiresExternalSarifData(run["externalPropertyFileReferences"]))
    throw new Error(`Use a self-contained ${producer} SARIF report.`);
  function validate(
    values: unknown[],
    tool: unknown,
    strictExecution: boolean,
  ) {
    let descriptors: ReturnType<typeof notificationDescriptors> | undefined;
    const resolve = (ref: unknown) =>
      isRecord(ref)
        ? (descriptors ??= notificationDescriptors(tool))(ref)
        : undefined;
    for (const value of values) {
      const invocation = record(value, `${producer} invocation`);
      const successful = invocation["executionSuccessful"];
      if (typeof successful !== "boolean")
        throw new Error(
          `${producer} SARIF executionSuccessful must be a boolean.`,
        );
      const list = (key: string) =>
        optionalArray(invocation[key], `${producer} ${key}`);
      const execution = list("toolExecutionNotifications");
      const notices = execution.concat(list("toolConfigurationNotifications"));
      if (!successful) {
        const details = [
          invocation["processStartFailureMessage"],
          invocation["exitCodeDescription"],
          invocation["exitCode"],
          invocation["exitSignalName"],
          ...notices,
        ].filter((value) => value !== undefined);
        throw new Error(
          `${producer} SARIF contains an unsuccessful invocation.${details.length ? " " + JSON.stringify(details) : ""}`,
        );
      }
      if (strictExecution && execution.length)
        throw new Error(
          `${producer} SARIF contains scan error notifications: ${JSON.stringify(execution)}`,
        );
      const overrides = list("notificationConfigurationOverrides");
      const levels = new Map<SarifObject, unknown>();
      if (
        overrides.length &&
        notices.some((n) => asRecord(n)?.["level"] == null)
      ) {
        for (const value of overrides) {
          const override = asRecord(value);
          const level = asRecord(override?.["configuration"])?.["level"];
          if (level === undefined) continue;
          const descriptor = resolve(override?.["descriptor"]);
          if (descriptor) levels.set(descriptor, level);
        }
      }
      for (const value of notices) {
        const notice = record(value, `${producer} notification`);
        const descriptor =
          notice["level"] == null ? resolve(notice["descriptor"]) : undefined;
        const level =
          notice["level"] ??
          (descriptor && levels.get(descriptor)) ??
          asRecord(descriptor?.["defaultConfiguration"])?.["level"];
        if (level === "error")
          throw new Error(
            `${producer} SARIF contains scan error notifications: ${JSON.stringify(notice)}`,
          );
      }
    }
  }
  // Semgrep reports scanner errors as execution notices even below error level.
  validate(
    optionalArray(run["invocations"], `${producer} invocations`),
    run["tool"],
    producer === "Semgrep",
  );
  if (run["conversion"] !== undefined) {
    const conversion = record(run["conversion"], `${producer} conversion`);
    if (conversion["invocation"] !== undefined)
      validate([conversion["invocation"]], conversion["tool"], false);
  }
}

export function scannerPrimaryUrl(
  value: unknown,
  scanner: string,
): string | null {
  const url = text(value);
  // The shared evidence contract validates bracketed hosts, including
  // scoped IPv6 and IPvFuture addresses that URL.canParse rejects.
  if (url && !URL.canParse(url) && !/^https?:\/\/\[/iu.test(url.trimStart()))
    throw new Error(`Invalid ${scanner} finding URL.`);
  return url;
}

export function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null;
}

export const isGuid = z.guid().validate;

/** Check the source day before Date.parse can roll it over or apply an offset. */
export function calendarTimestampSeconds(value: unknown): number {
  if (typeof value !== "string") return NaN;
  const day = value.trimStart().slice(0, 10);
  return z.regexes.date.test(day) ? Date.parse(value) / 1000 : NaN;
}

const awsTimestamp = z.iso.datetime({ offset: true });

/** AWS APIs use epoch seconds and AWS CLI exports use timezone-qualified ISO dates. */
export function awsTimestampSeconds(value: unknown): number {
  if (typeof value === "number") return value;
  return awsTimestamp.validate(value) ? Date.parse(value) / 1000 : NaN;
}

export function concreteVersion(
  value: unknown,
  ecosystem: string | null,
  osPackage: boolean,
): string | null {
  const version = text(value);
  if (!version) return null;
  // Debian versions use internal tildes for prereleases and backports.
  if (osPackage && version.includes("~"))
    return /^(?:\d+:)?\d[a-z\d.+~]*(?:-[a-z\d.+~]+)*$/iu.test(version)
      ? version
      : null;
  if (validSemver(version)) return version;
  if (ecosystem === "npm" || ecosystem === "cargo") return null;
  if (ecosystem === "java" || ecosystem === "maven") {
    if (
      version === "LATEST" ||
      version === "RELEASE" ||
      version.startsWith("latest.")
    )
      return null;
    return /^[a-z\d][\w.+-]*$/iu.test(version) && !version.endsWith("+")
      ? version
      : null;
  }
  if (!ecosystem && version.endsWith("+")) return null;
  const publicVersion =
    ecosystem === "pypi" ? version.split("+", 1)[0]! : version;
  return /\d/u.test(version) &&
    /^(?:\d+:)?[a-z\d][\w.+!-]*$/iu.test(version) &&
    !/(?:^|\.)x(?:\.|$)/iu.test(publicVersion)
    ? version
    : null;
}

export function requiredText(value: unknown, label: string): string {
  const result = text(value);
  if (!result) throw new Error(`${label} must be nonempty text.`);
  return result;
}

/** SARIF repository claims must be checked even when a run has no results. */
export function sarifRunRepositories(
  run: unknown,
  producer: string,
): { url: string; branch?: string }[] {
  if (run == null) return [];
  return array(
    record(run, `${producer} run context`)["versionControlProvenance"] ?? [],
    `${producer} version control provenance`,
  ).flatMap((entry) => {
    const ref = record(entry, `${producer} repository provenance`);
    const url =
      producer === "Semgrep"
        ? text(ref["repositoryUri"])
        : requiredText(ref["repositoryUri"], `${producer} repository URI`);
    if (url === null) return [];
    const branch = ref["branch"];
    return [
      {
        url,
        ...(producer === "Semgrep" && typeof branch === "string" && { branch }),
      },
    ];
  });
}

/** Normalize scanners whose reported severities range from low to critical. */
export function reportableScannerSeverity(value: unknown) {
  const level = text(value)?.toLowerCase();
  return (
    REPORTABLE_SEVERITIES.find((severity) => severity === level) ?? "unknown"
  );
}

export function scannerSeverity(value: string | null | undefined) {
  return SCAN_SEVERITIES.find((severity) => severity === value) ?? "unknown";
}

export function strings(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((v): v is string => text(v) !== null)
    : [];
}

/** A scanner may omit a line. An end line also needs a valid start. */
export function locationLine(value: unknown, start: number | null = 1) {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) return null;
  return start !== null && value >= start ? value : null;
}

/** Paths that cannot be attributed to a repository stay in original evidence. */
export function relativePath(value: unknown): string | null {
  const path = text(value)?.replaceAll("\\", "/");
  return path &&
    !path.startsWith("/") &&
    !path.includes("\0") &&
    !/^[A-Za-z]:/.test(path) &&
    !path.split("/").includes("..")
    ? path
    : null;
}

// Hosted findings do not identify the scanner operating system or its path separator.
export function hostedRepositoryPath(value: unknown) {
  const path = text(value);
  return path && !path.includes("\\") && !path.includes("://")
    ? relativePath(path)
    : null;
}

export function repositoryFilePath(value: unknown): string | null {
  const relative = relativePath(value);
  if (!relative) return null;
  const path = posix.normalize(relative);
  // Anchor the SCP branch at the first eligible @ to avoid rescanning long filenames.
  return path === "." ||
    path.endsWith("/") ||
    /^(?:[a-z][a-z\d+.-]*:|~[^/]*(?:\/|$)|[^/][^/@]*@[^/]+:)/iu.test(path)
    ? null
    : path;
}

export function stableId(prefix: string, fields: unknown[]): string {
  return `${prefix}:${hash("sha256", JSON.stringify(fields))}`;
}

const gunzipAsync = promisify(gunzip);

async function loadScannerInput(
  path: string | FileHandle,
  signal?: AbortSignal,
) {
  const bytes = await readFile(path, { signal });
  signal?.throwIfAborted();
  const gzip = bytes[0] === 0x1f && bytes[1] === 0x8b;
  return { gzip, bytes: gzip ? await gunzipAsync(bytes) : bytes };
}

type ScannerSnapshot = {
  path: string;
  input?: Awaited<ReturnType<typeof loadScannerInput>>;
};
const activeReport = new AsyncLocalStorage<ScannerSnapshot>();

/** Keep detection and the selected reader on one decompressed input, including for pipes. */
export async function withScannerInput<T>(
  path: string,
  prepare: () => Promise<T>,
  signal: AbortSignal,
): Promise<T> {
  const snapshot: ScannerSnapshot = {
    path,
    input: await abortable(() => loadScannerInput(path, signal), signal),
  };
  try {
    return await activeReport.run(snapshot, prepare);
  } finally {
    // Detached tasks may keep the async context after preparation.
    delete snapshot.input;
  }
}

function readScannerInput(path: string | FileHandle) {
  const snapshot = activeReport.getStore();
  return snapshot?.path === path && snapshot.input
    ? snapshot.input
    : loadScannerInput(path);
}

export async function readScannerBytes(
  path: string | FileHandle,
): Promise<Buffer> {
  return (await readScannerInput(path)).bytes;
}

/** Windows PowerShell redirection saves reports as UTF-16 with a BOM. */
function decodeScannerReport(bytes: Buffer): string {
  return new TextDecoder(xmlEncoding(bytes), { fatal: true }).decode(bytes);
}

export async function readScannerText(path: string): Promise<string> {
  const { bytes, gzip } = await readScannerInput(path);
  const contents = decodeScannerReport(bytes);
  // Empty JSONL is a valid stream of zero records; a blank JSON or CSV document isn't.
  if (!contents.trim()) {
    if (!gzip && /\.gz$/iu.test(path))
      throw new Error("The report is blank and contains no gzip stream.");
    if (/\.(?:json|csv)(?:\.gz)?$/iu.test(path))
      throw new Error("The report is blank.");
  }
  return contents;
}

export function parseJsonOrJsonl(contents: string): unknown {
  try {
    return JSON.parse(contents);
  } catch (documentError) {
    const records: unknown[] = [];
    // Stop at a CSV header without splitting the entire Wiz export.
    let start = 0;
    for (let lineNumber = 1; start < contents.length; lineNumber++) {
      const newline = contents.indexOf("\n", start);
      const end = newline === -1 ? contents.length : newline;
      const line = contents.slice(
        start,
        contents[end - 1] === "\r" ? end - 1 : end,
      );
      start = end + 1;
      if (!line.trim()) continue;
      try {
        records.push(JSON.parse(line));
      } catch (cause) {
        if (records.length === 0) throw documentError;
        const message = `JSONL line ${lineNumber}: ${errorMessage(cause)}`;
        throw new CodexSecurityError(message, { cause });
      }
    }
    return records;
  }
}

/** Bind a normalized JSON report reader to the SDK's file entrypoint. */
export function scannerJsonReader<Options extends unknown[]>(
  normalize: (report: unknown, ...options: Options) => ExternalFindings,
) {
  return async (path: string, ...options: Options): Promise<ExternalFindings> =>
    normalize(await readScannerJson(path), ...options);
}

export async function readScannerJson(
  path: string | FileHandle,
  parse: (json: string) => unknown = JSON.parse,
): Promise<unknown> {
  const bytes = await readScannerBytes(path);
  let decoded: string;
  try {
    decoded = decodeScannerReport(bytes);
  } catch (error) {
    throw new CodexSecurityError(
      `Scanner report is not valid ${xmlEncoding(bytes).toUpperCase()}. ${errorMessage(error)}`,
      { cause: error },
    );
  }
  try {
    return parse(decoded.replace(/^\uFEFF/u, ""));
  } catch (error) {
    throw new CodexSecurityError(
      `Scanner JSON could not be parsed. ${errorMessage(error)}`,
      { cause: error },
    );
  }
}

// Taxonomies such as CWE describe categories. Importing inline rules and
// results does not require loading those files.
function requiresExternalSarifData(value: unknown): boolean {
  if (value == null) return false;
  return Object.entries(
    record(value, "SARIF external property references"),
  ).some(
    ([key, references]) =>
      key !== "properties" &&
      key !== "taxonomies" &&
      (!Array.isArray(references) || references.length > 0),
  );
}

const sarifArtifactLocationFields = new Set([
  "artifactLocation",
  "analysisTarget",
  "executableLocation",
  "workingDirectory",
  "stdin",
  "stdout",
  "stderr",
  "stdoutStderr",
  "mappedTo",
  "displayBase",
]);

const unresolvedUri = /[%:\\]|(?:^|\/)\.\.?(?:\/|$)/u;

function artifactUriMatcher(artifacts: unknown[]) {
  const uris = new Set<string>();
  let hasLocation = false;
  let base: unknown;
  for (const artifact of artifacts) {
    if (!isRecord(artifact) || !isRecord(artifact["location"])) continue;
    const { uri, uriBaseId } = artifact["location"];
    // Mixed bases or a URI that needs resolution can match any direct reference.
    if (
      (hasLocation && uriBaseId !== base) ||
      (typeof uri === "string" && unresolvedUri.test(uri))
    )
      return () => true;
    hasLocation = true;
    base = uriBaseId;
    if (typeof uri === "string") uris.add(uri);
  }
  return (uri: string, uriBaseId: unknown) =>
    hasLocation &&
    (uriBaseId !== base || unresolvedUri.test(uri) || uris.has(uri));
}

/** Keep original artifact indexes; omit only inventory unrelated to this finding. */
export function sarifRunContextSelector(runContext: Record<string, unknown>) {
  const { artifacts, ...context } = runContext;
  if (!Array.isArray(artifacts) || artifacts.length === 0)
    return () => runContext;
  let matchesUri: ReturnType<typeof artifactUriMatcher> | undefined;
  const matchesLocation = (value: unknown): boolean => {
    if (!isRecord(value)) return false;
    const { index, uri, uriBaseId } = value;
    if (typeof index === "number" && index >= 0) return true;
    if (typeof uri !== "string") return false;
    matchesUri ??= artifactUriMatcher(artifacts);
    return matchesUri(uri, uriBaseId);
  };

  // Inspect wide lists in place. Spreading them into a call can exceed the
  // engine's argument limit even when the last entry is the only match.
  function referencesArtifact(value: unknown): boolean {
    if (typeof value === "string") return /sarif:/iu.test(value);
    if (Array.isArray(value)) return value.some(referencesArtifact);
    if (!isRecord(value)) return false;
    for (const [key, child] of Object.entries(value)) {
      if (key === "properties") continue;
      if (sarifArtifactLocationFields.has(key) && matchesLocation(child))
        return true;
      if (
        Array.isArray(child) &&
        ["locations", "responseFiles", "analysisToolLogFiles"].includes(key) &&
        child.some(matchesLocation)
      )
        return true;
      if (
        key === "originalUriBaseIds" &&
        isRecord(child) &&
        Object.values(child).some(matchesLocation)
      )
        return true;
      if (referencesArtifact(child)) return true;
    }
    return false;
  }

  // Every result in this run shares the same invocation and response files.
  let keepRunArtifacts: boolean | undefined;
  return (...selectedEvidence: unknown[]) =>
    (keepRunArtifacts ??= referencesArtifact(context)) ||
    selectedEvidence.some(referencesArtifact)
      ? runContext
      : context;
}

export function physicalSarifLocation(location: unknown, label: string) {
  const physical = record(
    record(location, label)["physicalLocation"] ?? {},
    "Physical location",
  );
  const artifact = record(
    physical["artifactLocation"] ?? {},
    "Artifact location",
  );
  return { physical, artifact };
}

export function directSarifArtifactPath(
  { index, uri, uriBaseId }: SarifObject,
  semgrepRun?: SarifObject,
) {
  if (index !== undefined) return null;
  if (uriBaseId === undefined) {
    const label = semgrepRun ? "Semgrep artifact URI" : "SARIF artifact URI";
    return decodeURIComponent(requiredText(uri, label));
  }

  // Native Semgrep and OpenGrep emit literal paths under an implicit %SRCROOT%.
  if (uriBaseId !== "%SRCROOT%" || !semgrepRun) return null;
  const bases = record(
    semgrepRun["originalUriBaseIds"] ?? {},
    "SARIF URI bases",
  );
  if (bases[uriBaseId] !== undefined) return null;
  return requiredText(uri, "Semgrep artifact URI");
}

/** Return direct SARIF locations without resolving artifact indexes or base IDs. */
export function directSarifLocation(location: unknown, label: string) {
  const { physical, artifact } = physicalSarifLocation(location, label);
  if (artifact["index"] !== undefined || artifact["uriBaseId"] !== undefined)
    return;
  return { physical, uri: text(artifact["uri"]) };
}

type SarifObject = Record<string, unknown>;
type SarifProducer = "Endor" | "Semgrep" | "Snyk";

function indexSarifRules(driver: SarifObject, producer: SarifProducer) {
  const snyk = producer === "Snyk";
  const label = snyk ? "SARIF" : producer;
  const rules = array(
    snyk ? driver["rules"] : (driver["rules"] ?? []),
    `${label} rules`,
  ).map((rule) => record(rule, `${label} rule`));
  const byId = new Map<unknown, { rule: SarifObject; index: number } | null>();
  for (const [index, rule] of rules.entries()) {
    // Snyk allows sparse descriptor slots. Keep their original indexes.
    if (snyk && !(index in rules)) continue;
    const id = rule["id"];
    // Duplicate IDs cannot identify one descriptor.
    byId.set(id, byId.has(id) ? null : { rule, index });
  }
  return byId;
}

function documentMetadata({ runs: _runs, ...context }: SarifObject) {
  return context;
}

/** Qualify each run and prepare its shared context before projecting any results. */
export function readSarifResults(
  input: unknown,
  producer: SarifProducer,
  qualify: (driver: SarifObject, run: SarifObject) => void,
  readProject?: (run: SarifObject) => string | null,
) {
  const document = record(input, `${producer} SARIF`);
  if (document["version"] !== "2.1.0")
    throw new Error(`Expected ${producer} SARIF 2.1.0.`);
  const runs = array(document["runs"], "SARIF runs");
  return runs.flatMap((value, index) => {
    const run = record(value, "SARIF run");
    const tool = record(run["tool"], "SARIF tool");
    const driver = record(tool["driver"], "SARIF driver");
    qualify(driver, run);
    validateSarifRun(run, producer);

    const rulesById = indexSarifRules(driver, producer);
    const project = readProject?.(run) ?? null;
    // Keep each scanner's original metadata traversal order for lazy SDK inputs.
    const snyk = producer === "Snyk";
    let documentContext = snyk ? undefined : documentMetadata(document);
    const { results: _results, tool: _tool, ...runContext } = run;
    const { rules: _rules, ...driverContext } = driver;
    const { driver: _driver, ...toolContext } = tool;
    // endorctl emits only its driver identity when it has no findings.
    if (producer === "Endor" && runs.length === 1 && !("results" in run)) {
      const { name: _name, semanticVersion, ...rest } = driverContext;
      const extra = [runContext, toolContext, rest].some(
        (fields) => Object.keys(fields).length,
      );
      if (!extra && !("rules" in driver) && text(semanticVersion)) return [];
    }
    if (snyk) runContext["tool"] = toolContext;
    documentContext ??= documentMetadata(document);
    const context = {
      producer,
      rulesById,
      project,
      runContext,
      driver: driverContext,
      tool: toolContext,
      document: documentContext,
      selectRun: sarifRunContextSelector(runContext),
    };
    const path = `${producer} SARIF runs[${index}].results`;
    return array(run["results"], path).map((result) => ({ result, context }));
  });
}

type SarifContext = ReturnType<typeof readSarifResults>[number]["context"];

/** Bind a result to its driver rule and defer evidence capture until projection. */
export function resolveSarifResult(context: SarifContext, result: SarifObject) {
  const { rulesById, producer } = context;
  const snyk = producer === "Snyk";
  const resultLabel = snyk ? "Result" : `${producer} result`;
  const ruleId = requiredText(
    result["ruleId"],
    snyk ? "Snyk advisory ruleId" : `${producer} ruleId`,
  );
  const selected = rulesById.get(ruleId);
  if (!selected && (producer !== "Semgrep" || rulesById.size > 0))
    throw new Error(
      `${resultLabel} must reference exactly one rule in its run.`,
    );
  // The top-level index and nested descriptor must agree with the selected driver rule.
  if (
    result["ruleIndex"] !== undefined &&
    result["ruleIndex"] !== selected?.index
  )
    throw new Error(
      `${snyk ? "Result" : producer} ruleIndex and ruleId disagree.`,
    );
  if (result["rule"] !== undefined) {
    const reference = record(
      result["rule"],
      snyk ? "Rule reference" : `${producer} rule reference`,
    );
    if (
      reference["toolComponent"] !== undefined ||
      (reference["id"] !== undefined && reference["id"] !== ruleId) ||
      (reference["index"] !== undefined &&
        reference["index"] !== selected?.index) ||
      (reference["guid"] !== undefined &&
        reference["guid"] !== selected?.rule["guid"])
    )
      throw new Error(
        snyk
          ? "Result uses an inconsistent or external rule reference."
          : `Inconsistent or external ${producer} rule reference.`,
      );
  }
  const rule = selected?.rule;
  return {
    ruleId,
    rule,
    sourceData() {
      const { selectRun, document, driver, tool } = context;
      if (snyk)
        return structuredClone({
          document,
          run: selectRun(result, rule, driver, document),
          driver,
          rule,
          result,
        });
      return structuredClone({
        documentContext: document,
        runContext:
          producer === "Semgrep"
            ? selectRun(result, rule, driver, tool, document)
            : selectRun(result, rule, document, driver, tool),
        driverContext: driver,
        toolContext: tool,
        ...(rule && { rule }),
        result,
      });
    },
  };
}

export function exclusionReason(error: unknown): string {
  // Cloning or serializing nested evidence can run out of stack at different
  // rows on retry. Abort the import before it can save a partial batch.
  if (
    error instanceof RangeError &&
    error.message.startsWith("Maximum call stack size exceeded")
  )
    throw error;
  return errorMessage(error);
}

// A finding can group rows that are not adjacent in the scanner report.
const sourcePositions = new WeakMap<
  readonly unknown[],
  ReadonlyMap<string, readonly number[]>
>();

export function setSourcePositions(
  findings: readonly unknown[],
  positions: ReadonlyMap<string, readonly number[]>,
) {
  sourcePositions.set(findings, positions);
}

export function getSourcePositions(findings: unknown) {
  return Array.isArray(findings) ? sourcePositions.get(findings) : undefined;
}

/** Append the evidence or its exclusion at the original input position. */
export function appendFinding(
  result: ExternalFindings,
  position: number,
  id: string,
  project: () => ExternalFinding["evidence"],
) {
  try {
    result.findings.push({ source_finding_id: id, evidence: project() });
  } catch (error) {
    result.excluded.push({
      position,
      source_finding_id: id,
      reason: exclusionReason(error),
    });
  }
}

/** Validate each scanner projection only after resolving ambiguous source identities. */
export function normalizeScannerFindings<T>(
  records: T[],
  project: (record: T, id: string) => ExternalFinding["evidence"],
  identify: (record: T) => string,
  target: ExternalImportTarget,
  options?: Pick<ExternalFindings, "report">,
): ExternalFindings {
  return normalizeRecords(
    records,
    (row, id) => validateExternalEvidence(project(row, id), target),
    identify,
    target,
    options,
  );
}

/** Combine records that share an occurrence instead of excluding all of them. */
export function groupScannerFindings<T>(
  records: T[],
  project: (record: T, id: string) => ExternalFinding["evidence"],
  identify: (record: T) => string,
  combine: (rows: ExternalFinding["evidence"][]) => ExternalFinding["evidence"],
  target: ExternalImportTarget,
): ExternalFindings {
  const output: ExternalFindings = {
    read: records.length,
    findings: [],
    excluded: [],
  };
  const groups = new Map<
    string,
    { rows: ExternalFinding["evidence"][]; positions: number[] }
  >();
  function exclude(position: number, id: string | null, error: unknown) {
    const reason = exclusionReason(error);
    output.excluded.push({ position, source_finding_id: id, reason });
  }
  for (const [index, value] of records.entries()) {
    let id: string | null = null;
    try {
      id = identify(value);
      const evidence = validateExternalEvidence(project(value, id), target);
      const group = groups.get(id) ?? { rows: [], positions: [] };
      group.rows.push(evidence);
      group.positions.push(index + 1);
      groups.set(id, group);
    } catch (error) {
      exclude(index + 1, id, error);
    }
  }
  const positions = new Map<string, number[]>();
  for (const [id, group] of groups) {
    try {
      const evidence =
        group.rows.length === 1
          ? group.rows[0]!
          : // Rows that fit on their own can exceed the Cloud limits together.
            validateExternalEvidence(combine(group.rows), target);
      output.findings.push({ source_finding_id: id, evidence });
      positions.set(id, group.positions);
    } catch (error) {
      for (const position of group.positions) exclude(position, id, error);
    }
  }
  output.excluded.sort((left, right) => left.position - right.position);
  setSourcePositions(output.findings, positions);
  return output;
}

/** Exclude every colliding record: choosing the first could overwrite another occurrence. */
export function normalizeRecords<T>(
  records: T[],
  projectEvidence: (record: T, id: string) => ExternalFinding["evidence"],
  identify: (record: T) => string,
  target: ExternalImportTarget = "cloud",
  options: Pick<ExternalFindings, "report"> = {},
): ExternalFindings {
  const result: ExternalFindings = {
    read: records.length,
    findings: [],
    excluded: [],
    ...(options.report === undefined ? {} : { report: options.report }),
  };
  const counts = new Map<string, number>();
  const identified = Array.from(records.entries(), ([, value]) => {
    try {
      const id = identify(value);
      if (
        !id.trim() ||
        id.includes("\0") ||
        (target === "cloud" && Buffer.byteLength(id) > 512)
      )
        throw new Error(
          target === "cloud"
            ? "Source finding ID must contain 1–512 UTF-8 bytes and no NUL characters."
            : "Source finding ID must be nonempty and contain no NUL characters.",
        );
      counts.set(id, (counts.get(id) ?? 0) + 1);
      return { value, id };
    } catch (error) {
      return { id: null, reason: exclusionReason(error) };
    }
  });
  for (const [index, { value, id, reason }] of identified.entries()) {
    if (id !== null && counts.get(id) === 1) {
      appendFinding(result, index + 1, id, () => projectEvidence(value, id));
    } else {
      result.excluded.push({
        position: index + 1,
        source_finding_id: id,
        reason:
          id === null
            ? reason
            : "Ambiguous duplicate source identity; select one complete finding or separate source projects.",
      });
    }
  }
  return result;
}
