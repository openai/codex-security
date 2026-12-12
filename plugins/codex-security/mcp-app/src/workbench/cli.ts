import { readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import * as z from "zod/v4";
import { portableRelativePath } from "../contract-values";
import { resolvedPathText } from "../helpers/helper-files";
import { parseJson } from "../helpers/json";
import { expandHome } from "../helpers/resolve-security-md";
import { decodeUtf8 } from "../helpers/utf8";
import { openArtifactRoot } from "../scan-read-root";
import { isScanStart, commands, payloadKey } from "./cli-options";
import { statePath } from "./state-path";
import { dispatchWorkbench } from "./commands";
import { databaseInfo, readHistory, workbenchDatabasePath } from "./database";
import { readProgress } from "./scan-progress";

const flags = new Set(
  "user-context-stdin join-only terminal-failure progress-only check-target include-coverage-details prefer-worktree force recipe-json-stdin registration-json-stdin archive-existing previous-scan-absent allow-unavailable require-matches save-if-missing matches-json-stdin model-update refresh-scope-file-count return-context take-over-stale assigned-finding patch-stdin validate-only".split(
    " ",
  ),
);
const repeat = new Set([
  "confirmed-concurrent-scan-id",
  "input-worker-id",
  "omitted-worker-id",
]);
const nonnegative = new Set(
  "attempt no-new-streak consecutive-errors offset phase-items-total phase-items-completed review-items-total review-items-completed reportable-findings-count".split(
    " ",
  ),
);
const positive = new Set(
  "available-parallelism coordinator-generation limit deep-review-pass expected-version".split(
    " ",
  ),
);

class UsageError extends Error {
  readonly exitCode = 2;
}

function parseValue(name: string, value: string) {
  if (nonnegative.has(name) || positive.has(name)) {
    const n = Number(value);
    if (
      !/^[+-]?\d+$/u.test(value.trim()) ||
      !Number.isSafeInteger(n) ||
      n < (positive.has(name) ? 1 : 0)
    )
      throw new UsageError(
        `--${name} must be a ${positive.has(name) ? "positive" : "non-negative"} integer.`,
      );
    return n;
  }
  if (name === "max-time-minutes" || name === "max-cost-usd") {
    if (
      !/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/iu.test(value.trim()) ||
      !Number.isFinite(Number(value))
    )
      throw new UsageError(`--${name} must be a finite number.`);
    return Number(value);
  }
  return value;
}

function fields(command: string, args: string[]) {
  if (!Object.hasOwn(commands, command))
    throw new UsageError(`Unknown command: ${command}`);
  const spec = commands[command];
  const names = spec.options;
  const seen = new Set<string>();
  const result: Record<string, unknown> = {};
  for (let i = 0; i < args.length; i++) {
    const pair = /^--([\w-]+)(?:=(.*))?$/su.exec(args[i]);
    if (!pair) throw new UsageError(`Unexpected argument: ${args[i]}`);
    const matches = names.includes(pair[1])
      ? [pair[1]]
      : names.filter((n) => n.startsWith(pair[1]));
    if (matches.length !== 1)
      throw new UsageError(`unrecognized arguments: --${pair[1]}`);
    const [name] = matches;
    seen.add(name);
    const key = payloadKey(name);
    if (flags.has(name)) {
      if (pair[2] !== undefined)
        throw new UsageError(`--${name} does not take a value.`);
      result[key] = true;
      continue;
    }
    const next = args[i + 1];
    const value =
      pair[2] ??
      (next === undefined || /^-(?:-|[a-z])/iu.test(next)
        ? name === "include-matching-inputs"
          ? "always"
          : undefined
        : args[++i]);
    if (value === undefined)
      throw new UsageError(`--${name} requires a value.`);
    const choices = spec.choices?.[name];
    if (choices && !choices.includes(value))
      throw new UsageError(`--${name} must be one of ${choices.join(", ")}.`);
    if (repeat.has(name)) ((result[key] ??= []) as string[]).push(value);
    else result[key] = parseValue(name, value);
  }
  for (const name of spec.required)
    if (!seen.has(name)) throw new UsageError(`${command} requires --${name}.`);
  for (const [names, required] of spec.exclusive ?? []) {
    const options = names.split(" ");
    const count = options.filter((n) => seen.has(n)).length;
    if (count > 1)
      throw new UsageError(
        "--" + options.join(" not allowed with argument --"),
      );
    if (required && !count)
      throw new UsageError(`Choose exactly one of --${options.join(", --")}.`);
  }
  return result;
}

function canonicalScanRoot(path: string, allowBlocked: boolean) {
  let current = expandHome(path, process.env.HOME);
  const suffix: string[] = [];
  while (true) {
    try {
      return join(resolvedPathText(current, false), ...suffix.reverse());
    } catch (error) {
      // Temporary storage keys must survive a file blocking the persistent
      // root. Follow links up to that file without creating any directories.
      if (!allowBlocked || (error as NodeJS.ErrnoException).code !== "ENOTDIR")
        throw error;
      const parent = dirname(current);
      const name = basename(current);
      if (parent === current || name === "..") throw error;
      suffix.push(name);
      current = parent;
    }
  }
}

async function readArtifact(dir: string, path: string) {
  const root = openArtifactRoot(dir);
  try {
    const file = root.openFile(
      portableRelativePath(path, "Saved artifact"),
      "parent",
    );
    if (!file)
      throw new Error(
        `Saved artifact: expected a file inside the scan directory: ${path}`,
      );
    return { content: (await file.readAndClose()).toString("base64") };
  } finally {
    root.close();
  }
}

const invocation = z
  .strictObject({
    args: z.array(z.string()),
    stateDirectory: z.string(),
    input: z.string().optional(),
    inputBase64: z.base64().optional(),
    confirmOutput: z.boolean().optional(),
    configuredState: z.string().optional(),
  })
  .refine(
    ({ input, inputBase64 }) =>
      input === undefined || inputBase64 === undefined,
    "Specify only one of input or inputBase64.",
  );

export async function workbenchCli(value: unknown, stdin?: () => Buffer) {
  const request = invocation.parse(value);
  const {
    args: [command, ...args],
    stateDirectory,
  } = request;
  if (request.args.includes("--help") || request.args.includes("-h")) {
    const spec = Object.hasOwn(commands, command)
      ? commands[command]
      : undefined;
    const names = spec
      ? [command, ...spec.options.map((name) => "--" + name)]
      : Object.keys(commands);
    console.log(`usage: workbench_db.mjs ${names.join(" ")}`);
    if (spec?.description) console.log(spec.description);
    return;
  }
  const payload = fields(command, args);
  const base64 = () =>
    request.inputBase64 ??
    (stdin ? stdin() : Buffer.from(request.input ?? "")).toString("base64");
  const input = () =>
    request.input ??
    decodeUtf8(
      stdin ? stdin() : Buffer.from(request.inputBase64 ?? "", "base64"),
    );
  if (command === "database-info") return databaseInfo(stateDirectory);
  if (command === "finding-workflow" || command === "finding-issues") {
    const data = parseJson(input());
    const action = (data as { action?: string })?.action;
    return dispatchWorkbench(
      command === "finding-issues"
        ? command
        : action === "get-review" || action === "save-review"
          ? "finding-workflow-review"
          : "finding-workflow-state",
      stateDirectory,
      data,
    );
  }
  if (command === "read-artifact")
    return readArtifact(
      payload.artifactRoot as string,
      payload.artifactPath as string,
    );
  if (command === "save-artifact" || command === "save-scan-artifact")
    payload.content = base64();
  if (payload.patchStdin) payload.patchBase64 = base64();
  if (payload.userContextStdin) {
    payload.userContext = input();
    delete payload.userContextStdin;
  }
  if (payload.matchesJsonStdin) {
    payload.matchesJson = input();
    delete payload.matchesJsonStdin;
  }
  if (command === "register-cli-scan") {
    if (payload.registrationJsonStdin) payload.registration = input();
    else {
      const recipe = (payload.recipeJson as string | undefined) ?? input();
      // Validate one document before embedding the original numeric tokens.
      // A recipe cannot append registration fields such as workflowId.
      try {
        JSON.parse(recipe);
      } catch {
        throw new Error("Scan launch recipe must be a valid JSON object.");
      }
      payload.registration = `{"recipe":${recipe}}`;
    }
    delete payload.registrationJsonStdin;
    delete payload.recipeJsonStdin;
    delete payload.recipeJson;
    if (request.confirmOutput) payload.confirmOutput = true;
  }
  if (
    (command === "register-cli-scan" ||
      command === "restore-cli-scan-archive") &&
    request.configuredState
  )
    payload.configuredState = request.configuredState;
  if (command === "begin-deep-scan") {
    payload.workflowVersion ??= "deep-security-scan/v1";
    delete payload.availableParallelism; // Accepted by older callers, no longer affects worker selection.
  }
  if (
    command === "resolve-scan-root" ||
    isScanStart(command) ||
    (command === "begin-deep-scan" && payload.targetPath !== undefined)
  ) {
    payload.scanRoot = payload.scanRoot
      ? canonicalScanRoot(
          payload.scanRoot as string,
          command === "resolve-scan-root",
        )
      : join(stateDirectory, "scans");
    if (command === "resolve-scan-root") return payload;
  }
  if (command === "export-findings" && payload.validateOnly && !stdin)
    payload.includeDigest = true;
  if (command === "finalize-scan-usage") payload.turnStatus ??= "completed";
  if (command === "fail-deep-scan") payload.deepStatus ??= "failed";
  // Progress polling takes precedence over context and remediation options.
  const progressOnly = command === "get-scan" && payload.progressOnly;
  const result = progressOnly
    ? await dispatchWorkbench("get-scan-progress", stateDirectory, {
        scanId: payload.scanId,
      })
    : await dispatchWorkbench(command, stateDirectory, payload);
  if (
    result &&
    typeof result === "object" &&
    "requiresCompatibility" in result &&
    result.requiresCompatibility === true
  ) {
    // The read-only SDK poll defers on older schemas. Upgrade only when needed
    // and still return the progress projection, even for a legacy scan.
    if (progressOnly)
      return readHistory(workbenchDatabasePath(stateDirectory), (db) =>
        readProgress(db, payload.scanId as string),
      );
    throw new Error(
      `Cannot complete ${command} with the supplied arguments and saved workbench state.`,
    );
  }
  return result;
}

export async function runWorkbench(args: string[]) {
  return workbenchCli({ args, ...statePath() }, () => readFileSync(0));
}
