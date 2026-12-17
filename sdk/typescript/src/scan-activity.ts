import { statSync } from "node:fs";
import { isRecord } from "./record.js";
import { parseJson } from "./value.js";

const MAX_ACTIVITY_PATHS = 8;
const MAX_PROSE_CHARACTERS = 1_000;
const SHELL_TOKEN = /"(?:\\.|[^"\\])*"|'[^']*'|[^\s|;&<>]+/gu;
// A leading # starts a comment. A # inside a word is literal.
const POSIX_TOKEN =
  /\\\n|#[^\n]*|(?:"(?:\\.|[^"\\])*"|'[^']*'|\\.|[^ \t\n|;&<>()'"\\])+/gsu;
const POSIX_SHELL = /(?:^|\/)(?:sh|bash|zsh)$/u;
const POWERSHELL = /(?:^|[\\/])(?:pwsh|powershell)(?:\.exe)?$/iu;
const POWERSHELL_VALUE_OPTION =
  /^-(?:executionpolicy|ep|ex|inputformat|inp|if|outputformat|o|of|windowstyle|w|workingdirectory|wd|version|v|configurationname|config|configurationfile|settingsfile)$/iu;

export type SameDirectory = ((
  repository: string,
  candidate: string,
) => boolean) & {
  observedUnc?: true;
};

export type ScanActivityStatus = "running" | "completed" | "failed";

export interface ScanActivity {
  id: string;
  kind: "command" | "tool" | "reasoning" | "message";
  status: ScanActivityStatus;
  description: string;
  paths: string[];
  worker?: number;
}

export function scanActivitiesFromEvent(
  event: Readonly<Record<string, unknown>>,
  repository: string,
  sameDirectory?: SameDirectory,
): ScanActivity[] {
  const activity = scanActivityFromEvent(event, repository, sameDirectory);
  if (activity === null) return [];

  const item = event["item"];
  if (
    activity.kind !== "reasoning" ||
    !isRecord(item) ||
    typeof item["text"] !== "string"
  ) {
    return [activity];
  }

  const heading = /\*\*([^*\r\n]+)\*\*/gu;
  const summaries = Array.from(item["text"].matchAll(heading));
  if (
    summaries.length < 2 ||
    item["text"].replaceAll(heading, "").trim() !== ""
  ) {
    return [activity];
  }

  return summaries.map((summary, index) => ({
    ...activity,
    id: index === 0 ? activity.id : `${activity.id}:${index}`,
    description: summary[1]!.trim(),
  }));
}

export function scanActivityFromEvent(
  event: Readonly<Record<string, unknown>>,
  repository: string,
  sameDirectory?: SameDirectory,
): ScanActivity | null {
  if (
    (event["type"] !== "item.started" &&
      event["type"] !== "item.updated" &&
      event["type"] !== "item.completed") ||
    !isRecord(event["item"])
  ) {
    return null;
  }

  const item = event["item"];
  if (typeof item["id"] !== "string") return null;

  const status: ScanActivityStatus =
    item["status"] === "failed"
      ? "failed"
      : event["type"] === "item.completed"
        ? "completed"
        : "running";

  const command = item["command"];
  if (item["type"] === "command_execution" && isCommand(command)) {
    return {
      id: item["id"],
      kind: "command",
      status,
      ...commandDetails(command, repository, item["shell"], sameDirectory),
    };
  }

  if (item["type"] === "mcp_tool_call" && typeof item["tool"] === "string") {
    const arguments_ = isRecord(item["arguments"]) ? item["arguments"] : {};
    const value = arguments_["cmd"] ?? arguments_["command"];
    const details =
      item["tool"] === "exec" && isCommand(value)
        ? commandDetails(
            value,
            repository,
            arguments_["shell"] ?? item["shell"],
            sameDirectory,
          )
        : toolDetails(
            item["tool"],
            arguments_,
            item["arguments"],
            repository,
            sameDirectory,
          );
    return { id: item["id"], kind: "tool", status, ...details };
  }

  if (
    (item["type"] === "reasoning" || item["type"] === "agent_message") &&
    typeof item["text"] === "string"
  ) {
    return proseActivity(
      item["id"],
      item["type"] === "reasoning" ? "reasoning" : "message",
      status,
      item["text"],
    );
  }

  return null;
}

function isCommand(value: unknown): value is string | string[] {
  return (
    typeof value === "string" ||
    (Array.isArray(value) && value.every((part) => typeof part === "string"))
  );
}

function commandDetails(
  value: string | string[],
  repository: string,
  shell: unknown,
  sameDirectory?: SameDirectory,
) {
  let text: string;
  let paths: string[];
  if (typeof value === "string") {
    const command = unwrapCommand(value);
    text = command.text;
    paths = commandRepositoryPaths(
      command.script ?? text,
      repository,
      shell ?? command.recordedShell,
      sameDirectory,
    );
  } else {
    text = value.join(" ");
    paths = literalRepositoryPaths(value, repository, sameDirectory);
  }
  return { description: text.replaceAll(/\s+/gu, " "), paths };
}

/** Decode one literal POSIX word without expanding variables or running a shell. */
function literalPosixWord(argument: string) {
  // A sticky match stops at the first unsupported fragment instead of skipping it.
  const fragment =
    /'([^']*)'|"((?:\\.|[^"\\$\x60])*)"|\\(.)|[^ \t\n'"\\$\x60|;&<>()*?\[\]{}~]+/suy;
  let word = "";
  do {
    const match = fragment.exec(argument);
    if (!match) return undefined;
    const [raw, single, double, escaped] = match;
    if (double !== undefined)
      word += double.replace(/\\\n|\\([$\x60"\\])/gu, "$1");
    else if (escaped !== "\n") word += single ?? escaped ?? raw;
  } while (fragment.lastIndex < argument.length);
  return word;
}

function posixScriptIndex(argv: string[]) {
  const zsh = argv[0]!.endsWith("zsh");
  let command = false;
  let i = 1;
  while (/^[-+]/u.test(argv[i] ?? "")) {
    let flags = argv[i++]!;
    if (flags === "-" || flags === "--" || (zsh && flags === "+")) break;
    if (/^--(?:rcfile|init-file|emulate)$/u.test(flags)) i++;
    // zsh can attach an option name to -o, e.g. -oNoRcs.
    if (zsh) flags = flags.replace(/o.+/u, "");
    if (!/^[-+][a-zA-Z0-9]+$/u.test(flags)) continue;
    command ||= flags.includes("c");
    // Each -o (or Bash -O) in a group consumes its own option name.
    i += flags.match(zsh ? /o$/u : /[oO]/gu)?.length ?? 0;
    if (zsh && flags.includes("b")) break;
  }
  return command ? i : -1;
}

// Consume launcher options up to -Command, but never scan script arguments.
function findPowerShellCommand(next: () => string | undefined) {
  for (let flag = next(); flag?.startsWith("-"); flag = next()) {
    if (/^-(?:-|f|file)?$/iu.test(flag)) break;
    if (/^-(?:c|command)$/iu.test(flag)) return true;
    if (POWERSHELL_VALUE_OPTION.test(flag) && next() === undefined) break;
  }
  return false;
}

function unwrapCommand(command: string) {
  const normalized = command.trim();
  if (process.platform === "win32") {
    const word = /("[^"]*"|'[^']*'|[^\s"'|;&<>]+)\s+/uy;
    const next = () => word.exec(normalized)?.[1];
    const launcher = next()?.replace(/^"|"$/gu, "") ?? "";
    if (POWERSHELL.test(launcher) && findPowerShellCommand(next)) {
      const script = /^(['"])(.*)\1$/su.exec(normalized.slice(word.lastIndex));
      if (script) return { text: script[2]! };
    }
  }
  const match =
    /^((?:\/(?:usr\/)?bin\/)?(?:zsh|bash|sh)(?:[ \t]+[\w+-]+)+)[ \t]+(["'].*)$/su.exec(
      normalized,
    );
  const argv = match?.[1]?.split(/\s+/u);
  if (!match || !argv || posixScriptIndex(argv) !== argv.length)
    return { text: normalized, script: command };
  const argument = match[2]!;
  const decoded = literalPosixWord(argument);
  return {
    text: argument.slice(1, argument.endsWith(argument[0]!) ? -1 : undefined),
    script: decoded,
    recordedShell: decoded === undefined ? undefined : argv[0],
  };
}

export function isSessionToolCall(type: unknown): boolean {
  return (
    type === "function_call" ||
    type === "custom_tool_call" ||
    type === "local_shell_call"
  );
}

/** @internal */
export function sessionReasoningUpdate(
  payload: Readonly<Record<string, unknown>>,
) {
  const type = payload["type"];
  const raw =
    type === "agent_reasoning_raw_content" ||
    type === "agent_reasoning_raw_content_delta";
  if (!raw && type !== "agent_reasoning" && type !== "agent_reasoning_delta")
    return null;
  const delta = type.endsWith("_delta");
  const text = payload[delta ? "delta" : "text"];
  return typeof text === "string" ? { raw, delta, text } : null;
}

export function scanActivityFromSessionEvent(
  event: Readonly<Record<string, unknown>>,
  repository: string,
  sameDirectory?: SameDirectory,
): ScanActivity | null {
  if (!isRecord(event["payload"])) {
    return null;
  }
  const payload = event["payload"];
  if (event["type"] === "event_msg") {
    const type = payload["type"];
    const reasoning = sessionReasoningUpdate(payload);
    const text =
      type === "agent_message" ? payload["message"] : reasoning?.text;
    if (typeof text !== "string") return null;
    return proseActivity(
      `${type}:${typeof event["timestamp"] === "string" ? event["timestamp"] : ""}:${text}`,
      reasoning === null ? "message" : "reasoning",
      reasoning?.delta ? "running" : "completed",
      text,
    );
  }
  if (event["type"] !== "response_item") return null;
  const id = payload["call_id"] ?? payload["id"];
  if (typeof id !== "string") return null;

  if (payload["type"] === "reasoning") {
    return sessionProse(id, "reasoning", payload["summary"]);
  }
  if (payload["type"] === "message" && payload["role"] === "assistant") {
    return sessionProse(id, "message", payload["content"]);
  }
  if (!isSessionToolCall(payload["type"])) return null;
  const arguments_ = sessionCallArguments(payload);
  const name =
    typeof payload["name"] === "string"
      ? payload["name"]
      : payload["type"] === "local_shell_call"
        ? "shell"
        : null;
  if (name === null) return null;

  const value =
    arguments_["cmd"] ??
    arguments_["command"] ??
    customShellCommand(name, payload["input"]);
  if (
    isCommand(value) &&
    /^(?:exec|exec_command|shell_command|shell)$/u.test(name)
  ) {
    return {
      id,
      kind: "command",
      status: "running",
      ...commandDetails(value, repository, arguments_["shell"], sameDirectory),
    };
  }

  return {
    id,
    kind: "tool",
    status: "running",
    ...toolDetails(
      name,
      arguments_,
      payload["input"],
      repository,
      sameDirectory,
    ),
  };
}

/** @internal */
export function sessionProse(
  id: string,
  kind: "reasoning" | "message",
  value: unknown,
): ScanActivity | null {
  return proseActivity(
    id,
    kind,
    "completed",
    sessionContentText(value, ["summary_text", "output_text"], " "),
  );
}

/** @internal */
export function sessionContentText(
  content: unknown,
  types: readonly string[] = ["output_text"],
  separator = "\n",
): string {
  if (!Array.isArray(content)) return "";
  return content
    .filter(
      (item): item is Record<string, unknown> & { text: string } =>
        isRecord(item) &&
        types.some((type) => item["type"] === type) &&
        typeof item["text"] === "string",
    )
    .map((item) => item.text)
    .join(separator);
}

/** @internal */
export function proseActivity(
  id: string,
  kind: "reasoning" | "message",
  status: ScanActivityStatus,
  text: string,
): ScanActivity | null {
  const description = prose(
    text
      .split(/\r?\n/u)
      .filter(
        (line) =>
          !/^CODEX_SECURITY_(?:WORKER_STATUS|SCAN_PROGRESS)\s/u.test(line),
      )
      .join("\n"),
  );
  if (description === "") {
    return null;
  }
  return { id, kind, status, description, paths: [] };
}

function prose(text: string, limit?: number): string {
  const normalized = text
    .split(
      /((?<!`)`{3,}[^`\r\n]*(?:\r?\n[\s\S]*?(?:\r?\n[ \t]*`{3,}[ \t]*(?=\r?\n|$)|$)|$)|`[^`\r\n]+`)/gu,
    )
    .reduce((result, part, index) => {
      if (index % 2 === 1) {
        if (!part.startsWith("```")) return `${result}${part}`;
        const previous = result.trimEnd();
        return `${previous}${previous === "" ? "" : "\n"}${part}\n`;
      }
      const plain = part
        .replaceAll(/\*\*([\s\S]+?)\*\*/gu, "$1")
        .replaceAll(/\s+/gu, " ");
      return `${result}${result.endsWith("\n") ? plain.trimStart() : plain}`;
    }, "")
    .trim();
  if (limit === undefined) return normalized;
  const characters = Array.from(normalized);
  return characters.length <= limit
    ? normalized
    : `${characters.slice(0, limit - 1).join("")}…`;
}

function customShellCommand(name: string, value: unknown): string | null {
  if (name !== "exec" || typeof value !== "string") return null;
  const quoted =
    /\b(?:exec_command|shell_command)\s*\(\s*\{[\s\S]{0,1024}?\b(?:cmd|command)["']?\s*:\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`]*`)/u.exec(
      value,
    )?.[1];
  if (quoted === undefined) return null;
  if (quoted.startsWith('"')) {
    return parseJson(() => quoted) as string | null;
  }
  return quoted.slice(1, -1).replaceAll(/\\(['`\\])/gu, "$1");
}

function toolDetails(
  name: string,
  args: Readonly<Record<string, unknown>>,
  input: unknown,
  repository: string,
  sameDirectory?: SameDirectory,
) {
  const description = toolDescription(name, args, input);
  const candidates = [args["path"], args["file_path"], args["paths"]].flat();
  return {
    description,
    paths: operandRepositoryPaths(candidates, repository, sameDirectory),
  };
}

function toolDescription(
  name: string,
  arguments_: Readonly<Record<string, unknown>>,
  input: unknown,
): string {
  if (name === "send_message" || name === "followup_task") {
    const target = arguments_["target"] ?? arguments_["recipient"];
    const message = arguments_["message"] ?? arguments_["text"];
    return `${name}${typeof target === "string" ? ` → ${target}` : ""}${typeof message === "string" ? `: ${prose(message, MAX_PROSE_CHARACTERS)}` : ""}`;
  }
  if (name === "spawn_agent") {
    const task = arguments_["message"] ?? arguments_["task"];
    return typeof task === "string"
      ? `spawn_agent · ${prose(task, MAX_PROSE_CHARACTERS)}`
      : name;
  }
  if (name === "exec" && typeof input === "string") {
    if (/\b(?:exec_command|shell_command)\s*\(/u.test(input)) {
      return "exec · run shell command";
    }
    if (/\bapply_patch\s*\(/u.test(input)) return "exec · apply patch";
    const tool = /\btools\.(?:\w+__)?(\w+)\s*\(/u.exec(input)?.[1];
    if (tool !== undefined) return tool;
    const search =
      /\bALL_TOOLS\.(?:filter|find)\s*\([\s\S]{0,512}?\/([^/\r\n]+)\/[a-z]*/u.exec(
        input,
      )?.[1];
    if (search !== undefined) {
      return `find tools · ${search.replaceAll("|", ", ").replaceAll(/(?:\.\*|\.\?|_)/gu, "-")}`;
    }
  }
  return name;
}

function sessionCallArguments(
  payload: Readonly<Record<string, unknown>>,
): Record<string, unknown> {
  if (isRecord(payload["action"])) return payload["action"];
  const value = payload["arguments"] ?? payload["input"];
  if (isRecord(value)) return value;
  if (typeof value !== "string") return {};
  const parsed = parseJson(() => value);
  return isRecord(parsed) ? parsed : {};
}

const WINDOWS_DRIVE = /^(?:(?:\\\\|\/\/)[?.][\\/])?[a-z]:(?=[\\/])/i;
const UNC_SERVER = /^(?:\\\\|\/\/)(?:[?.][\\/]UNC[\\/])?[^\\/]+/i;

export function isWindowsActivityDrive(path: string): boolean {
  return WINDOWS_DRIVE.test(path);
}

export function isWindowsActivityUnc(path: string): boolean {
  if (isWindowsActivityDrive(path)) return false;
  const server = UNC_SERVER.exec(path)?.[0];
  if (!server || /[\\/][.?]$/u.test(server)) return false;
  return /^[\\/][^\\/]+/u.test(path.slice(server.length));
}

function windowsActivityRoot(path: string): string {
  // Inspect the original separators: a POSIX directory name can begin with a backslash.
  const root =
    WINDOWS_DRIVE.exec(path)?.[0] ?? UNC_SERVER.exec(path)?.[0] ?? "";
  return root
    .replaceAll("\\", "/")
    .replace(/[A-Z]/gu, (letter) => letter.toLowerCase());
}

/** Check a case alias while observing its source host. Replays lack this evidence. */
export function sameWindowsActivityDirectory(
  repository: string,
  candidate: string,
): boolean {
  if (
    process.platform !== "win32" ||
    !isWindowsActivityDrive(repository) ||
    !isWindowsActivityDrive(candidate)
  )
    return false;
  try {
    const directory = statSync(repository.replaceAll("/", "\\"), {
      bigint: true,
    });
    const alias = statSync(candidate.replaceAll("/", "\\"), { bigint: true });
    return (
      directory.isDirectory() &&
      alias.isDirectory() &&
      directory.dev !== 0n &&
      directory.ino !== 0n &&
      directory.dev === alias.dev &&
      directory.ino === alias.ino
    );
  } catch {
    // Missing or inaccessible directories cannot establish checkout identity.
    return false;
  }
}

/** Only call with the original UNC checkout and its OS-resolved directory. */
export function observedUncDirectoryAlias(
  selected: string,
  canonical: string,
): SameDirectory | undefined {
  if (!isWindowsActivityUnc(selected) || !isWindowsActivityUnc(canonical))
    return;
  const normalize = (path: string) =>
    path.replaceAll("\\", "/").replace(/\/$/u, "");
  const original = normalize(selected);
  const resolved = normalize(canonical);
  const root = windowsActivityRoot(selected);
  if (
    root !== windowsActivityRoot(canonical) ||
    original.slice(root.length) === resolved.slice(root.length) ||
    original.slice(root.length).toUpperCase() !==
      resolved.slice(root.length).toUpperCase()
  )
    return;
  const verify: SameDirectory = (repository, candidate) =>
    normalize(repository) === resolved &&
    windowsActivityRoot(candidate) === root &&
    normalize(candidate).slice(root.length) === original.slice(root.length);
  verify.observedUnc = true;
  return verify;
}

function repositoryPathMatcher(
  repository: string,
  literal: boolean,
  sameDirectory?: SameDirectory,
) {
  const root = windowsActivityRoot(repository);
  const normalize = (path: string) =>
    literal && !root ? path : path.replaceAll("\\", "/");
  const prefix = `${normalize(repository).replace(/\/$/u, "")}/`;
  const directory = prefix.slice(root.length);
  const checkAlias =
    sameDirectory &&
    (isWindowsActivityDrive(repository) ||
      (sameDirectory.observedUnc && isWindowsActivityUnc(repository)))
      ? sameDirectory
      : undefined;

  // Keep components after the UNC server exact unless the source host
  // already observed this particular spelling during checkout validation.
  return (raw: string, value = normalize(raw)): string | null => {
    if (
      value.startsWith(prefix) ||
      (root !== "" &&
        value.startsWith(directory, root.length) &&
        windowsActivityRoot(raw) === root)
    ) {
      return value.slice(prefix.length);
    }
    if (checkAlias && windowsActivityRoot(raw) === root) {
      const candidate = value.slice(0, prefix.length);
      if (
        candidate.endsWith("/") &&
        candidate.toUpperCase() === prefix.toUpperCase() &&
        checkAlias(repository, candidate.slice(0, -1))
      ) {
        return value.slice(prefix.length);
      }
    }
    return null;
  };
}

function literalRepositoryPaths(
  argv: string[],
  repository: string,
  sameDirectory?: SameDirectory,
): string[] {
  // The shell's -c argument is source text. Its positional arguments are literal.
  const executable = argv[0] ?? "";
  let operands = argv;
  if (POSIX_SHELL.test(executable)) {
    const script = posixScriptIndex(argv);
    if (script !== -1) operands = argv.filter((_, index) => index !== script);
  } else if (POWERSHELL.test(executable)) {
    let i = 0;
    if (findPowerShellCommand(() => argv[++i])) operands = argv.slice(0, i);
  }
  return operandRepositoryPaths(operands, repository, sameDirectory, true);
}

function commandRepositoryPaths(
  command: string,
  repository: string,
  shell: unknown,
  sameDirectory?: SameDirectory,
): string[] {
  const posixShell = typeof shell === "string" && POSIX_SHELL.test(shell);
  const posixPaths = posixShell && windowsActivityRoot(repository) === "";
  const paths = new Set<string>();
  const roots = [
    "$CODEX_SECURITY_REPOSITORY",
    "${CODEX_SECURITY_REPOSITORY}",
    repository,
  ].map((root) => repositoryPathMatcher(root, posixPaths, sameDirectory));
  for (const token of command.match(posixShell ? POSIX_TOKEN : SHELL_TOKEN) ??
    []) {
    const first = token[0]!;
    if (posixShell && first === "#") continue;
    let value = token;
    const quote =
      (first === "'" || first === '"') && token.endsWith(first)
        ? first
        : undefined;
    const hasQuote = /['"]/u.test(token);
    const hasEscape = posixPaths
      ? token.includes("\\")
      : /\\[ \t]/u.test(token);
    const posixLiteral = posixShell && (hasQuote || hasEscape);
    if (posixLiteral) {
      if (!posixPaths && !hasQuote && /\\(?![ \t])/u.test(token)) continue;
      // A single-quoted or backslash-escaped dollar sign is literal.
      const variable =
        /^"?(\$(?:CODEX_SECURITY_REPOSITORY|\{CODEX_SECURITY_REPOSITORY\}))/u.exec(
          token,
        )?.[1];
      const literal = literalPosixWord(
        variable ? token.replace(variable, "") : token,
      );
      if (literal === undefined || literal.startsWith("$")) continue;
      value = (variable ?? "") + literal;
    } else if (quote) value = value.slice(1, -1);
    const raw = posixLiteral ? value : value.replaceAll('\\"', '"');
    value = posixPaths ? raw : raw.replaceAll("\\", "/");
    if (process.platform === "win32" && quote !== "'") {
      value = value.replace(
        /^\$(?:env:CODEX_SECURITY_REPOSITORY|\{env:CODEX_SECURITY_REPOSITORY\})\//iu,
        "$CODEX_SECURITY_REPOSITORY/",
      );
    }
    for (const relativeTo of roots) {
      const relative = relativeTo(raw, value);
      if (relative === null) continue;
      // Quotes, edge whitespace and colon-number suffixes can be filename data.
      let path = relative;
      if (!posixLiteral) {
        // An opposite quote inside a quoted filename is literal data.
        const boundary =
          quote && !path.includes(quote) ? /[\r\n].*$/u : /["'\r\n].*$/u;
        path = path.replace(boundary, "").trim();
      }
      path = path.replace(/\/+$/u, "");
      if (!posixLiteral) path = path.replace(/:\d+(?::\d+)?$/u, "");
      if (path !== "" && !path.split("/").includes("..")) paths.add(path);
    }
    if (paths.size >= MAX_ACTIVITY_PATHS) break;
  }
  return [...paths];
}

function operandRepositoryPaths(
  candidates: unknown[],
  repository: string,
  sameDirectory?: SameDirectory,
  skipRoot = false,
): string[] {
  const paths = new Set<string>();
  const relativeTo = repositoryPathMatcher(repository, true, sameDirectory);
  for (const candidate of candidates) {
    if (typeof candidate !== "string") continue;
    const path = relativeTo(candidate);
    if (
      path !== null &&
      (!skipRoot || path !== "") &&
      !path.split("/").includes("..")
    )
      paths.add(path);
    if (paths.size >= MAX_ACTIVITY_PATHS) break;
  }
  return [...paths];
}
