import { Cli, Help, z } from "incur";
import {
  cliOutputFormats,
  integrationDescriptions,
  optionSpelling,
  type selectCommand,
  supportsJsonOutput,
} from "./cli-integrations.js";
import { CLI_NAME } from "./version.js";

const COMMAND_GROUPS = {
  "Scan and fix": "scan dependency policy validate patch verify-fix",
  "Review results": "scans findings classify-severity dedupe suggest-owners",
  "Import and share": "import publish export hackerone",
  Automate: "bulk-scan scan-components install-hook",
  "Configure and troubleshoot": "login logout init info feedback update",
};

const FLAGS_BY_VALUE_LABEL = {
  function: "sources sinks",
  "ecosystem:name": "package",
  "name=path": "analyzer-input",
  file:
    "progress-events context-file output-schema report-file config scan-prompt-file validation-prompt-file " +
    "post-scan-prompt-file avit-template output csv json rubric",
  text: "context",
  path: "path knowledge-base output-dir scan-dir plugin-path source-root python",
  "file.sarif": "leads",
  dir: "dependency-source",
  "fail|warn": "on-lead-resolution-failure",
  ref: "diff head base",
  "key=value": "codex",
  usd: "max-cost max-total-cost",
  minutes: "max-time",
  hours: "max-time-hours",
  level: "fail-on-severity patch-severity severity",
  "scan-id": "scan",
  id: "finding-id",
  url: "findings-url",
  format: "export-format",
  destination: "to",
};
const VALUE_LABELS = Object.fromEntries(
  Object.entries(FLAGS_BY_VALUE_LABEL).flatMap(([label, group]) =>
    group.split(" ").map((name) => [name, label] as const),
  ),
);

const IMPORT_CHOICES = {
  "Live provider": "Run one of the listed collectors.",
  "CLI, API, or MCP source":
    "Ask Codex to import findings with the publish-findings skill.",
  "Workbench findings":
    "Ask Codex to publish a stored import or selected versions of its findings.",
  "Saved vendor report": `Run ${CLI_NAME} publish findings --help for local import and publication options.`,
  "Codex Security CSV or JSON": `Run ${CLI_NAME} scan import --help to add the export to local scan history.`,
};

function shellKeys<T>(fields: Record<string, T>) {
  return Object.fromEntries(
    Object.entries(fields).map(([key, value]) => [optionSpelling(key), value]),
  );
}

/** Use the same command and schemas as dispatch, without interpreting stdout. */
export function formatCliHelp(
  cli: Cli.create.Options,
  commands: NonNullable<ReturnType<typeof Cli.toCommands.get>>,
  {
    commandPath,
    selected,
    group,
    dependencyReport,
  }: ReturnType<typeof selectCommand>,
  columns = 80,
): string {
  const root = commandPath === CLI_NAME;
  const name = root ? CLI_NAME : `${CLI_NAME} ${commandPath}`;
  const command = selected && "run" in selected ? selected : undefined;
  const width = columns > 0 ? columns : 80;
  function wrap(text: string, indent = 0) {
    // Keep shell arguments and filenames intact, even in narrow columns.
    const next = indent > width / 2 ? 0 : indent;
    const lines: string[] = [];
    let line = "";
    for (const word of text.split(/\s+/u)) {
      if (line && indent + line.length + 1 + word.length > width) {
        lines.push(line);
        line = "";
        indent = next;
      }
      line += line ? " " + word : word;
    }
    return [...lines, line].join("\n" + " ".repeat(next));
  }
  const sections: string[] = [];
  const descriptionColumn = (labels: string[]) =>
    Math.max(0, ...labels.map((label) => label.length)) + 4;
  function section(title: string, rows: Record<string, string>) {
    const labels = Object.keys(rows);
    if (!labels.length) return;
    const column = Math.min(
      30,
      Math.floor(width / 2),
      descriptionColumn(labels),
    );
    const lines = labels.map((label) => {
      const long = label.length + 4 > column;
      const prefix = long ? `  ${label}\n    ` : `  ${label}`.padEnd(column);
      return prefix + wrap(rows[label]!, long ? 4 : column);
    });
    sections.push([title + ":", ...lines].join("\n"));
  }

  const children: Record<string, string> = {};
  for (const [key, child] of root ? commands : (group?.commands ?? [])) {
    if (!("_alias" in child)) children[key] = child.description ?? "";
  }
  const childColumn = descriptionColumn(Object.keys(children));
  const list = commandPath === "scans" || commandPath === "findings";
  const usage = command
    ? command.usage
    : [{ suffix: list ? "[command]" : "<command>" }];
  const args = shellKeys<z.ZodType>(command?.args?.shape ?? {});
  const argumentColumn = descriptionColumn(Object.keys(args));
  for (const [key, field] of Object.entries(args)) {
    if (field.description)
      args[key] = field.describe(wrap(field.description, argumentColumn));
  }
  const description = root
    ? cli.description
    : (command?.description ?? group?.description);
  const version = root ? cli.version : undefined;
  const title = version ? `${name}@${version}` : name;
  sections.push(
    Help.formatCommand(name, {
      version,
      description: description && wrap(description, title.length + 3),
      aliases: root ? cli.aliases : command?.aliases,
      args: command?.args && z.object(args),
      env: command?.env,
      commands: root
        ? undefined
        : Object.entries(children).map(([name, text]) => ({
            name,
            description: wrap(text, childColumn),
          })),
      usage: usage?.map(({ args, options, prefix, suffix }) => ({
        args: args && shellKeys(args),
        options: options && shellKeys(options),
        prefix,
        suffix: suffix && wrap(suffix, name.length + 8),
      })),
      examples: root
        ? ["scan . --dry-run", "login", "scan .", "scans show"].map(
            (command) => ({ command }),
          )
        : Cli.formatExamples(command?.examples),
      // Keep [options] in the synopsis. Below, show units and choices separately.
      options: command?.options && z.object({}),
      hideGlobalOptions: true,
    }),
  );
  if (list) sections.push("Default command: list");
  if (commandPath === "import") section("Choose your input", IMPORT_CHOICES);
  if (root) {
    // The standalone launcher owns this command outside the scan router.
    children["optimize-container"] =
      "Test replacement container images with Docker.";
    for (const [title, names] of Object.entries(COMMAND_GROUPS)) {
      const rows: Record<string, string> = {};
      for (const key of names.split(" ")) {
        if (key in children) rows[key] = children[key]!;
        delete children[key];
      }
      section(title, rows);
    }
    section("Other commands", children);
    section("Integrations", integrationDescriptions);
  }

  if (command?.options) {
    const current: Record<string, string> = {};
    const deprecated: Record<string, string> = {};
    const { properties } = z.toJSONSchema(command.options);
    for (const [key, field] of Object.entries(properties ?? {})) {
      if (
        typeof field === "boolean" ||
        (commandPath === "publish scan" && key === "csv") ||
        (commandPath === "publish check" && key === "to")
      )
        continue;
      const flag = optionSpelling(key);
      const short = command.alias?.[key];
      let label = short ? `-${short}, --${flag}` : `--${flag}`;
      const numeric = field.type === "number" || field.type === "integer";
      if (field.type !== "boolean")
        label += ` <${VALUE_LABELS[flag] ?? (numeric ? "count" : flag)}>`;
      let description = field.description ?? "";
      if (field.enum)
        description += `${description.endsWith(".") ? "" : "."} Choices: ${field.enum.join(", ")}.`;
      const value = field.default;
      if (
        value !== undefined &&
        value !== false &&
        !Array.isArray(value) &&
        !description.includes("default:")
      )
        description += ` (default: ${value})`;
      if (field.deprecated) deprecated[label] = description;
      else current[label] = description;
    }
    section("Options", current);
    section("Deprecated options", deprecated);
  }
  if (command?.hint)
    sections.push(
      command.hint
        .split("\n")
        .map((line) =>
          line.startsWith("  ") || !line.includes(" ") ? line : wrap(line),
        )
        .join("\n"),
    );

  const scan = commandPath === "scan" || commandPath === "scan import";
  if (supportsJsonOutput(commandPath) && commandPath !== "export") {
    const output: Record<string, string> = {};
    for (const { flag, desc } of Help.globalFlags(root, undefined, true)) {
      if (flag.startsWith("--format")) {
        output["--format <format>"] =
          `${desc}. Choices: ${cliOutputFormats(dependencyReport, commandPath).join(", ")}.`;
      } else if (flag.startsWith("--filter-output")) {
        if (!scan) output[flag] = desc;
      } else if (
        root ||
        flag === "--json" ||
        flag === "--full-output" ||
        (scan && flag.startsWith("--token-"))
      ) {
        output[flag === "--help" ? "-h, --help" : flag] = desc;
      }
    }
    section(root ? "Global options" : "Output", output);
  }
  if (scan)
    sections.push(
      wrap(
        "--no-json, --no-full-output and --no-token-count cancel the matching output switch. The last switch wins. --no-json leaves --format unchanged.",
      ),
    );
  if (root) {
    sections.push(
      wrap(`Use ${CLI_NAME} <command> --help for options and examples.`),
      "Docs: https://learn.chatgpt.com/docs/security/cli",
    );
  } else {
    sections.push(
      wrap(`See ${CLI_NAME} --help for shared help and agent options.`),
    );
  }
  return sections.join("\n\n") + "\n";
}
