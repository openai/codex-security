import { Cli, Completions, Help, SyncSkills, z } from "incur";
import { statSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { parseArgs, type ParseArgsOptionsConfig } from "node:util";
import { mcpRegistrationOptions, registerMcp } from "./cli-mcp.js";
import { CLI_NAME } from "./version.js";

export const MCP_SERVER_NAME = "codex-security";
const formats = ["toon", "json", "yaml", "md", "jsonl"] as const;
export function cliOutputFormats(
  dependencyReport: boolean,
  commandPath = "",
  json = true,
): readonly string[] {
  if (dependencyReport) return [...formats, "html"];
  const scan = ["scan", "scan import", "scans resume", "scans rerun"].includes(
    commandPath,
  );
  return formats.filter(
    (value) => (json || !isJsonFormat(value)) && (!scan || value !== "md"),
  );
}

export const completionShell = z.enum(["bash", "fish", "nushell", "zsh"]);

export function supportsJsonOutput(commandPath: string) {
  return commandPath !== "logout" && commandPath !== "login";
}

// Incur's Bash hook already enables native file completion. The other
// shells need registrations that allow files when there are no candidates.
function registerShell(shell: z.infer<typeof completionShell>, name: string) {
  const fn = `_incur_complete_${name.replaceAll("-", "_")}`;
  switch (shell) {
    case "bash":
      return Completions.register(shell, name);
    case "fish":
      return `complete --keep-order --command ${name} --arguments "(COMPLETE=fish ${name} -- (commandline -opc) (commandline -ct))"`;
    case "zsh":
      return `#compdef ${name}
${fn}() {
    local items=("\${(@f)$(COMPLETE=zsh _COMPLETE_INDEX=$((CURRENT - 1)) "${name}" -- "\${words[@]}" 2>/dev/null)}")
    if [[ -n $items ]]; then
        _describe 'values' items -S ''
    else
        _files
    fi
}
compdef ${fn} ${name}`;
    case "nushell":
      return `let ${fn} = {|spans|
    let items = (COMPLETE=nushell ${name} -- ...$spans | from json)
    if ($items | is-empty) { null } else { $items }
}`;
  }
}

const depth = z
  .int()
  .nonnegative()
  .optional()
  .describe("Command depth used to group generated skill files (default: 1).");
const scope = z
  .enum(["project", "user"])
  .optional()
  .describe("Apply to the current user or project (default: user).");
const noGlobal = z.boolean().optional().describe("Alias for --scope project.");
const scopeOptions = z.object({ scope, noGlobal });
const skillsAddOptions = z.object({ depth, ...scopeOptions.shape });
const mcpAddOptions = mcpRegistrationOptions.extend(scopeOptions.shape);
const mcpAlias = { command: "c" };

function projectScope(options: z.infer<typeof scopeOptions>) {
  if (options.noGlobal && options.scope === "user")
    throw new Error("--scope user conflicts with --no-global.");
  return options.noGlobal === true || options.scope === "project";
}

const descriptions = {
  completions: "Generate a shell completion script.",
  skills:
    "Install or list generated CLI guidance for agents. The Codex Security plugin provides security workflow skills.",
  mcp: "Register the read-only info MCP server or check that it starts and lists tools.",
};

export const integrationDescriptions: Record<string, string> = descriptions;

// Node's tokenizer rejects surplus positionals and missing values such as
// --command --no-global before an installer can consume the scope switch.
const boolean = { type: "boolean" } as const;
const string = { type: "string" } as const;
const formatOptions = {
  json: boolean,
  format: string,
  "full-output": boolean,
  "filter-output": string,
  "token-count": boolean,
  "token-limit": string,
  "token-offset": string,
};
const inspectionOptions = {
  help: { ...boolean, short: "h" },
  schema: boolean,
  version: boolean,
  llms: boolean,
  "llms-full": boolean,
};

export const OUTPUT_OPTION = new RegExp(
  `^(--(?:${Object.keys(formatOptions).join("|")}))(?:=(.*))?$`,
  "su",
);

function formatFlags(type: "boolean" | "string") {
  return Object.entries(formatOptions)
    .filter(([, option]) => option.type === type)
    .map(([key]) => "--" + key);
}
export const FRAMEWORK_VALUE_OPTIONS = new Set(formatFlags("string"));
export const OUTPUT_SWITCHES = formatFlags("boolean");
export const INSPECTION_FLAGS = Object.entries(inspectionOptions).flatMap(
  ([key, option]) => {
    const flag = "--" + key;
    return "short" in option ? ["-" + option.short, flag] : [flag];
  },
);
export function optionSpelling(name: string) {
  return name.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase());
}

export function unwrapOption(field: unknown): unknown {
  while (field instanceof z.ZodOptional || field instanceof z.ZodDefault) {
    field = field.unwrap();
  }
  return field;
}

const outputOptions = { ...formatOptions, ...inspectionOptions };
const options: ParseArgsOptionsConfig = { ...outputOptions };
// Node only needs token boundaries. Incur parses the original arguments,
// including repeated --agent and --arg values.
for (const [name, field] of Object.entries({
  ...skillsAddOptions.shape,
  ...mcpAddOptions.shape,
})) {
  options[optionSpelling(name)] = {
    type: unwrapOption(field) instanceof z.ZodBoolean ? "boolean" : "string",
    ...(name === "command" ? { short: mcpAlias.command } : {}),
  };
}

export function isJsonFormat(
  format: string | undefined,
): format is "json" | "jsonl" {
  return format === "json" || format === "jsonl";
}

/** Skip recognized global options and their operands while locating a command. */
export function firstNonGlobal(
  argv: readonly string[],
  start: number,
  scan = false,
): number {
  let index = start;
  while (index < argv.length) {
    const value = argv[index]!;
    const [flag] = value.split("=", 1);
    if (FRAMEWORK_VALUE_OPTIONS.has(flag!)) {
      if (value.includes("=")) index++;
      else if (argv[index + 1]?.startsWith("-") === false) index += 2;
      else break;
    } else if (
      INSPECTION_FLAGS.includes(value) ||
      OUTPUT_SWITCHES.includes(scan ? value.replace(/^--no-/u, "--") : value)
    ) {
      index++;
    } else break;
  }
  return index;
}

type Commands = NonNullable<ReturnType<typeof Cli.toCommands.get>>;
type CommandEntry = ReturnType<Commands["get"]>;

// Incur erases the specific Zod object types when it stores commands in the registry.
export type CommandSchema = z.ZodObject<Record<string, z.ZodType>>;

/** Resolve the same leaf and output capabilities for dispatch and completion. */
export function selectCommand(
  entry: CommandEntry,
  argv: readonly string[],
  commandIndex: number,
): {
  commandPath: string;
  selected: CommandEntry;
  selectedIndex: number;
  unknownCommand: string | undefined;
  optionFields: Record<string, unknown> | undefined;
  dependencyReport: boolean;
} {
  const command = argv[commandIndex];
  let commandPath = command ?? CLI_NAME;
  let selected = entry;
  let selectedIndex = commandIndex;
  let unknownCommand: string | undefined;
  while (selected && "_group" in selected) {
    const nextIndex = firstNonGlobal(
      argv,
      selectedIndex + 1,
      command === "scan",
    );
    const token = argv[nextIndex];
    const next = token === undefined ? undefined : selected.commands.get(token);
    if (!next) {
      if (selected !== entry && token && !token.startsWith("-"))
        unknownCommand = commandPath + " " + token;
      selected = selected.root;
      break;
    }
    commandPath += " " + token;
    selected = next;
    selectedIndex = nextIndex;
  }
  const optionFields =
    selected && "options" in selected
      ? (selected.options as CommandSchema | undefined)?.shape
      : undefined;
  // Commands that publish a full investigation report can render HTML.
  const dependencyReport =
    !!optionFields?.["reportFile"] &&
    (command === "exploitability" ||
      (command === "validate" &&
        !argv.some((arg) => arg === "--scan" || arg.startsWith("--scan="))));
  return {
    commandPath,
    selected,
    selectedIndex,
    unknownCommand,
    optionFields,
    dependencyReport,
  };
}

function integrationGroups(
  cli: Cli.Cli,
  cliOptions: Cli.create.Options,
  invocation?: { output: Cli.serve.Options; plain: boolean; full?: boolean },
) {
  const { output, plain, full } = invocation ?? {};
  const commands = Cli.toCommands.get(cli)!;
  const config = {
    sync: false,
    update: false,
    version: cliOptions.version,
  } as const;
  const prefix = invocation ? CLI_NAME + " " : "";
  async function builtin(args: string[]) {
    let text = "";
    await cli.serve(args, {
      ...output,
      stdout: (chunk) => {
        text += chunk;
      },
    });
    return text.trimEnd();
  }

  const skills = Cli.create(prefix + "skills", {
    ...config,
    description: descriptions.skills,
    aliases: ["skill"],
  })
    .command("add", {
      description:
        "Install generated CLI guidance for the current user or project.",
      options: skillsAddOptions,
      async run({ options }) {
        const { depth } = options;
        const local = projectScope(options);
        if (plain)
          return builtin([
            "skills",
            "add",
            ...(local ? ["--no-global"] : []),
            ...(depth === undefined ? [] : ["--depth", String(depth)]),
          ]);
        const result = await SyncSkills.sync(CLI_NAME, commands, {
          depth,
          global: !local,
          description: cliOptions.description,
        });
        return {
          skills: result.paths,
          ...(full ? { agents: result.agents } : {}),
        };
      },
    })
    .command("list", {
      aliases: ["ls"],
      description:
        "List generated CLI guidance at one depth. Use the depth selected for skills add to check what is installed.",
      options: z.object({ depth }),
      async run({ options: { depth } }) {
        const entries = await SyncSkills.list(CLI_NAME, commands, {
          depth,
          description: cliOptions.description,
        });
        const roots = { project: process.cwd(), user: homedir() };
        const skills = entries.map((skill) => {
          const locations = Object.entries(roots).flatMap(([scope, root]) => {
            const path = join(
              root,
              ".agents",
              "skills",
              skill.name,
              "SKILL.md",
            );
            return statSync(path, { throwIfNoEntry: false })?.isFile()
              ? [{ scope, path }]
              : [];
          });
          return { ...skill, installed: locations.length > 0, locations };
        });
        if (!plain) return skills;
        return [
          `Skill grouping depth: ${depth ?? 1}`,
          ...skills.map(({ name, installed, description, locations }) =>
            [
              `  ${installed ? "✓" : "✗"} ${name}  ${description ?? ""}`,
              ...locations.map(({ scope, path }) => `    ${scope}: ${path}`),
            ].join("\n"),
          ),
          "",
          `${skills.length} skill${skills.length === 1 ? "" : "s"} (${skills.filter((skill) => skill.installed).length} installed)`,
        ].join("\n");
      },
    });
  const mcp = Cli.create(prefix + "mcp", {
    ...config,
    description: descriptions.mcp,
  })
    .command("doctor", {
      description:
        "Check whether this CLI starts its MCP server and lists tools. To test the registered launcher, connect from your client.",
      options: z.object({}),
      run: async (): Promise<unknown> =>
        JSON.parse(await builtin(["mcp", "doctor", "--json"])),
    })
    .command("add", {
      description:
        "Register the read-only info tool with detected clients. Defaults to absolute paths for the current runtime and CLI. Use --agent NAME or --all when no clients are detected. Amp supports user scope only.",
      options: mcpAddOptions,
      alias: mcpAlias,
      async run({ options }) {
        const result = await registerMcp(
          MCP_SERVER_NAME,
          options,
          projectScope(options),
        );
        if (plain)
          return [
            `✓ Registered ${MCP_SERVER_NAME} as an MCP server`,
            ...(result.agents.length
              ? [`  Agents: ${result.agents.join(", ")}`]
              : []),
          ].join("\n");
        return { name: MCP_SERVER_NAME, ...result };
      },
    });
  function register() {
    cli
      .command(skills)
      .command(mcp)
      .command("completions", {
        description: "Generate a shell completion script.",
        args: z.object({ shell: completionShell }),
        run: () => undefined,
      });
    // Incur mounts aliases for leaf commands, but not for a whole group.
    commands.set("skill", { _alias: true, target: "skills" });
  }
  return { skills, mcp, register };
}

/** Complete shell words without dispatching or validating any command. */
export function completeCli(
  cli: Cli.Cli,
  cliOptions: Cli.create.Options,
  shell: z.infer<typeof completionShell>,
  argv: readonly string[],
) {
  const words = argv[0] === "--" ? argv.slice(1) : argv;
  if (words.length === 0)
    return [CLI_NAME, ...(cliOptions.aliases ?? [])]
      .map((name) => registerShell(shell, name))
      .join("\n");
  const index = Number(process.env["_COMPLETE_INDEX"] ?? words.length - 1);
  if (!Number.isSafeInteger(index) || index < 0 || index > words.length)
    return "";
  // Join completed options on each side of the cursor so Incur cannot
  // mistake a value like "findings" for a command.
  function context(start: number, end: number) {
    const args: string[] = [];
    for (let i = start; i < end; i++) {
      const flag = words[i]!;
      if (flag === "--" || i + 1 === end) return args.concat(flag);
      const next = words[i + 1]!;
      if (shell === "bash" && flag.startsWith("--") && next === "=") {
        if (i + 2 === end) return args.concat(flag, "=");
        args.push(`${flag}=${words[i + 2]}`);
        i += 2;
      } else if (FRAMEWORK_VALUE_OPTIONS.has(flag) && !next.startsWith("-")) {
        args.push(`${flag}=${next}`);
        i++;
      } else args.push(flag);
    }
    return args;
  }
  const before = context(0, index);
  if (before.at(-1) === "--") return Completions.format(shell, []);
  let current = words[index] ?? "";
  // Replace the entire word unless Bash split off the equals sign.
  let prefix = current.match(/^--[\w-]+=/u)?.[0];
  if (prefix) {
    before.push(prefix.slice(0, -1));
    current = current.slice(prefix.length);
  } else if (shell === "bash") {
    if (current === "=" && before.at(-1)?.startsWith("--")) {
      current = "";
      prefix = "";
    } else if (before.at(-1) === "=" && before.at(-2)?.startsWith("--")) {
      before.pop();
      prefix = "";
    }
  }
  integrationGroups(cli, cliOptions).register();
  const commands = Cli.toCommands.get(cli)!;
  let formats = cliOutputFormats(false);
  if (before.at(-1) === "--format") {
    // The command or its options can follow the cursor. Leave out the
    // format being edited and any literal arguments after the terminator.
    const args = [...before.slice(1, -1), ...context(index + 1, words.length)];
    const commandIndex = firstNonGlobal(args, 0, true);
    const command = args[commandIndex];
    const { commandPath, dependencyReport } = selectCommand(
      commands.get(command ?? ""),
      args,
      commandIndex,
    );
    // Schema and manifest output can use Markdown even for scan commands.
    if (
      !args.some((arg) => ["--schema", "--llms", "--llms-full"].includes(arg))
    )
      formats = cliOutputFormats(
        dependencyReport,
        commandPath,
        supportsJsonOutput(commandPath),
      );
  }
  let candidates = Completions.complete(
    commands,
    undefined,
    [...before, current],
    before.length,
    { schema: z.object({ format: z.enum(formats) }) },
  );
  if (
    candidates.length === 0 &&
    prefix === undefined &&
    !current.startsWith("-")
  ) {
    const commandIndex = firstNonGlobal(before, 1, true);
    const previous = before.at(-1);
    if (
      before[commandIndex] === "completions" &&
      !(previous && FRAMEWORK_VALUE_OPTIONS.has(previous))
    ) {
      if (
        before
          .slice(commandIndex + 1)
          .every((argument) => argument !== "--" && argument.startsWith("-"))
      )
        candidates = completionShell.options
          .filter((value) => value.startsWith(current))
          .map((value) => ({ value }));
    }
  }
  if (prefix === undefined) return Completions.format(shell, candidates);
  return Completions.format(
    shell,
    candidates
      // Incur includes a description key on fallback subcommands, even when empty.
      .filter((candidate) => !("description" in candidate))
      .map(({ value }) => ({ value: prefix + value })),
  );
}

/** Incur dispatches its built-in writers before schema and version. Serve
 * ordinary command groups so its normal parser and metadata handling run first. */
export async function serveIntegration(
  argv: string[],
  cli: Cli.Cli,
  cliOptions: Cli.create.Options,
  output: Cli.serve.Options,
  command: string | undefined,
  literalArgs: readonly string[],
): Promise<boolean> {
  const manifest =
    (argv.includes("--llms") || argv.includes("--llms-full")) &&
    !argv.some((arg) =>
      ["--help", "-h", "--version", "--schema"].includes(arg),
    );
  const group = command === "skill" ? "skills" : command;
  const integration = group === "mcp" || group === "skills";
  if (!integration && !manifest && group !== "completions") return false;
  if (group === "completions") {
    const [, shell, ...extra] = [
      ...parseArgs({
        args: argv,
        options: outputOptions,
        allowPositionals: true,
      }).positionals,
      ...literalArgs,
    ];
    if (extra.length)
      throw new Error("Unexpected positional argument for completions.");
    const parsed = completionShell.safeParse(shell);
    if (shell !== undefined && !parsed.success)
      throw new Error(
        `Unknown shell. Supported: ${completionShell.options.join(", ")}.`,
      );
    if (argv.includes("--schema") || argv.includes("--version")) {
      const section = Cli.create(CLI_NAME + " completions", {
        version: cliOptions.version,
        update: false,
        sync: false,
        args: z.object({ shell: completionShell }),
        run: () => undefined,
      });
      await section.serve(
        argv.filter((arg) => arg !== group && arg !== shell),
        output,
      );
      return true;
    }
    if (!manifest) {
      if (
        parsed.success &&
        !argv.some((arg) => INSPECTION_FLAGS.includes(arg))
      ) {
        output.stdout?.(completeCli(cli, cliOptions, parsed.data, []) + "\n");
        return true;
      }
      await cli.serve([...argv, ...literalArgs], output);
      return true;
    }
  }
  const { tokens, positionals, values } = parseArgs({
    args: argv,
    options,
    allowPositionals: true,
    tokens: true,
    strict: integration,
  });
  const plain = !Object.keys(formatOptions).some((key) =>
    Object.hasOwn(values, key),
  );
  const full = values["full-output"] === true;
  const { skills, mcp, register } = integrationGroups(
    cli,
    cliOptions,
    manifest ? undefined : { output, plain, full },
  );
  const section = group === "mcp" ? mcp : skills;
  const [, verb] = positionals;
  if (integration) {
    if (literalArgs.length || positionals.length > 2)
      throw new Error(
        `Unexpected positional argument for ${group}${verb ? " " + verb : ""}.`,
      );
    if (verb && !Cli.toCommands.get(section)!.has(verb)) {
      await cli.serve([group, verb, "--help"], output);
      return true;
    }
  }
  if (manifest) {
    register();
    // Put the mode first so a missing format/filter operand cannot consume it
    // and fall through to a command handler.
    const flag = argv.includes("--llms-full") ? "--llms-full" : "--llms";
    await cli.serve(
      [
        flag,
        ...argv.filter(
          (arg) => !["--llms", "--llms-full", "--update"].includes(arg),
        ),
      ],
      output,
    );
    return true;
  }
  if (!integration) return false;
  if (!verb && !values["version"]) {
    const invalid = tokens.find(
      (token) =>
        token.kind === "option" && !Object.hasOwn(outputOptions, token.name),
    );
    if (invalid?.kind === "option")
      throw new Error(`Unknown option for ${group}: ${invalid.rawName}`);
    const children = Array.from(Cli.toCommands.get(section)!).flatMap(
      ([name, entry]) =>
        "description" in entry
          ? [{ name, description: entry.description }]
          : [],
    );
    output.stdout?.(
      Help.formatRoot(`${CLI_NAME} ${group}`, {
        aliases: section === skills ? ["skill"] : [],
        description: descriptions[group],
        commands: children,
      }) + "\n",
    );
    return true;
  }
  // The public flag names a scope directly. Incur reserves --no-* for
  // negation; pass its schema's field name after Node tokenizes the CLI flag.
  const args = argv.slice();
  const groupToken = tokens.find((token) => token.kind === "positional")!;
  for (const token of tokens) {
    if (token.kind !== "option") continue;
    if (token.name === "depth" && !token.value?.trim())
      throw new Error("--depth requires a nonnegative integer.");
    if (token.name === "no-global") args[token.index] = "--noGlobal";
  }
  args.splice(groupToken.index, 1);
  await section.serve(args, output);
  return true;
}
