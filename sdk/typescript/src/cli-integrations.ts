import { Cli, Completions, Help, SyncSkills, z } from "incur";
import { statSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { registerMcp } from "./cli-mcp.js";

const cliName = "codex-security";
const formats = ["toon", "json", "yaml", "md", "jsonl"] as const;
export const cliOutputFormats = (
  dependencyReport: boolean,
): readonly string[] => (dependencyReport ? [...formats, "html"] : formats);
export const completionShell = z.enum(["bash", "fish", "nushell", "zsh"]);

export function supportsJsonOutput(
  command: string | undefined,
  verb: string | undefined,
  argv: readonly string[],
) {
  if (command === "validate")
    return argv.some((arg) => arg === "--scan" || arg.startsWith("--scan="));
  return command !== "logout" && (command !== "login" || verb === "status");
}

// Keep the shell's native file completion when Incur has no candidates.
function registerShell(shell: z.infer<typeof completionShell>, name: string) {
  const script = Completions.register(shell, name);
  switch (shell) {
    case "fish":
      return script.replace(" --exclusive", "");
    case "zsh":
      return script.replace(
        "\n    fi\n}",
        "\n    else\n        _files\n    fi\n}",
      );
    case "nushell":
      return script.replace(
        /^( +)(COMPLETE=nushell .+ \| from json)$/mu,
        "$1let items = ($2)\n$1if ($items | is-empty) { null } else { $items }",
      );
    default:
      return script;
  }
}
const depth = z
  .number()
  .int()
  .nonnegative()
  .optional()
  .describe("Grouping depth for generated skill files (default: 1).");
const scope = z
  .enum(["project", "user"])
  .optional()
  .describe("Installation scope (default: user).");
const noGlobal = z
  .boolean()
  .optional()
  .describe("Compatibility spelling for --scope project.");
function projectScope(options: {
  scope?: "project" | "user" | undefined;
  noGlobal?: boolean | undefined;
}) {
  if (options.noGlobal && options.scope === "user")
    throw new Error("--scope user conflicts with --no-global.");
  return options.noGlobal === true || options.scope === "project";
}

const descriptions = {
  skills:
    "Manage generated CLI command guidance. The Codex Security plugin provides scan and remediation workflows.",
  mcp: "Register the read-only info tool or check its server startup and catalog.",
};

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
const outputOptions = { ...formatOptions, ...inspectionOptions };
const options = {
  ...outputOptions,
  depth: string,
  scope: string,
  all: boolean,
  exec: string,
  package: string,
  arg: { ...string, multiple: true },
  "no-global": boolean,
  command: { ...string, short: "c" },
  agent: { ...string, multiple: true },
} as const;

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
  const prefix = invocation ? cliName + " " : "";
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
        "Install generated CLI command guidance in the user profile or current project.",
      options: z.object({ depth, scope, noGlobal }),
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
        const result = await SyncSkills.sync(cliName, commands, {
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
        "List generated CLI guidance for one grouping depth. Use the same depth as skills add to check an installation.",
      options: z.object({ depth }),
      async run({ options: { depth } }) {
        const entries = await SyncSkills.list(cliName, commands, {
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
        "Check the current CLI's MCP startup and tool catalog. Connect from your client to test its registered launcher.",
      run: async () => JSON.parse(await builtin(["mcp", "doctor", "--json"])),
    })
    .command("add", {
      description:
        "Register the read-only info tool with detected clients. Defaults to absolute paths for the current runtime and CLI. Use --agent NAME or --all when no clients are detected. Amp supports user scope only.",
      options: z.object({
        agent: z
          .array(z.string().min(1))
          .optional()
          .describe("Target a specific agent. Repeat to select more agents."),
        all: z
          .boolean()
          .optional()
          .describe("Register all compatible clients in the selected scope."),
        exec: z
          .string()
          .min(1)
          .optional()
          .describe("Literal executable name or path."),
        package: z
          .string()
          .min(1)
          .optional()
          .describe("Run this npm package with npx."),
        arg: z
          .array(z.string())
          .optional()
          .describe(
            "Literal argument to --exec or --package. Repeat in order. Use --arg=VALUE for flags.",
          ),
        command: z
          .string()
          .min(1)
          .optional()
          .describe(
            "Launcher command line or HTTP(S) URL. For literal arguments use --exec and --arg.",
          ),
        scope,
        noGlobal,
      }),
      alias: { command: "c" },
      async run({ options }) {
        const result = await registerMcp(
          cliName,
          options,
          projectScope(options),
        );
        if (plain)
          return [
            `✓ Registered ${cliName} as MCP server`,
            ...(result.agents.length
              ? [`  Agents: ${result.agents.join(", ")}`]
              : []),
          ].join("\n");
        return { name: cliName, ...result };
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
  const words = argv[0] === "--" ? argv.slice(1) : [...argv];
  if (words.length === 0)
    return [cliName, ...(cliOptions.aliases ?? [])]
      .map((name) => registerShell(shell, name))
      .join("\n");
  const index = Number(process.env["_COMPLETE_INDEX"] ?? words.length - 1);
  if (!Number.isSafeInteger(index) || index < 0 || index > words.length)
    return "";
  const before = words.slice(0, index);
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
    const args = [...before.slice(1, -1), ...words.slice(index + 1)];
    const end = args.indexOf("--");
    if (end !== -1) args.length = end;
    const [command, verb] = args.filter(
      (word, i) =>
        !word.startsWith("-") &&
        !FRAMEWORK_VALUE_OPTIONS.has(args[i - 1] ?? ""),
    );
    const report =
      command === "exploitability" &&
      Completions.complete(
        commands,
        undefined,
        [...args, "--report-file"],
        args.length,
      ).some(({ value }) => value === "--report-file");
    const json = supportsJsonOutput(command, verb, args);
    formats = cliOutputFormats(report).filter(
      (value) =>
        (json || (value !== "json" && value !== "jsonl")) &&
        (command !== "scan" || value !== "md"),
    );
  }
  const candidates = Completions.complete(
    commands,
    undefined,
    [...before, current],
    before.length,
    { schema: z.object({ format: z.enum(formats) }) },
  );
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
    if (shell !== undefined && !completionShell.safeParse(shell).success)
      throw new Error(
        `Unknown shell. Supported: ${completionShell.options.join(", ")}.`,
      );
    if (argv.includes("--schema") || argv.includes("--version")) {
      const section = Cli.create(cliName + " completions", {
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
      if (shell && !argv.some((arg) => INSPECTION_FLAGS.includes(arg))) {
        output.stdout?.(
          completeCli(cli, cliOptions, completionShell.parse(shell), []) + "\n",
        );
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
  if (integration) {
    const section = group === "mcp" ? mcp : skills;
    const [, verb, ...extra] = positionals;
    if (literalArgs.length || extra.length)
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
  const section = group === "mcp" ? mcp : skills;
  const [, verb] = positionals;
  if (!verb && !values.version) {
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
      Help.formatRoot(`${cliName} ${group}`, {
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
