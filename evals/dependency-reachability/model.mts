import {
  definedEnvironment,
  nativeCodexLaunch,
} from "../../sdk/typescript/dist/codex-sdk-environment.js";
import { cp, mkdir, readFile, realpath } from "node:fs/promises";
import { dirname, join } from "node:path";
import { Codex } from "../../sdk/typescript/node_modules/@openai/codex-sdk/dist/index.js";
import * as auth from "../../sdk/typescript/dist/auth.js";
import {
  createIsolatedHome,
  resolveCodexCommand,
} from "../../sdk/typescript/dist/runtime.js";
import {
  preflightEval,
  runStructuredTurn,
} from "../secret-discovery/harness.mts";
import { inlineToml, withEvalState } from "../secret-discovery/runtime.mts";
import { routingSettings } from "../workflow-routing/harness.mts";

const plugin = join(import.meta.dirname, "../../plugins/codex-security");
const skill = "skills/attack-path-analysis";

export async function stageSkill(root: string) {
  const runtime = join(root, "runtime");
  await mkdir(runtime);
  for (const directory of [skill, "references"]) {
    await cp(join(plugin, directory), join(runtime, directory), {
      recursive: true,
    });
  }
  const path = join(runtime, skill, "SKILL.md");
  return { runtime, path, instructions: await readFile(path, "utf8") };
}

interface ModelState {
  root: string;
  signal: AbortSignal;
  run(
    repo: string,
    question: string,
    schema: unknown,
  ): Promise<{
    answer: unknown;
    usage: unknown;
  }>;
}

export async function withModel(
  model: string | undefined,
  execute: (state: ModelState) => Promise<void>,
) {
  const ambientHome = (
    auth as unknown as typeof import("../../sdk/typescript/src/auth.js")
  ).configuredCodexHome(process.env);
  await withEvalState(
    createIsolatedHome,
    ambientHome,
    async ({ root, home, signal }) => {
      const codexPath = await realpath(resolveCodexCommand({}).command);
      const settings = routingSettings(home, codexPath);
      settings.configOverrides.push(
        "features.api_key_cyber_access_programs=true",
      );
      const { runtime, path, instructions } = await stageSkill(root);
      await execute({
        root,
        signal,
        async run(repo, question, schema) {
          signal.throwIfAborted();
          const prepared = { repo, runtime };
          const codex = new Codex(
            await preflightEval(prepared, settings, signal),
          );
          const prompt = [
            "Apply the production attack-path-analysis skill below to the supplied finding. Inspect the current source snapshot offline and read-only. Return the requested JSON.",
            `Resolve skill references relative to ${path}.`,
            instructions,
            question,
          ].join("\n\n");
          const { finalResponse, usage } = await runStructuredTurn(
            prepared,
            codex,
            prompt,
            schema,
            { model, signal, cyberAccessProgram: "daybreak_blue" },
          );
          return {
            answer: JSON.parse(finalResponse) as unknown,
            usage: usage ?? null,
          };
        },
      });
    },
  );
}

export async function runHostedAgent(
  directory: string,
  cli: string,
  repo: string,
  prompt: string,
  model: string | undefined,
  signal: AbortSignal,
) {
  const ambientHome = (
    auth as unknown as typeof import("../../sdk/typescript/src/auth.js")
  ).configuredCodexHome(process.env);
  let usage: unknown;
  await withEvalState(
    createIsolatedHome,
    ambientHome,
    async ({ home, signal: interrupted }) => {
      const codexPath = await realpath(resolveCodexCommand({}).command);
      const { command, environment } = await nativeCodexLaunch(
        codexPath,
        definedEnvironment({
          ...process.env,
          CODEX_HOME: home,
          CODEX_SQLITE_HOME: home,
          HOME: home,
          ...(process.platform === "win32" && { USERPROFILE: home }),
        }),
      );
      const permissions = {
        filesystem: {
          ":minimal": "read",
          [repo]: { ".": "read" },
          [dirname(process.execPath)]: { ".": "read" },
          [directory]: { ".": "write" },
          [home]: { ".": "deny" },
          [dirname(dirname(codexPath))]: { ".": "read" },
          [dirname(dirname(cli))]: { ".": "read" },
        },
        network: { enabled: false },
      };
      const codex = new Codex({
        codexPathOverride: command,
        env: environment,
        configOverrides: [
          'default_permissions="dependency_investigation"',
          "permissions.dependency_investigation=" + inlineToml(permissions),
          "allow_login_shell=false",
          'shell_environment_policy.inherit="core"',
          'shell_environment_policy.set.CODEX_SECURITY_ENABLE_DEPENDENCY_EXPLOITABILITY="1"',
          "features.api_key_cyber_access_programs=true",
          "features.plugins=false",
          "features.apps=false",
          "features.memories=false",
          "features.multi_agent=false",
        ],
      });
      const thread = codex.startThread({
        workingDirectory: directory,
        skipGitRepoCheck: true,
        approvalPolicy: "never",
        webSearchMode: "disabled",
        modelReasoningEffort: "high",
        model,
      });
      const turn = await thread.run(prompt, {
        signal: AbortSignal.any([signal, interrupted]),
        cyberAccessProgram: "daybreak_blue",
      });
      usage = turn.usage;
    },
  );
  return usage;
}
