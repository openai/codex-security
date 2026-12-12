import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp } from "node:fs/promises";
import { join } from "node:path";
import {
  inspectSecurityPolicySources,
  openPolicyOutputDirectory,
  readSecurityPolicySnapshot,
  resolveSecurityPolicyTarget,
  runSecurityPolicyStages,
  type SecurityPolicyOptions,
  type SecurityPolicyStage,
  type SecurityPolicyStageResult,
} from "../../src/security-policy.js";
import { git } from "../git-fixture.js";
import { readJson } from "./json.js";
import { writeSource } from "./shell.js";
import { PLUGIN_ROOT } from "../plugin-root.js";
import { createTemporaryDirectories } from "./temporary-directories.js";

export const POLICY =
  "# Security Policy\n\n## Security Invariants\n\nRequests must be authorized before reading another account's records.\n";
export const PYTHON = execFileSync(
  process.env["PYTHON"] ??
    (process.platform === "win32" ? "python" : "python3"),
  ["-c", "import sys; print(sys.executable)"],
  { encoding: "utf8" },
).trim();

export function policyGit(repository: string, ...args: string[]) {
  return git(repository, "-c", "commit.gpgsign=false", ...args);
}
export function policyGitDirectory(repository: string) {
  return policyGit(repository, "rev-parse", "--absolute-git-dir");
}

export function policyCheckpoint(f: { outputDir: string }) {
  return readJson<Record<string, unknown>>(
    join(f.outputDir, "policy-draft.json"),
  );
}

export function createPolicyWorktree(repository: string, root: string) {
  policyGit(repository, "init", "--quiet");
  policyGit(repository, "config", "--local", "core.autocrlf", "false");
  policyGit(repository, "commit", "--allow-empty", "--quiet", "-m", "initial");
  const linked = join(root, "linked");
  policyGit(repository, "worktree", "add", "--quiet", "--detach", linked);
  return linked;
}

export async function addPolicySubmodule(
  repository: string,
  source: string,
  path = "services/api",
): Promise<string> {
  await mkdir(source);
  policyGit(source, "init", "--quiet");
  policyGit(source, "commit", "--allow-empty", "--quiet", "-m", "initial");
  policyGit(
    repository,
    "-c",
    "protocol.file.allow=always",
    "submodule",
    "add",
    "--quiet",
    source,
    path,
  );
  return join(repository, path);
}

export function stageResult(
  stage: SecurityPolicyStage,
  policyMarkdown = POLICY,
  policyReviewNote = "Confirm the deployment's exposure.",
): SecurityPolicyStageResult {
  return {
    markdown:
      stage === "policy"
        ? policyMarkdown
        : `# ${stage}\n\nSource: src/service.ts:1\n`,
    questions:
      stage === "architecture" ? ["Is this service internet-facing?"] : [],
    reviewNotes: stage === "policy" ? [policyReviewNote] : [],
    blockedReason: null,
  };
}

export function createPolicyTestFixtures() {
  const directories = createTemporaryDirectories(true);
  return {
    async fixture() {
      const root = await directories.create("codex-security-policy-");
      const repository = join(root, "repository");
      const outputDir = join(root, "policy");
      await mkdir(repository);
      await mkdir(outputDir, { mode: 0o700 });
      return {
        root,
        repository,
        outputDir,
        generate: async (
          options: {
            path?: string;
            pluginRoot?: string;
            run?: (
              stage: SecurityPolicyStage,
              prompt: string,
            ) => Promise<SecurityPolicyStageResult>;
            answerQuestions?: SecurityPolicyOptions["answerQuestions"];
            onWarning?: (warning: string) => void;
            signal?: AbortSignal;
          } = {},
        ) => {
          const target = await resolveSecurityPolicyTarget(
            repository,
            options.path,
          );
          const sources = await inspectSecurityPolicySources(
            target,
            options.signal,
          );
          const snapshot = await readSecurityPolicySnapshot(
            target,
            options.signal,
            sources.gitMetadataPaths,
          );
          const outputBinding = await openPolicyOutputDirectory(
            outputDir,
            options.pluginRoot,
          );
          return await runSecurityPolicyStages({
            target,
            snapshot,
            policyPaths: sources.policyPaths,
            gitMetadataPaths: sources.gitMetadataPaths,
            outputDir,
            pluginRoot: options.pluginRoot ?? PLUGIN_ROOT,
            guidance: "Synthetic inherited guidance",
            revision: null,
            model: "gpt-5.6-sol",
            reasoningEffort: "high",
            pluginVersion: "0.1.0",
            signal: options.signal ?? new AbortController().signal,
            run: options.run ?? (async (stage) => stageResult(stage)),
            answerQuestions: options.answerQuestions,
            onWarning: options.onWarning,
            cost: () => null,
            outputBinding,
          }).finally(() => outputBinding?.close());
        },
      };
    },
    cleanup: directories.cleanup,
  };
}

export async function policyPlugin(
  root: string,
  script: string,
): Promise<string> {
  const plugin = await mkdtemp(join(root, "custom-plugin-"));
  writeSource(
    plugin,
    ".codex-plugin/plugin.json",
    JSON.stringify({ name: "codex-security", version: "test-policy-plugin" }),
  );
  writeSource(plugin, "mcp/helpers.mjs", script);
  writeSource(plugin, "references/security-guidance.md", "guidance");
  writeSource(plugin, "references/threat-model.md", "model");
  writeSource(plugin, "skills/define-security-policy/SKILL.md", "policy");
  return plugin;
}
