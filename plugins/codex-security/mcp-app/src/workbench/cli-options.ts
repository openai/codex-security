import { replaceableFailureKinds } from "../deep-scan/types.js";
import { phaseSchema, phaseProgressUnitSchema } from "./progress-phases.ts";

type Rules = {
  longRunning?: boolean;
  description?: string;
  choices?: Record<string, readonly string[]>;
  exclusive?: [string, boolean][];
};

// Required and optional flags are listed once. Each exclusive group permits
// at most one selection, or exactly one when its second element is true.
function command(required = "", optional = "", rules: Rules = {}) {
  const words = (s: string) => (s ? s.split(" ") : []);
  const names = words(required);
  return { ...rules, required: names, options: [...names, ...words(optional)] };
}

function longCommand(...args: Parameters<typeof command>) {
  return { ...command(...args), longRunning: true };
}

function inGroup<T extends object>(group: T) {
  return (name: string): name is keyof T & string => Object.hasOwn(group, name);
}

const setup = {
  mode: ["diff", "standard", "deep"],
  "diff-target-kind": ["working_tree", "commit", "range"],
};
const findingFilters = {
  severity: ["critical", "high", "medium", "low", "informational"],
  status: ["open", "closed"],
};
const userContext: [string, boolean] = [
  "user-context user-context-stdin",
  false,
];
const remediation = command("occurrence-id request-id action-token");
const artifact = command("artifact-root artifact-path");

const scanStarts = {
  "start-scan": longCommand(
    "workspace-id",
    "workspace-version scan-root model reasoning-effort confirmed-concurrent-scan-id include-dependencies",
  ),
  "start-prompt-only-scan": longCommand(
    "thread-id target-path scope mode",
    "target-summary user-context user-context-stdin diff-target-kind diff-base-revision diff-head-revision diff-content-digest join-only validation-project-json scan-root model reasoning-effort",
    {
      choices: { ...setup, mode: ["diff", "standard"] },
      exclusive: [userContext],
    },
  ),
  "start-headless-standard-scan": longCommand(
    "thread-id target-path scope",
    "target-summary join-only validation-project-json user-context user-context-stdin scan-root model reasoning-effort",
    { exclusive: [userContext] },
  ),
};
export type ScanStartName = keyof typeof scanStarts;
export const isScanStart = inGroup(scanStarts);

const handoffs = {
  "update-scan-context": command(
    "scan-id",
    "user-context user-context-stdin max-time-minutes workspace-id thread-id claim-token",
    { exclusive: [userContext, ["workspace-id thread-id", true]] },
  ),
  "prepare-scan-draft": longCommand("scan-id model-thread-id"),
  "mark-handoff-delivered": command(
    "scan-id claim-token",
    "thread-id return-context occurrence-id",
  ),
  "claim-handoff-delivery": command("scan-id claim-token", "take-over-stale"),
  "release-handoff-delivery": command("scan-id claim-token"),
  "attach-scan-continuation-thread": command("scan-id claim-token thread-id"),
};
export type HandoffCommand = keyof typeof handoffs;
export const isHandoffCommand = inGroup(handoffs);

const findingActions = {
  "set-finding-triage": longCommand(
    "occurrence-id status",
    "close-reason note",
    {
      choices: {
        status: ["open", "closed"],
        "close-reason": ["already_fixed", "wont_fix", "false_positive"],
      },
    },
  ),
  "request-finding-remediation": { ...remediation, longRunning: true },
  "request-finding-remediation-action": longCommand(
    "occurrence-id request-id expected-version action action-token",
    "",
    { choices: { action: ["apply", "verify"] } },
  ),
  "claim-finding-remediation-resend": remediation,
  "mark-finding-remediation-delivered": remediation,
  "release-finding-remediation-claim": remediation,
  "cancel-finding-remediation-request": remediation,
  "set-finding-remediation": longCommand(
    "occurrence-id request-id action-token expected-version state",
    "assigned-finding summary patch-stdin patch-path patch-digest base-revision verification-summary",
    {
      choices: {
        state: ["generated", "applied", "verifying", "verified", "failed"],
      },
    },
  ),
};
export const isFindingAction = inGroup(findingActions);

const definitions = {
  "resolve-scan-root": command("", "scan-root"),
  "create-workspace": command(
    "workspace-id",
    "thread-id target-path target-title target-summary user-context user-context-stdin scope mode diff-target-kind diff-base-revision diff-head-revision diff-content-digest",
    { choices: setup, exclusive: [userContext] },
  ),
  "get-workspace": longCommand("workspace-id", "thread-id"),
  "inspect-target": command("target-path"),
  "inspect-setup": longCommand(
    "target-path scope mode",
    "deep-scan-project-json validation-project-json diff-target-kind diff-base-revision diff-head-revision diff-content-digest",
    { choices: setup },
  ),
  "save-workspace": longCommand(
    "workspace-id target-path scope mode",
    "deep-scan-project-json validation-project-json target-summary user-context user-context-stdin diff-target-kind diff-base-revision diff-head-revision diff-content-digest",
    { choices: setup, exclusive: [userContext] },
  ),
  ...scanStarts,
  "begin-deep-scan": longCommand(
    "thread-id",
    "model-thread-id scan-id target-path scope user-context user-context-stdin scan-root claim-token model reasoning-effort service-tier available-parallelism deep-scan-project-json project-config-path confirmed-concurrent-scan-id join-only workflow-version",
    { exclusive: [["scan-id target-path", true], userContext] },
  ),
  "get-deep-scan": longCommand("scan-id thread-id"),
  "acknowledge-deep-scan-result": command("scan-id"),
  "claim-deep-scan-coordinator": command(
    "scan-id thread-id",
    "claim-token coordinator-generation",
  ),
  "upsert-deep-scan-worker": longCommand(
    "scan-id worker-id kind status prompt-path artifact-dir",
    "result-manifest-path attempt sdk-thread-id error-message terminal-failure replaceable-failure-kind coordinator-generation",
    {
      choices: {
        kind: ["setup", "discovery", "dedup"],
        status: ["queued", "running", "succeeded", "failed", "canceled"],
        "replaceable-failure-kind": replaceableFailureKinds,
      },
    },
  ),
  "record-deep-scan-iteration": longCommand(
    "scan-id worker-id result-manifest-path input-worker-id no-new-streak consecutive-errors",
    "coordinator-generation",
  ),
  "finish-deep-scan": longCommand(
    "scan-id terminal-reason manifest-path",
    "staged-manifest-path omitted-worker-id coordinator-generation",
    { choices: { "terminal-reason": ["saturated", "capped"] } },
  ),
  "fail-deep-scan": command(
    "scan-id message",
    "manifest-path staged-manifest-path deep-status coordinator-generation",
    { choices: { "deep-status": ["failed", "interrupted"] } },
  ),
  "record-deep-scan-publication-failure": command(
    "scan-id message",
    "coordinator-generation",
  ),
  "get-scan": longCommand(
    "scan-id",
    "model-thread-id context-claim-token request-id action-token occurrence-id progress-only check-target include-coverage-details",
    { exclusive: [["occurrence-id progress-only", false]] },
  ),
  "rename-scan": command("scan-id name"),
  "read-scan-usage": command("scan-id thread-id", "validation-thread-id"),
  "get-scan-feedback": command("scan-id"),
  "check-finding-scope": command("scan-id"),
  ...handoffs,
  "list-scans": command(
    "",
    "query sort scan-id target-id status mode repository prefer-worktree scan-root offset limit",
    {
      choices: {
        sort: ["started_desc", "started_asc", "name_desc", "name_asc"],
        status: ["running", "complete", "failed", "canceled"],
        mode: ["diff", "standard", "deep"],
      },
    },
  ),
  "list-unmatched-scan-pairs": command("repository", "after-scan-id force"),
  "register-cli-scan": command(
    "scan-dir repository",
    "recipe-json recipe-json-stdin registration-json-stdin parent-scan-id archive-existing archived-scan-dir",
    {
      exclusive: [
        ["recipe-json recipe-json-stdin registration-json-stdin", true],
      ],
    },
  ),
  "restore-cli-scan-archive": command(
    "scan-dir archived-scan-dir",
    "previous-scan-id previous-scan-absent",
    { exclusive: [["previous-scan-id previous-scan-absent", true]] },
  ),
  "set-scan-thread": command("scan-id thread-id", "time-budget-started-at"),
  "set-scan-cost-limit": command("scan-id max-cost-usd"),
  "get-scan-recipe": command("scan-id"),
  "get-cli-scan-resume": command("scan-id", "allow-unavailable"),
  "compare-scans": command(
    "before-scan-id after-scan-id",
    "include-matching-inputs require-matches",
    { choices: { "include-matching-inputs": ["always", "if-missing"] } },
  ),
  "save-scan-comparison": command(
    "before-scan-id after-scan-id",
    "save-if-missing expected-reverse-hash matches-json matches-json-stdin",
    {
      description:
        "Save a comparison of two completed scans from the same repository. The JSON payload requires matches and uncertain arrays. The related array is optional.",
      exclusive: [
        ["save-if-missing expected-reverse-hash", false],
        ["matches-json matches-json-stdin", true],
      ],
    },
  ),
  "list-global-findings": command(
    "",
    "query severity status target-id repository offset limit",
    { choices: findingFilters, exclusive: [["target-id repository", false]] },
  ),
  "list-repositories": command("", "query sort target-id status offset limit", {
    choices: {
      sort: ["updated_desc", "updated_asc", "name_desc", "name_asc"],
      status: ["scanned", "not_scanned", "open_findings"],
    },
  }),
  "list-finding-updates": longCommand("scan-id", "after-cursor limit"),
  "get-finding": longCommand("occurrence-id"),
  "list-findings": longCommand(
    "scan-id",
    "query occurrence-hash sort severity status offset limit",
    { choices: { sort: ["severity_asc", "severity_desc"], ...findingFilters } },
  ),
  "update-progress": command(
    "scan-id",
    "model-update refresh-scope-file-count model-thread-id phase phase-items-total phase-items-completed phase-progress-unit review-items-total review-items-completed reportable-findings-count deep-review-pass claim-token coordinator-generation model reasoning-effort",
    {
      choices: {
        phase: phaseSchema.options,
        "phase-progress-unit": phaseProgressUnitSchema.options,
      },
    },
  ),
  "prepare-scan-completion": command("scan-id", "claim-token"),
  "complete-scan": longCommand(
    "scan-id",
    "model-thread-id claim-token cost-json thread-id turn-id",
  ),
  "finalize-scan-usage": command("scan-id thread-id turn-id", "turn-status", {
    choices: { "turn-status": ["completed", "interrupted", "failed"] },
  }),
  "complete-budget-exhausted-scan": command("scan-id cost-json", "message"),
  "cancel-scan": longCommand(
    "scan-id",
    "thread-id cost-json observed-phase phase-observed-at",
  ),
  "fail-scan": longCommand(
    "scan-id message",
    "model-thread-id claim-token cost-json observed-phase phase-observed-at",
  ),
  "preserve-scan-results": longCommand(
    "scan-id",
    "thread-id claim-token coordinator-generation",
  ),
  "recover-scan-results": longCommand("scan-id", "", {
    description:
      "Validate and republish retained checkpoints for a failed, non-canceled scan.",
  }),
  "write-scan-draft": command(
    "scan-id draft-path",
    "model-thread-id checkpoint-path expected-draft-digest claim-token",
  ),
  "save-scan-artifact": command(
    "scan-id artifact-path",
    "model-thread-id claim-token",
  ),
  "save-artifact": artifact,
  "read-artifact": artifact,
  ...findingActions,
  "export-findings": longCommand("scan-id", "artifact format validate-only", {
    choices: {
      artifact: ["findings", "threat-model"],
      format: ["csv", "json", "sarif", "md"],
    },
  }),
  "finding-issues": longCommand(),
  "database-info": command(),
  "finding-workflow": command(),
};

// These verbs are adapters for CLI input, without corresponding payload handlers.
const cliOnly = [
  "resolve-scan-root",
  "read-artifact",
  "finding-workflow",
] as const;
export type PayloadCommand = Exclude<
  keyof typeof definitions,
  (typeof cliOnly)[number] | "database-info"
>;
export const commands: Record<string, ReturnType<typeof command>> = definitions;
export const workbenchHelpers = Object.keys(commands).filter(
  (name) => !cliOnly.some((cli) => cli === name),
);

export function payloadKey(name: string) {
  return name.replace(/-([a-z])/gu, (_, letter: string) =>
    letter.toUpperCase(),
  );
}
