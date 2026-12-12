// Options accepted by each workbench verb. Groups specify whether one choice is required.
export type CommandOptions = {
  options: string;
  description?: string;
  choices?: Record<string, string[]>;
  required?: string;
  exclusive?: [string, boolean][];
};
export const commands: Record<string, CommandOptions> = {
  "resolve-scan-root": { options: "scan-root" },
  "create-workspace": {
    choices: {
      mode: ["diff", "standard", "deep"],
      "diff-target-kind": ["working_tree", "commit", "range"],
    },
    options:
      "workspace-id thread-id target-path target-title target-summary user-context user-context-stdin scope mode diff-target-kind diff-base-revision diff-head-revision diff-content-digest",
    required: "workspace-id",
    exclusive: [["user-context user-context-stdin", false]],
  },
  "get-workspace": {
    options: "workspace-id thread-id",
    required: "workspace-id",
  },
  "inspect-target": { options: "target-path", required: "target-path" },
  "inspect-setup": {
    choices: {
      mode: ["diff", "standard", "deep"],
      "diff-target-kind": ["working_tree", "commit", "range"],
    },
    options:
      "target-path scope mode deep-scan-project-json validation-project-json diff-target-kind diff-base-revision diff-head-revision diff-content-digest",
    required: "target-path scope mode",
  },
  "save-workspace": {
    choices: {
      mode: ["diff", "standard", "deep"],
      "diff-target-kind": ["working_tree", "commit", "range"],
    },
    options:
      "workspace-id target-path scope mode deep-scan-project-json validation-project-json target-summary user-context user-context-stdin diff-target-kind diff-base-revision diff-head-revision diff-content-digest",
    required: "workspace-id target-path scope mode",
    exclusive: [["user-context user-context-stdin", false]],
  },
  "start-scan": {
    options:
      "workspace-id workspace-version scan-root model reasoning-effort confirmed-concurrent-scan-id",
    required: "workspace-id",
  },
  "start-prompt-only-scan": {
    choices: {
      mode: ["diff", "standard"],
      "diff-target-kind": ["working_tree", "commit", "range"],
    },
    options:
      "thread-id target-path scope mode target-summary user-context user-context-stdin diff-target-kind diff-base-revision diff-head-revision diff-content-digest join-only validation-project-json scan-root model reasoning-effort",
    required: "thread-id target-path scope mode",
    exclusive: [["user-context user-context-stdin", false]],
  },
  "start-headless-standard-scan": {
    options:
      "thread-id target-path scope target-summary join-only validation-project-json user-context user-context-stdin scan-root model reasoning-effort",
    required: "thread-id target-path scope",
    exclusive: [["user-context user-context-stdin", false]],
  },
  "begin-deep-scan": {
    options:
      "thread-id model-thread-id scan-id target-path scope user-context user-context-stdin scan-root claim-token model reasoning-effort service-tier available-parallelism deep-scan-project-json project-config-path confirmed-concurrent-scan-id join-only workflow-version",
    required: "thread-id",
    exclusive: [
      ["scan-id target-path", true],
      ["user-context user-context-stdin", false],
    ],
  },
  "get-deep-scan": {
    options: "scan-id thread-id",
    required: "scan-id thread-id",
  },
  "acknowledge-deep-scan-result": { options: "scan-id", required: "scan-id" },
  "claim-deep-scan-coordinator": {
    options: "scan-id thread-id claim-token coordinator-generation",
    required: "scan-id thread-id",
  },
  "upsert-deep-scan-worker": {
    choices: {
      kind: ["setup", "discovery", "dedup"],
      status: ["queued", "running", "succeeded", "failed", "canceled"],
      "replaceable-failure-kind": [
        "policy_refusal",
        "transient_error",
        "invalid_discovery_artifacts",
      ],
    },
    options:
      "scan-id worker-id kind status prompt-path artifact-dir result-manifest-path attempt sdk-thread-id error-message terminal-failure replaceable-failure-kind coordinator-generation",
    required: "scan-id worker-id kind status prompt-path artifact-dir",
  },
  "record-deep-scan-iteration": {
    options:
      "scan-id worker-id result-manifest-path input-worker-id no-new-streak consecutive-errors coordinator-generation",
    required:
      "scan-id worker-id result-manifest-path input-worker-id no-new-streak consecutive-errors",
  },
  "finish-deep-scan": {
    choices: { "terminal-reason": ["saturated", "capped"] },
    options:
      "scan-id terminal-reason manifest-path staged-manifest-path omitted-worker-id coordinator-generation",
    required: "scan-id terminal-reason manifest-path",
  },
  "fail-deep-scan": {
    choices: { "deep-status": ["failed", "interrupted"] },
    options:
      "scan-id message manifest-path staged-manifest-path deep-status coordinator-generation",
    required: "scan-id message",
  },
  "record-deep-scan-publication-failure": {
    options: "scan-id message coordinator-generation",
    required: "scan-id message",
  },
  "get-scan": {
    options:
      "scan-id model-thread-id context-claim-token request-id action-token occurrence-id progress-only check-target include-coverage-details",
    required: "scan-id",
    exclusive: [["occurrence-id progress-only", false]],
  },
  "rename-scan": { options: "scan-id name", required: "scan-id name" },
  "read-scan-usage": {
    options: "scan-id thread-id validation-thread-id",
    required: "scan-id thread-id",
  },
  "get-scan-feedback": { options: "scan-id", required: "scan-id" },
  "update-scan-context": {
    options:
      "scan-id user-context user-context-stdin max-time-minutes workspace-id thread-id claim-token",
    required: "scan-id",
    exclusive: [
      ["user-context user-context-stdin", false],
      ["workspace-id thread-id", true],
    ],
  },
  "list-scans": {
    choices: {
      sort: ["started_desc", "started_asc", "name_desc", "name_asc"],
      status: ["running", "complete", "failed", "canceled"],
      mode: ["diff", "standard", "deep"],
    },
    options:
      "query sort scan-id target-id status mode repository prefer-worktree scan-root offset limit",
  },
  "list-unmatched-scan-pairs": {
    options: "repository after-scan-id force",
    required: "repository",
  },
  "register-cli-scan": {
    options:
      "scan-dir repository recipe-json recipe-json-stdin registration-json-stdin parent-scan-id archive-existing archived-scan-dir",
    required: "scan-dir repository",
    exclusive: [
      ["recipe-json recipe-json-stdin registration-json-stdin", true],
    ],
  },
  "restore-cli-scan-archive": {
    options: "scan-dir archived-scan-dir previous-scan-id previous-scan-absent",
    required: "scan-dir archived-scan-dir",
    exclusive: [["previous-scan-id previous-scan-absent", true]],
  },
  "set-scan-thread": {
    options: "scan-id thread-id time-budget-started-at",
    required: "scan-id thread-id",
  },
  "set-scan-cost-limit": {
    options: "scan-id max-cost-usd",
    required: "scan-id max-cost-usd",
  },
  "get-scan-recipe": { options: "scan-id", required: "scan-id" },
  "get-cli-scan-resume": {
    options: "scan-id allow-unavailable",
    required: "scan-id",
  },
  "compare-scans": {
    choices: { "include-matching-inputs": ["always", "if-missing"] },
    options:
      "before-scan-id after-scan-id include-matching-inputs require-matches",
    required: "before-scan-id after-scan-id",
  },
  "save-scan-comparison": {
    options:
      "before-scan-id after-scan-id save-if-missing expected-reverse-hash matches-json matches-json-stdin",
    required: "before-scan-id after-scan-id",
    exclusive: [
      ["save-if-missing expected-reverse-hash", false],
      ["matches-json matches-json-stdin", true],
    ],
  },
  "list-global-findings": {
    choices: {
      severity: ["critical", "high", "medium", "low", "informational"],
      status: ["open", "closed"],
    },
    options: "query severity status target-id repository offset limit",
    exclusive: [["target-id repository", false]],
  },
  "list-repositories": {
    choices: {
      sort: ["updated_desc", "updated_asc", "name_desc", "name_asc"],
      status: ["scanned", "not_scanned", "open_findings"],
    },
    options: "query sort target-id status offset limit",
  },
  "list-findings": {
    choices: {
      sort: ["severity_asc", "severity_desc"],
      severity: ["critical", "high", "medium", "low", "informational"],
      status: ["open", "closed"],
    },
    options: "scan-id query occurrence-hash sort severity status offset limit",
    required: "scan-id",
  },
  "update-progress": {
    choices: {
      phase: [
        "preflight",
        "threat_model",
        "discovery",
        "validation",
        "attack_path",
        "reporting",
      ],
      "phase-progress-unit": [
        "checks",
        "threat_surfaces",
        "review_receipts",
        "candidate_findings",
        "validated_findings",
        "report_artifacts",
      ],
    },
    options:
      "scan-id model-update refresh-scope-file-count model-thread-id phase phase-items-total phase-items-completed phase-progress-unit review-items-total review-items-completed reportable-findings-count deep-review-pass claim-token coordinator-generation model reasoning-effort",
    required: "scan-id",
  },
  "prepare-scan-completion": {
    options: "scan-id claim-token",
    required: "scan-id",
  },
  "complete-scan": {
    options: "scan-id model-thread-id claim-token cost-json thread-id turn-id",
    required: "scan-id",
  },
  "finalize-scan-usage": {
    choices: { "turn-status": ["completed", "interrupted", "failed"] },
    options: "scan-id thread-id turn-id turn-status",
    required: "scan-id thread-id turn-id",
  },
  "complete-budget-exhausted-scan": {
    options: "scan-id cost-json message",
    required: "scan-id cost-json",
  },
  "cancel-scan": {
    options: "scan-id thread-id cost-json",
    required: "scan-id",
  },
  "fail-scan": {
    options: "scan-id message model-thread-id claim-token cost-json",
    required: "scan-id message",
  },
  "preserve-scan-results": {
    options: "scan-id thread-id claim-token coordinator-generation",
    required: "scan-id",
  },
  "recover-scan-results": {
    options: "scan-id",
    required: "scan-id",
    description:
      "Validate and republish retained checkpoints for a failed, non-canceled scan.",
  },
  "prepare-scan-draft": {
    options: "scan-id model-thread-id",
    required: "scan-id model-thread-id",
  },
  "write-scan-draft": {
    options:
      "scan-id draft-path model-thread-id checkpoint-path expected-draft-digest claim-token",
    required: "scan-id draft-path",
  },
  "save-scan-artifact": {
    options: "scan-id artifact-path model-thread-id claim-token",
    required: "scan-id artifact-path",
  },
  "save-artifact": {
    options: "artifact-root artifact-path",
    required: "artifact-root artifact-path",
  },
  "read-artifact": {
    options: "artifact-root artifact-path",
    required: "artifact-root artifact-path",
  },
  "mark-handoff-delivered": {
    options: "scan-id claim-token thread-id return-context occurrence-id",
    required: "scan-id claim-token",
  },
  "claim-handoff-delivery": {
    options: "scan-id claim-token take-over-stale",
    required: "scan-id claim-token",
  },
  "release-handoff-delivery": {
    options: "scan-id claim-token",
    required: "scan-id claim-token",
  },
  "attach-scan-continuation-thread": {
    options: "scan-id claim-token thread-id",
    required: "scan-id claim-token thread-id",
  },
  "set-finding-triage": {
    choices: {
      status: ["open", "closed"],
      "close-reason": ["already_fixed", "wont_fix", "false_positive"],
    },
    options: "occurrence-id status close-reason note",
    required: "occurrence-id status",
  },
  "request-finding-remediation": {
    options: "occurrence-id request-id action-token",
    required: "occurrence-id request-id action-token",
  },
  "request-finding-remediation-action": {
    choices: { action: ["apply", "verify"] },
    options: "occurrence-id request-id expected-version action action-token",
    required: "occurrence-id request-id expected-version action action-token",
  },
  "claim-finding-remediation-resend": {
    options: "occurrence-id request-id action-token",
    required: "occurrence-id request-id action-token",
  },
  "mark-finding-remediation-delivered": {
    options: "occurrence-id request-id action-token",
    required: "occurrence-id request-id action-token",
  },
  "release-finding-remediation-claim": {
    options: "occurrence-id request-id action-token",
    required: "occurrence-id request-id action-token",
  },
  "cancel-finding-remediation-request": {
    options: "occurrence-id request-id action-token",
    required: "occurrence-id request-id action-token",
  },
  "set-finding-remediation": {
    choices: {
      state: ["generated", "applied", "verifying", "verified", "failed"],
    },
    options:
      "occurrence-id request-id action-token expected-version state assigned-finding summary patch-stdin patch-path patch-digest base-revision verification-summary",
    required: "occurrence-id request-id action-token expected-version state",
  },
  "export-findings": {
    choices: {
      artifact: ["findings", "threat-model"],
      format: ["csv", "json", "sarif", "md"],
    },
    options: "scan-id artifact format validate-only",
    required: "scan-id",
  },
  "finding-issues": { options: "" },
  "database-info": { options: "" },
  "finding-workflow": { options: "" },
};
