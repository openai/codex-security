"""Command-line argument parsing for the Codex Security workbench."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Some plugin hosts launch Python with safe-path isolation enabled.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from workbench_constants import (
    DEEP_SCAN_WORKFLOW_VERSION,
    DIFF_TARGET_KINDS,
    EXPORT_FORMATS,
    FINDING_CLOSE_REASONS,
    FINDING_SEVERITIES,
    FINDING_STATUSES,
    FINDINGS_PAGE_MAX,
    MODES,
    PHASE_PROGRESS_UNITS,
    PHASES,
    REMEDIATION_UPDATE_STATES,
    positive_int,
)


def non_negative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("expected a non-negative integer")
    return parsed


def add_user_context(parser: argparse.ArgumentParser, *, required: bool = False) -> None:
    context = parser.add_mutually_exclusive_group(required=required)
    context.add_argument("--user-context")
    context.add_argument("--user-context-stdin", action="store_true")


def parse_args(
    description: str, *, inspection_only: bool = False, execution_settings: bool = False
) -> argparse.Namespace:
    """Parse the workbench command line into the namespace consumed by its dispatcher.

    For a full command, read UTF-8 user context from stdin when requested. In
    inspection mode, recognized inspection arguments return before that read.
    """
    parser = argparse.ArgumentParser(description=description)
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_command(name: str, *required: str) -> argparse.ArgumentParser:
        command_parser = subparsers.add_parser(name)
        for flag in required:
            command_parser.add_argument(flag, required=True)
        return command_parser

    resolve_scan_root = subparsers.add_parser("resolve-scan-root")
    resolve_scan_root.add_argument("--scan-root")

    create_workspace = add_command("create-workspace", "--workspace-id")
    create_workspace.add_argument("--thread-id")
    create_workspace.add_argument("--target-path")
    create_workspace.add_argument("--target-title")
    create_workspace.add_argument("--target-summary")
    add_user_context(create_workspace)
    create_workspace.add_argument("--scope")
    create_workspace.add_argument("--mode", choices=MODES, default="standard")

    get_workspace = add_command("get-workspace", "--workspace-id")
    get_workspace.add_argument("--thread-id")

    add_command("inspect-target", "--target-path")

    inspect_setup = add_command("inspect-setup", "--target-path", "--scope")
    inspect_setup.add_argument("--mode", choices=MODES, required=True)
    inspect_setup.add_argument("--deep-scan-project-json")
    inspect_setup.add_argument("--validation-project-json")

    save_workspace = add_command("save-workspace", "--workspace-id", "--target-path", "--scope")
    save_workspace.add_argument("--mode", choices=MODES, required=True)
    save_workspace.add_argument("--deep-scan-project-json")
    save_workspace.add_argument("--validation-project-json")
    save_workspace.add_argument("--target-summary")
    add_user_context(save_workspace)

    start_scan = add_command("start-scan", "--workspace-id")
    start_scan.add_argument("--workspace-version")

    start_prompt_only_scan = add_command(
        "start-prompt-only-scan", "--thread-id", "--target-path", "--scope"
    )
    start_prompt_only_scan.add_argument("--mode", choices=("diff", "standard"), required=True)
    start_prompt_only_scan.add_argument("--target-summary")
    add_user_context(start_prompt_only_scan)
    # Place shared options after each command's preceding arguments to preserve help order.
    for diff_parser in (create_workspace, inspect_setup, save_workspace, start_prompt_only_scan):
        diff_parser.add_argument("--diff-target-kind", choices=DIFF_TARGET_KINDS)
        diff_parser.add_argument("--diff-base-revision")
        diff_parser.add_argument("--diff-head-revision")
        diff_parser.add_argument("--diff-content-digest")

    if inspection_only:
        # Unknown arguments use the full parser below for its normal usage diagnostic.
        args, unknown = parser.parse_known_args()
        if not unknown:
            return args

    start_headless_standard_scan = add_command(
        "start-headless-standard-scan", "--thread-id", "--target-path", "--scope"
    )
    start_headless_standard_scan.add_argument("--target-summary")
    for prompt_parser in (start_prompt_only_scan, start_headless_standard_scan):
        prompt_parser.add_argument("--join-only", action="store_true")
        prompt_parser.add_argument("--validation-project-json")
    add_user_context(start_headless_standard_scan)
    for scan_parser in (start_scan, start_prompt_only_scan, start_headless_standard_scan):
        scan_parser.add_argument("--scan-root")
        scan_parser.add_argument("--model")
        scan_parser.add_argument("--reasoning-effort")
    start_headless_standard_scan.set_defaults(
        mode="standard",
        diff_target_kind=None,
        diff_base_revision=None,
        diff_head_revision=None,
        diff_content_digest=None,
    )

    begin_deep_scan = add_command("begin-deep-scan", "--thread-id")
    begin_deep_scan.add_argument("--model-thread-id")
    begin_target = begin_deep_scan.add_mutually_exclusive_group(required=True)
    begin_target.add_argument("--scan-id")
    begin_target.add_argument("--target-path")
    begin_deep_scan.add_argument("--scope", default=".")
    add_user_context(begin_deep_scan)
    begin_deep_scan.add_argument("--scan-root")
    begin_deep_scan.add_argument("--claim-token")
    begin_deep_scan.add_argument("--model")
    begin_deep_scan.add_argument("--reasoning-effort")
    begin_deep_scan.add_argument("--service-tier")
    begin_deep_scan.add_argument("--available-parallelism", type=positive_int)
    begin_deep_scan.add_argument("--deep-scan-project-json")
    begin_deep_scan.add_argument("--project-config-path")
    for launcher in (start_scan, begin_deep_scan):
        launcher.add_argument("--confirmed-concurrent-scan-id", action="append", default=[])
    begin_deep_scan.add_argument("--join-only", action="store_true")
    begin_deep_scan.add_argument("--workflow-version", default=DEEP_SCAN_WORKFLOW_VERSION)

    add_command("get-deep-scan", "--scan-id", "--thread-id")

    add_command("acknowledge-deep-scan-result", "--scan-id")

    claim_coordinator = add_command("claim-deep-scan-coordinator", "--scan-id", "--thread-id")
    claim_coordinator.add_argument("--claim-token")
    claim_coordinator.add_argument("--coordinator-generation", type=positive_int)

    upsert_deep_worker = add_command("upsert-deep-scan-worker", "--scan-id", "--worker-id")
    upsert_deep_worker.add_argument(
        "--kind", choices=("setup", "discovery", "dedup"), required=True
    )
    upsert_deep_worker.add_argument(
        "--status", choices=("queued", "running", "succeeded", "failed", "canceled"), required=True
    )
    upsert_deep_worker.add_argument("--prompt-path", required=True)
    upsert_deep_worker.add_argument("--artifact-dir", required=True)
    upsert_deep_worker.add_argument("--result-manifest-path")
    upsert_deep_worker.add_argument("--attempt", type=non_negative_int)
    upsert_deep_worker.add_argument("--sdk-thread-id")
    upsert_deep_worker.add_argument("--error-message")
    upsert_deep_worker.add_argument("--terminal-failure", action="store_true")
    upsert_deep_worker.add_argument(
        "--replaceable-failure-kind",
        choices=("policy_refusal", "transient_error", "invalid_discovery_artifacts"),
    )
    upsert_deep_worker.add_argument("--coordinator-generation", type=positive_int)

    iteration = add_command(
        "record-deep-scan-iteration", "--scan-id", "--worker-id", "--result-manifest-path"
    )
    iteration.add_argument("--input-worker-id", action="append", required=True)
    iteration.add_argument("--no-new-streak", type=non_negative_int, required=True)
    iteration.add_argument("--consecutive-errors", type=non_negative_int, required=True)
    iteration.add_argument("--coordinator-generation", type=positive_int)

    finish_deep_scan = add_command("finish-deep-scan", "--scan-id")
    finish_deep_scan.add_argument(
        "--terminal-reason", choices=("saturated", "capped"), required=True
    )
    finish_deep_scan.add_argument("--manifest-path", required=True)
    finish_deep_scan.add_argument("--staged-manifest-path")
    finish_deep_scan.add_argument("--omitted-worker-id", action="append", default=[])
    finish_deep_scan.add_argument("--coordinator-generation", type=positive_int)

    fail_deep_scan = add_command("fail-deep-scan", "--scan-id", "--message")
    fail_deep_scan.add_argument("--manifest-path")
    fail_deep_scan.add_argument("--staged-manifest-path")
    fail_deep_scan.add_argument(
        "--deep-status", choices=("failed", "interrupted"), default="failed"
    )
    fail_deep_scan.add_argument("--coordinator-generation", type=positive_int)

    publication_failure = add_command(
        "record-deep-scan-publication-failure", "--scan-id", "--message"
    )
    publication_failure.add_argument("--coordinator-generation", type=positive_int)

    get_scan = add_command("get-scan", "--scan-id")
    get_scan.add_argument("--model-thread-id")
    get_scan.add_argument("--context-claim-token")
    get_scan.add_argument("--request-id")
    get_scan.add_argument("--action-token")
    detail = get_scan.add_mutually_exclusive_group()
    detail.add_argument("--occurrence-id")
    detail.add_argument("--progress-only", action="store_true")
    get_scan.add_argument("--check-target", action="store_true")
    get_scan.add_argument("--include-coverage-details", action="store_true")

    add_command("rename-scan", "--scan-id", "--name")

    read_scan_usage = add_command("read-scan-usage", "--scan-id", "--thread-id")
    read_scan_usage.add_argument("--validation-thread-id")

    add_command("get-scan-feedback", "--scan-id")

    update_scan_context = add_command("update-scan-context", "--scan-id")
    add_user_context(update_scan_context)
    update_scan_context.add_argument("--max-time-minutes", type=float)
    update_scan_context_owner = update_scan_context.add_mutually_exclusive_group(required=True)
    update_scan_context_owner.add_argument("--workspace-id")
    update_scan_context_owner.add_argument("--thread-id")
    update_scan_context.add_argument("--claim-token")

    list_scans = subparsers.add_parser("list-scans")
    list_scans.add_argument("--query")
    list_scans.add_argument(
        "--sort", choices=("started_desc", "started_asc", "name_desc", "name_asc")
    )
    list_scans.add_argument("--scan-id")
    list_scans.add_argument("--target-id")
    list_scans.add_argument("--status", choices=("running", "complete", "failed", "canceled"))
    list_scans.add_argument("--mode", choices=MODES)
    list_scans.add_argument("--repository")
    list_scans.add_argument(
        "--prefer-worktree", action="store_true", help="List scans from this checkout first."
    )
    list_scans.add_argument("--scan-root")
    list_scans.add_argument("--offset", type=non_negative_int, default=0)
    list_scans.add_argument("--limit", type=positive_int)

    list_unmatched_scan_pairs = add_command("list-unmatched-scan-pairs", "--repository")
    list_unmatched_scan_pairs.add_argument("--after-scan-id")
    list_unmatched_scan_pairs.add_argument("--force", action="store_true")

    register_cli_scan = add_command("register-cli-scan", "--scan-dir", "--repository")
    recipe = register_cli_scan.add_mutually_exclusive_group(required=True)
    recipe.add_argument("--recipe-json")
    recipe.add_argument("--recipe-json-stdin", action="store_true")
    recipe.add_argument("--registration-json-stdin", action="store_true")
    register_cli_scan.add_argument("--parent-scan-id")
    register_cli_scan.add_argument(
        "--archive-existing",
        action="store_true",
        help="Archive output in the registration transaction. Supports cancellable archival preparation.",
    )
    register_cli_scan.add_argument("--archived-scan-dir")

    restore_cli_scan_archive = subparsers.add_parser("restore-cli-scan-archive")
    restore_cli_scan_archive.add_argument("--scan-dir", required=True)
    restore_cli_scan_archive.add_argument("--archived-scan-dir", required=True)
    previous_scan = restore_cli_scan_archive.add_mutually_exclusive_group(required=True)
    previous_scan.add_argument("--previous-scan-id")
    previous_scan.add_argument("--previous-scan-absent", action="store_true")

    set_scan_thread = subparsers.add_parser("set-scan-thread")
    set_scan_thread.add_argument("--scan-id", required=True)
    set_scan_thread.add_argument("--thread-id", required=True)
    set_scan_thread.add_argument("--time-budget-started-at")

    set_scan_cost_limit = add_command("set-scan-cost-limit", "--scan-id")
    set_scan_cost_limit.add_argument("--max-cost-usd", required=True, type=float)

    add_command("get-scan-recipe", "--scan-id")

    get_cli_scan_resume = add_command("get-cli-scan-resume", "--scan-id")
    get_cli_scan_resume.add_argument("--allow-unavailable", action="store_true")

    compare_scans = add_command("compare-scans", "--before-scan-id", "--after-scan-id")
    compare_scans.add_argument(
        "--include-matching-inputs", nargs="?", const="always", choices=("always", "if-missing")
    )
    compare_scans.add_argument("--require-matches", action="store_true")

    save_scan_comparison = subparsers.add_parser(
        "save-scan-comparison",
        description="Comparison payload supports related findings.",
    )
    save_scan_comparison.add_argument("--before-scan-id", required=True)
    save_scan_comparison.add_argument("--after-scan-id", required=True)
    guard = save_scan_comparison.add_mutually_exclusive_group()
    guard.add_argument("--save-if-missing", action="store_true")
    guard.add_argument("--expected-reverse-hash")
    matches = save_scan_comparison.add_mutually_exclusive_group(required=True)
    matches.add_argument("--matches-json")
    matches.add_argument("--matches-json-stdin", action="store_true")

    list_global_findings = subparsers.add_parser("list-global-findings")
    list_global_findings.add_argument("--query")
    list_global_findings.add_argument("--severity", choices=FINDING_SEVERITIES)
    list_global_findings.add_argument("--status", choices=FINDING_STATUSES)
    finding_repository = list_global_findings.add_mutually_exclusive_group()
    finding_repository.add_argument("--target-id")
    finding_repository.add_argument("--repository")
    list_global_findings.add_argument("--offset", type=non_negative_int, default=0)
    list_global_findings.add_argument("--limit", type=positive_int, default=FINDINGS_PAGE_MAX)
    list_repositories = subparsers.add_parser("list-repositories")
    list_repositories.add_argument("--query")
    list_repositories.add_argument(
        "--sort", choices=("updated_desc", "updated_asc", "name_desc", "name_asc")
    )
    list_repositories.add_argument("--target-id")
    list_repositories.add_argument("--status", choices=("scanned", "not_scanned", "open_findings"))
    list_repositories.add_argument("--offset", type=non_negative_int, default=0)
    list_repositories.add_argument("--limit", type=positive_int)

    list_findings = add_command("list-findings", "--scan-id")
    list_findings.add_argument("--query")
    list_findings.add_argument("--occurrence-hash")
    list_findings.add_argument("--sort", choices=("severity_asc", "severity_desc"))
    list_findings.add_argument("--severity", choices=FINDING_SEVERITIES)
    list_findings.add_argument("--status", choices=FINDING_STATUSES)
    list_findings.add_argument("--offset", type=non_negative_int, default=0)
    list_findings.add_argument("--limit", type=positive_int, default=FINDINGS_PAGE_MAX)

    update_progress = add_command("update-progress", "--scan-id")
    update_progress.add_argument("--model-update", action="store_true")
    update_progress.add_argument(
        "--refresh-scope-file-count", action="store_true", help=argparse.SUPPRESS
    )
    update_progress.add_argument("--model-thread-id")
    update_progress.add_argument("--phase", choices=PHASES)
    update_progress.add_argument("--phase-items-total", type=non_negative_int)
    update_progress.add_argument("--phase-items-completed", type=non_negative_int)
    update_progress.add_argument("--phase-progress-unit", choices=PHASE_PROGRESS_UNITS)
    update_progress.add_argument("--review-items-total", type=non_negative_int)
    update_progress.add_argument("--review-items-completed", type=non_negative_int)
    update_progress.add_argument("--reportable-findings-count", type=non_negative_int)
    update_progress.add_argument("--deep-review-pass", type=positive_int)
    update_progress.add_argument("--claim-token")
    update_progress.add_argument("--coordinator-generation", type=positive_int)
    update_progress.add_argument("--model")
    update_progress.add_argument("--reasoning-effort")

    prepare_scan_completion = add_command("prepare-scan-completion", "--scan-id")
    prepare_scan_completion.add_argument("--claim-token")

    complete_scan = add_command("complete-scan", "--scan-id")
    complete_scan.add_argument("--model-thread-id")
    complete_scan.add_argument("--claim-token")
    complete_scan.add_argument("--cost-json")
    complete_scan.add_argument("--thread-id")
    complete_scan.add_argument("--turn-id")

    finalize_scan_usage = add_command(
        "finalize-scan-usage", "--scan-id", "--thread-id", "--turn-id"
    )
    finalize_scan_usage.add_argument(
        "--turn-status", choices=("completed", "interrupted", "failed"), default="completed"
    )

    complete_budget_exhausted_scan = add_command(
        "complete-budget-exhausted-scan", "--scan-id", "--cost-json"
    )
    complete_budget_exhausted_scan.add_argument("--message")

    cancel_scan = add_command("cancel-scan", "--scan-id")
    cancel_scan.add_argument("--thread-id")
    cancel_scan.add_argument("--cost-json")

    fail_scan = add_command("fail-scan", "--scan-id", "--message")
    fail_scan.add_argument("--model-thread-id")
    fail_scan.add_argument("--claim-token")
    fail_scan.add_argument("--cost-json")

    preserve_scan = add_command("preserve-scan-results", "--scan-id")
    preserve_scan.add_argument("--thread-id")
    preserve_scan.add_argument("--claim-token")
    preserve_scan.add_argument("--coordinator-generation", type=positive_int)

    recovery_help = "Validate and republish retained checkpoints for a failed, non-canceled scan."
    recover_scan = subparsers.add_parser(
        "recover-scan-results", help=recovery_help, description=recovery_help
    )
    recover_scan.add_argument("--scan-id", required=True, help="ID of the stopped scan to recover.")

    add_command("prepare-scan-draft", "--scan-id", "--model-thread-id")

    write_scan_draft = add_command("write-scan-draft", "--scan-id", "--draft-path")
    write_scan_draft.add_argument("--model-thread-id")
    write_scan_draft.add_argument("--checkpoint-path")
    write_scan_draft.add_argument("--expected-draft-digest")
    write_scan_draft.add_argument("--claim-token")

    save_scan_artifact = add_command("save-scan-artifact", "--scan-id", "--artifact-path")
    save_scan_artifact.add_argument("--model-thread-id")
    save_scan_artifact.add_argument("--claim-token")

    for command in ("save-artifact", "read-artifact"):
        add_command(command, "--artifact-root", "--artifact-path")

    mark_handoff_delivered = add_command("mark-handoff-delivered", "--scan-id", "--claim-token")
    mark_handoff_delivered.add_argument("--thread-id")
    mark_handoff_delivered.add_argument("--return-context", action="store_true")
    mark_handoff_delivered.add_argument("--occurrence-id")

    claim_handoff_delivery = add_command("claim-handoff-delivery", "--scan-id", "--claim-token")
    claim_handoff_delivery.add_argument("--take-over-stale", action="store_true")

    add_command("release-handoff-delivery", "--scan-id", "--claim-token")

    add_command("attach-scan-continuation-thread", "--scan-id", "--claim-token", "--thread-id")

    set_finding_triage = add_command("set-finding-triage", "--occurrence-id")
    set_finding_triage.add_argument("--status", choices=FINDING_STATUSES, required=True)
    set_finding_triage.add_argument("--close-reason", choices=FINDING_CLOSE_REASONS)
    set_finding_triage.add_argument("--note")

    add_command("request-finding-remediation", "--occurrence-id", "--request-id", "--action-token")

    request_finding_remediation_action = add_command(
        "request-finding-remediation-action", "--occurrence-id", "--request-id"
    )
    request_finding_remediation_action.add_argument(
        "--expected-version", type=positive_int, required=True
    )
    request_finding_remediation_action.add_argument(
        "--action", choices=("apply", "verify"), required=True
    )
    request_finding_remediation_action.add_argument("--action-token", required=True)

    for command in (
        "claim-finding-remediation-resend",
        "mark-finding-remediation-delivered",
        "release-finding-remediation-claim",
        "cancel-finding-remediation-request",
    ):
        add_command(command, "--occurrence-id", "--request-id", "--action-token")

    set_finding_remediation = add_command(
        "set-finding-remediation", "--occurrence-id", "--request-id", "--action-token"
    )
    set_finding_remediation.add_argument("--expected-version", type=positive_int, required=True)
    set_finding_remediation.add_argument(
        "--state", choices=REMEDIATION_UPDATE_STATES, required=True
    )
    set_finding_remediation.add_argument("--assigned-finding", action="store_true")
    set_finding_remediation.add_argument("--summary")
    set_finding_remediation.add_argument("--patch-stdin", action="store_true")
    set_finding_remediation.add_argument("--patch-path")
    set_finding_remediation.add_argument("--patch-digest")
    set_finding_remediation.add_argument("--base-revision")
    set_finding_remediation.add_argument("--verification-summary")

    export_findings = add_command("export-findings", "--scan-id")
    export_findings.add_argument(
        "--artifact", choices=("findings", "threat-model"), default="findings"
    )
    export_findings.add_argument("--format", choices=(*EXPORT_FORMATS, "md"))
    export_findings.add_argument("--validate-only", action="store_true")

    subparsers.add_parser("finding-issues")

    subparsers.add_parser("database-info")
    subparsers.add_parser("finding-workflow")
    args = parser.parse_args()
    if execution_settings:
        args.require_execution_settings = True
        if args.command == "begin-deep-scan":
            # Private MCP creation input shares stdin with the user's unchanged context.
            payload = json.load(sys.stdin)
            args.execution_settings = payload["executionSettings"]
            args.user_context = payload.get("userContext")
            args.user_context_stdin = False
    if getattr(args, "user_context_stdin", False):
        args.user_context = sys.stdin.buffer.read().decode("utf-8")
        args.user_context_stdin = False
    return args


if __name__ == "__main__":
    parse_args(__doc__)
