import { toolsFor, type ToolRegistry } from "./tool-annotations.js";
import { AsyncLock } from "../async-lock.js";
import {
  withScanCompletionLock,
  withScanDraftLock,
} from "../workbench/completion-lock.js";
import { statePath } from "../workbench/state-path.js";
import { readCompletedValidation } from "../validation-provider.js";
import type {
  McpServer,
  ToolCallback,
} from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ZodType } from "zod/v4";
import type { JsonObject as JsonRecord } from "../types.js";
import {
  createScanArtifactContext,
  type ParentArtifactContext,
  type WorkerArtifactContext,
  type RunArtifactWorkbench,
} from "../artifact-context.js";
import {
  listCodexSecurityReviewItems,
  prepareCodexSecurityReviewItems,
  prepareReviewItemsInputSchema,
  reviewItemsReaderInputSchema,
} from "../artifact-inventory.js";
import {
  listCodexSecurityCandidates,
  recordCodexSecurityDiscoveryCandidates,
  workbenchDiscoveryCandidatesInputSchema,
  workbenchListCodexSecurityCandidatesInputSchema,
} from "../artifact-discovery.js";
import {
  candidateValidationsInputSchema,
  recordCodexSecurityCandidateValidations,
  candidateAttackPathsInputSchema,
  recordCodexSecurityCandidateAttackPaths,
} from "../artifact-candidate-ledger.js";
import {
  postPeerNote,
  postPeerNoteInput,
  readPeerNotes,
  readPeerNotesInput,
} from "../deep-scan/peer-notes.js";
import {
  completedScanInputSchema,
  getCodexSecurityCompletedScan,
  recordCodexSecurityScanDraftViaWorkbench,
  recordCodexSecurityWorkerScanDraft,
  scanDraftInputSchema,
  scanDraftToolResponse,
} from "../artifact-scan-draft.js";
import { InvalidWorkerDraft } from "../deep-scan/worker-writer.js";

import {
  readArtifactInputSchema,
  readCodexSecurityArtifact,
  saveArtifactInputSchema,
  saveCodexSecurityArtifact,
  standaloneArtifactContext,
  type ArtifactLocation,
} from "../artifact-storage.js";

type ToolExtra = Parameters<ToolCallback>[0];

export interface CompactArtifactToolOptions {
  threadIdFromExtra: (extra: ToolExtra) => string | undefined;
  isSubagent: (extra: ToolExtra) => boolean;
  runWorkbench: RunArtifactWorkbench;
  pluginRoot: string;
  resolveScanRoot: () => Promise<string>;
  resolveHandoffClaimToken?: (
    scanId: string,
    extra: ToolExtra,
  ) => string | undefined;
}

const draftTool = [
  "record_codex_security_scan_draft",
  scanDraftInputSchema,
  "Record Codex Security Scan Draft",
] as const;

const semanticFindingGuidance =
  " Findings require severity:{level}, confidence:{level,rationale}, taxonomy:{category,cwe:[]}, locations:[{path,startLine,endLine?}], and provenance:{source}, alongside title,summary,remediation and a lowercase ruleId (e.g. path-traversal). Use attackPath.dataflow:{summary:text}. On input validation errors, resubmit the same draft changing only invalid fields. Use repository-relative paths. Each codeEvidence entry needs id,label,path,startLine,code,explanation. Omit host-owned findingId,occurrenceId,fingerprints and scope.includePaths/excludePaths.";

const reviewStateGuidance =
  " reviewState shape: {surfaces:[{label,disposition}],explicitExclusions:[{pattern,reason}],deferred:[{id?,reason}]}. Surface dispositions: reported,no_issue_found,rejected,not_applicable,needs_follow_up. Arrays may be empty. Standard parent drafts can also list fully reviewed paths in reviewState.reviewedFiles. Exclusions and unresolved review questions do not prevent a terminal result. Omit host-owned reviewState documentType,schemaVersion,scanId,mode,inventoryStrategy,includePaths,excludePaths,receiptRefs. Reuse saved IDs. assignedSurfaces and assignedDeferred return {index,id} only when the host assigns an ID, using the zero-based index in the submitted array. retainedSurfaces returns omitted needs_follow_up surfaces and retainedDeferred returns omitted deferred tasks, both with saved IDs and evidence. Omit resolvedDeferred from complete:false checkpoints; on a terminal draft use it only for finished generic tasks, and resolve candidates with a finding carrying the saved candidate ID in provenance.candidateId or a rejected/not_applicable surface carrying candidateId.";

export function registerCompactArtifactTools(
  tools: ToolRegistry<"model">,
  options: CompactArtifactToolOptions,
): void {
  // Infer Input from the registered schema, even when an operation consumes only a subset.
  function phaseHandler<
    Input extends { scanId: string; handoffClaimToken?: string },
  >(
    operation: (
      context: ParentArtifactContext,
      input: NoInfer<Input>,
      withLedgerLock: <T>(write: () => Promise<T>) => Promise<T>,
    ) => Promise<object>,
    requiredMode?: "diff",
  ): ToolCallback<ZodType<Input>> {
    return compact(async (input, extra) => {
      const context = await scanContext(input, options, "write", extra);
      if (context.mode !== "deep" && context.mode !== "diff") {
        throw new Error(
          "This operation is only available for Deep or diff scans.",
        );
      }
      if (requiredMode && context.mode !== requiredMode) {
        throw new Error("This operation is only available for diff scans.");
      }
      return operation(context, input, (write) =>
        withScanCompletionLock(
          statePath(options.pluginRoot).stateDirectory,
          context.scanId,
          async () => {
            // Recheck the original claim, even if this server has since
            // received a new one while the writer waited.
            const current = await createScanArtifactContext(
              context.scanId,
              options.runWorkbench,
              {
                requireRunning: true,
                modelThreadId: context.modelThreadId,
                handoffClaimToken: context.handoffClaimToken,
              },
            );
            extra.signal.throwIfAborted();
            if (current.root !== context.root)
              throw new Error("Candidate ledger scan directory changed.");
            return write();
          },
          extra.signal,
        ),
      );
    });
  }

  tools.write(
    "prepare_codex_security_review_items",
    prepareReviewItemsInputSchema,
    "Prepare Codex Security Review Items",
    "Generate the changed-file inventory for a diff scan.",
    phaseHandler(prepareCodexSecurityReviewItems, "diff"),
  );

  tools.read(
    "list_codex_security_review_items",
    reviewItemsReaderInputSchema,
    "List Codex Security Review Items",
    "Read one page of the diff or Deep scan discovery inventory.",
    phaseHandler(listCodexSecurityReviewItems),
  );

  tools.write(
    "record_codex_security_discovery_candidates",
    workbenchDiscoveryCandidatesInputSchema,
    "Record Codex Security Discovery Candidates",
    "Normalize and replace the selected diff scan's candidates.",
    phaseHandler(
      (context, input, withLedgerLock) =>
        recordCodexSecurityDiscoveryCandidates(input, context, withLedgerLock),
      "diff",
    ),
  );

  tools.read(
    "list_codex_security_candidates",
    workbenchListCodexSecurityCandidatesInputSchema,
    "List Codex Security Candidates",
    "Read one page of diff or Deep scan discovery candidates.",
    phaseHandler((context, input) =>
      listCodexSecurityCandidates(input, context),
    ),
  );

  tools.write(
    "record_codex_security_candidate_validations",
    candidateValidationsInputSchema,
    "Record Codex Security Candidate Validations",
    "Record the diff or Deep scan candidate validation results.",
    phaseHandler((context, input, withLedgerLock) =>
      withLedgerLock(() =>
        recordCodexSecurityCandidateValidations(context, input),
      ),
    ),
  );

  tools.write(
    "record_candidate_attack_paths",
    candidateAttackPathsInputSchema,
    "Record Codex Security Candidate Attack Paths",
    "Record the diff or Deep scan candidate attack-path results.",
    phaseHandler((context, input, withLedgerLock) =>
      withLedgerLock(() =>
        recordCodexSecurityCandidateAttackPaths(context, input),
      ),
    ),
  );

  // A final save can resolve a task introduced by a still-pending progress
  // call. Order the whole read/merge/write operation, including scan lookup.
  const draftWrites = new AsyncLock<string>();
  tools.write(
    ...draftTool,
    "Save the canonical threat model, findings and reviewState as an unsealed draft. Use complete:false as soon as a model is available, even with empty findings, then for progress checkpoints. Wait for pending saves before submitting complete:true. A Standard receipt's complete flag describes the saved draft after merging. The host derives threatmodel.md. Keep unvalidated candidates in reviewState.deferred. On terminal Standard or diff drafts, close generic review tasks with reviewState.resolvedDeferred:[{id,reason}]." +
      semanticFindingGuidance +
      reviewStateGuidance,
    compact((input, extra) =>
      draftWrites.run(async () => {
        extra.signal.throwIfAborted();
        const context = await scanContext(input, options, "draft", extra);
        const save = () =>
          recordCodexSecurityScanDraftViaWorkbench(
            context,
            input,
            options.runWorkbench,
            extra.signal,
          );
        // Other servers can write this scan too. Serialize Standard drafts
        // before resolving tasks against the previous checkpoint.
        const saved =
          context.mode === "standard"
            ? await withScanDraftLock(
                statePath(options.pluginRoot).stateDirectory,
                context.scanId,
                save,
                extra.signal,
              )
            : await save();
        return scanDraftToolResponse(saved, input);
      }, input.scanId),
    ),
  );

  tools.read(
    "get_codex_security_completed_scan",
    completedScanInputSchema,
    "Get Completed Codex Security Scan",
    "Read the selected scan's sealed canonical documents and saved supplemental validation.",
    compact(async (input, extra) => {
      const context = await scanContext(input, options, "read", extra);
      const completed = await getCodexSecurityCompletedScan(context, input);
      const validation = await readCompletedValidation({
        scanId: input.scanId,
        scanDir: context.root,
        targetPath: context.repoRoot,
        sealManifestDigest: context.sealManifestDigest,
      });
      return validation ? { ...completed, validation } : completed;
    }),
  );
  tools.write(
    "save_codex_security_artifact",
    saveArtifactInputSchema,
    "Save Codex Security Artifact",
    "Save a supplemental document or evidence file with temporary or persistent storage. Use scanId for a running scan, or targetPath for standalone documents and shared threat models. Omit path/content/sourcePath to prepare and return the selected directory. Otherwise provide a portable relative path under artifacts/, findings/ or hardening/ (or threatmodel.md for a standalone model) and either exact text content or a sourcePath inside the returned temporary directory. Scan threatmodel.md is host-generated from semantic drafts; canonical scan files and recovery checkpoints use the existing typed scan tools. Does not edit completed scans or source/configuration files.",
    compact(async (input, extra) =>
      saveCodexSecurityArtifact(
        await supplementalContext(input, options, true, extra),
        input,
        options.runWorkbench,
      ),
    ),
  );
  tools.read(
    "read_codex_security_artifact",
    readArtifactInputSchema,
    "Read Codex Security Artifact",
    "Read a saved supplemental artifact from temporary or persistent storage, including after an MCP restart. Use the same scanId or standalone targetPath, storage and relative path used to save it. A scan's host-generated model is threatmodel.md; standalone legacy threat_model.md remains readable.",
    compact(async (input, extra) =>
      readCodexSecurityArtifact(
        await supplementalContext(input, options, false, extra),
        input,
        options.runWorkbench,
      ),
    ),
  );
}

async function supplementalContext(
  { scanId, targetPath, handoffClaimToken, storage }: ArtifactLocation,
  options: CompactArtifactToolOptions,
  write: boolean,
  extra: ToolExtra,
) {
  if (scanId !== undefined && targetPath === undefined)
    return scanContext(
      { scanId, handoffClaimToken },
      options,
      write ? "write" : "read",
      extra,
    );
  if (scanId !== undefined || targetPath === undefined)
    throw new Error("Provide exactly one scanId or standalone targetPath.");
  if (handoffClaimToken !== undefined)
    throw new Error("A handoff claim requires a scanId.");
  return standaloneArtifactContext(
    targetPath,
    options.runWorkbench,
    write,
    await options.resolveScanRoot(),
    storage,
  );
}

/** Expose only the operations appropriate to the inherited worker phase. */
export function registerCompactWorkerArtifactTools(
  server: McpServer,
  context: WorkerArtifactContext,
): void {
  const tools = toolsFor(server, "model");
  const board = context.discoveryBoard;
  if (board) {
    tools.write(
      "post_deep_scan_peer_note",
      postPeerNoteInput,
      "Post Deep Scan Peer Note",
      "Share a lead or ask another discovery worker to check specific evidence. Pass its threadId to reply with your independent check. The host identifies the author.",
      compact((input) => postPeerNote(board, context.scanId, input)),
    );
    tools.read(
      "read_deep_scan_peer_notes",
      readPeerNotesInput,
      "Read Deep Scan Peer Notes",
      "List this scan’s shared leads and questions, or pass a threadId to read that lead and its replies.",
      compact((input) => readPeerNotes(board, input)),
    );
  }
  tools.write(
    ...draftTool,
    "Save this Standard worker's semantic findings and reviewState. Use complete:false for progress checkpoints or when source access or execution blocks the audit; record blockers and unvalidated candidates in reviewState.deferred. Use complete:true only after the source review finishes, including a review with no findings. On terminal drafts, close generic review tasks with reviewState.resolvedDeferred:[{id,reason}]." +
      semanticFindingGuidance +
      reviewStateGuidance,
    compact(async (input) =>
      scanDraftToolResponse(
        await recordCodexSecurityWorkerScanDraft(context, input),
        input,
      ),
    ),
  );
}

function compact<Input>(
  handler: (input: Input, extra: ToolExtra) => Promise<object>,
): ToolCallback<ZodType<Input>> {
  return async (input, extra) => {
    let value: object;
    try {
      value = await handler(input, extra);
    } catch (error) {
      if (!(error instanceof InvalidWorkerDraft)) throw error;
      return {
        isError: true,
        structuredContent: { code: InvalidWorkerDraft.code },
        content: [{ type: "text" as const, text: error.message }],
      };
    }
    let structured = true;
    const text = JSON.stringify(value, (key, item: unknown) => {
      if (
        !key.isWellFormed() ||
        (typeof item === "string" && !item.isWellFormed())
      )
        structured = false;
      return item;
    });
    // Codex's native JSON decoder rejects lone surrogates; the JSON text retains
    // their exact escaped representation, including raw POSIX filename bytes.
    return {
      content: [{ type: "text" as const, text }],
      ...(structured ? { structuredContent: value as JsonRecord } : {}),
    };
  };
}

async function scanContext(
  input: { scanId: string; handoffClaimToken?: string },
  options: CompactArtifactToolOptions,
  access: "read" | "write" | "draft",
  extra: ToolExtra,
) {
  // A subagent can write an assigned scan, but cannot claim its parent's scan.
  const canBind = access === "draft" && !options.isSubagent(extra);
  return createScanArtifactContext(input.scanId, options.runWorkbench, {
    requireRunning: access !== "read",
    command: canBind ? "prepare-scan-draft" : "get-scan",
    modelThreadId: options.threadIdFromExtra(extra) ?? "",
    handoffClaimToken:
      input.handoffClaimToken ??
      options.resolveHandoffClaimToken?.(input.scanId, extra),
    pluginRoot: options.pluginRoot,
  });
}
