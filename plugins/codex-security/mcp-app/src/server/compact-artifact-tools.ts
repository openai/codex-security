import { readingAnnotations, writingAnnotations } from "./tool-annotations.js";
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

const draftTool = {
  name: "record_codex_security_scan_draft",
  title: "Record Codex Security Scan Draft",
  inputSchema: scanDraftInputSchema,
  annotations: writingAnnotations,
};

const semanticFindingGuidance =
  " Findings require severity:{level}, confidence:{level,rationale}, taxonomy:{category,cwe:[]}, locations:[{path,startLine,endLine?}], and provenance:{source}, alongside ruleId,title,summary,remediation. Use repository-relative paths. Each codeEvidence entry needs id,label,path,startLine,code,explanation. Omit host-owned findingId,occurrenceId,fingerprints and scope.includePaths/excludePaths.";

const reviewStateGuidance =
  " reviewState shape: {surfaces:[{label,disposition}],explicitExclusions:[{pattern,reason}],deferred:[{id?,reason}]}. Surface dispositions: reported,no_issue_found,rejected,not_applicable,needs_follow_up. Arrays may be empty. Standard parent drafts can also list fully reviewed paths in reviewState.reviewedFiles. Exclusions and unresolved review questions do not prevent a terminal result. Omit host-owned reviewState documentType,schemaVersion,scanId,mode,inventoryStrategy,includePaths,excludePaths,receiptRefs. Reuse saved IDs. assignedSurfaces and assignedDeferred return {index,id} only when the host assigns an ID, using the zero-based index in the submitted array. retainedSurfaces returns omitted needs_follow_up surfaces and retainedDeferred returns omitted deferred tasks, both with saved IDs and evidence. Omit resolvedDeferred from complete:false checkpoints; on a terminal draft use it only for finished generic tasks, and resolve candidates with a finding carrying the saved candidate ID in provenance.candidateId or a rejected/not_applicable surface carrying candidateId.";

export function registerCompactArtifactTools(
  server: McpServer,
  options: CompactArtifactToolOptions,
): void {
  // Infer Input from the registered schema, even when an operation consumes only a subset.
  function phaseHandler<
    Input extends { scanId: string; handoffClaimToken?: string },
  >(
    operation: (
      context: ParentArtifactContext,
      input: NoInfer<Input>,
    ) => Promise<object>,
    requiredMode?: "diff",
  ): CompactToolRegistration<Input>["handler"] {
    return async (input, extra) => {
      const context = await scanContext(input, options, "write", extra);
      if (context.mode !== "deep" && context.mode !== "diff") {
        throw new Error(
          "This operation is only available for Deep or diff scans.",
        );
      }
      if (requiredMode && context.mode !== requiredMode) {
        throw new Error("This operation is only available for diff scans.");
      }
      return operation(context, input);
    };
  }

  registerCompactTool(server, {
    name: "prepare_codex_security_review_items",
    title: "Prepare Codex Security Review Items",
    description: "Generate the changed-file inventory for a diff scan.",
    inputSchema: prepareReviewItemsInputSchema,
    annotations: writingAnnotations,
    handler: phaseHandler(prepareCodexSecurityReviewItems, "diff"),
  });

  registerCompactTool(server, {
    name: "list_codex_security_review_items",
    title: "List Codex Security Review Items",
    description: "Read one page of the diff or Deep scan discovery inventory.",
    inputSchema: reviewItemsReaderInputSchema,
    annotations: readingAnnotations,
    handler: phaseHandler(listCodexSecurityReviewItems),
  });

  registerCompactTool(server, {
    name: "record_codex_security_discovery_candidates",
    title: "Record Codex Security Discovery Candidates",
    description: "Normalize and replace the selected diff scan's candidates.",
    inputSchema: workbenchDiscoveryCandidatesInputSchema,
    annotations: writingAnnotations,
    handler: phaseHandler(
      (context, input) =>
        recordCodexSecurityDiscoveryCandidates(input, context),
      "diff",
    ),
  });

  registerCompactTool(server, {
    name: "list_codex_security_candidates",
    title: "List Codex Security Candidates",
    description: "Read one page of diff or Deep scan discovery candidates.",
    inputSchema: workbenchListCodexSecurityCandidatesInputSchema,
    annotations: readingAnnotations,
    handler: phaseHandler((context, input) =>
      listCodexSecurityCandidates(input, context),
    ),
  });

  registerCompactTool(server, {
    name: "record_codex_security_candidate_validations",
    title: "Record Codex Security Candidate Validations",
    description: "Record the diff or Deep scan candidate validation results.",
    inputSchema: candidateValidationsInputSchema,
    annotations: writingAnnotations,
    handler: phaseHandler(recordCodexSecurityCandidateValidations),
  });

  registerCompactTool(server, {
    name: "record_candidate_attack_paths",
    title: "Record Codex Security Candidate Attack Paths",
    description: "Record the diff or Deep scan candidate attack-path results.",
    inputSchema: candidateAttackPathsInputSchema,
    annotations: writingAnnotations,
    handler: phaseHandler(recordCodexSecurityCandidateAttackPaths),
  });

  /** Register draft construction and read-only completed scan retrieval. */
  registerCompactTool(server, {
    ...draftTool,
    description:
      "Save the canonical threat model, findings and reviewState as an unsealed draft. Use complete:false as soon as a model is available, even with empty findings, then for progress checkpoints; use complete:true for the final result. The host derives threatmodel.md. Keep unvalidated candidates in reviewState.deferred. On terminal Standard or diff drafts, close generic review tasks with reviewState.resolvedDeferred:[{id,reason}]." +
      semanticFindingGuidance +
      reviewStateGuidance,
    handler: async (input, extra) => {
      const saved = await recordCodexSecurityScanDraftViaWorkbench(
        await scanContext(input, options, "draft", extra),
        input,
        options.runWorkbench,
        extra.signal,
      );
      return scanDraftToolResponse(saved, input);
    },
  });

  registerCompactTool(server, {
    name: "get_codex_security_completed_scan",
    title: "Get Completed Codex Security Scan",
    description:
      "Read the selected scan's sealed canonical documents and saved supplemental validation.",
    inputSchema: completedScanInputSchema,
    annotations: readingAnnotations,
    handler: async (input, extra) => {
      const context = await scanContext(input, options, "read", extra);
      const completed = await getCodexSecurityCompletedScan(context, input);
      const validation = await readCompletedValidation({
        scanId: input.scanId,
        scanDir: context.root,
        targetPath: context.repoRoot,
      });
      return validation ? { ...completed, validation } : completed;
    },
  });
  registerCompactTool(server, {
    name: "save_codex_security_artifact",
    title: "Save Codex Security Artifact",
    description:
      "Save a supplemental document or evidence file with temporary or persistent storage. Use scanId for a running scan, or targetPath for standalone documents and shared threat models. Omit path/content/sourcePath to prepare and return the selected directory. Otherwise provide a portable relative path under artifacts/, findings/ or hardening/ (or threatmodel.md for a standalone model) and either exact text content or a sourcePath inside the returned temporary directory. Scan threatmodel.md is host-generated from semantic drafts; canonical scan files and recovery checkpoints use the existing typed scan tools. Does not edit completed scans or source/configuration files.",
    inputSchema: saveArtifactInputSchema,
    annotations: writingAnnotations,
    handler: async (input, extra) =>
      saveCodexSecurityArtifact(
        await supplementalContext(input, options, true, extra),
        input,
        options.runWorkbench,
      ),
  });
  registerCompactTool(server, {
    name: "read_codex_security_artifact",
    title: "Read Codex Security Artifact",
    description:
      "Read a saved supplemental artifact from temporary or persistent storage, including after an MCP restart. Use the same scanId or standalone targetPath, storage and relative path used to save it. A scan's host-generated model is threatmodel.md; standalone legacy threat_model.md remains readable.",
    inputSchema: readArtifactInputSchema,
    annotations: readingAnnotations,
    handler: async (input, extra) =>
      readCodexSecurityArtifact(
        await supplementalContext(input, options, false, extra),
        input,
        options.runWorkbench,
      ),
  });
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
  const board = context.discoveryBoard;
  if (board) {
    registerCompactTool(server, {
      name: "post_deep_scan_peer_note",
      title: "Post Deep Scan Peer Note",
      description:
        "Share a lead or ask another discovery worker to check specific evidence. Pass its threadId to reply with your independent check. The host identifies the author.",
      inputSchema: postPeerNoteInput,
      annotations: writingAnnotations,
      handler: (input) => postPeerNote(board, context.scanId, input),
    });
    registerCompactTool(server, {
      name: "read_deep_scan_peer_notes",
      title: "Read Deep Scan Peer Notes",
      description:
        "List this scan’s shared leads and questions, or pass a threadId to read that lead and its replies.",
      inputSchema: readPeerNotesInput,
      annotations: readingAnnotations,
      handler: (input) => readPeerNotes(board, input),
    });
  }
  registerCompactTool(server, {
    ...draftTool,
    description:
      "Save this Standard worker's semantic findings and reviewState. Use complete:false for progress checkpoints or when source access or execution blocks the audit; record blockers and unvalidated candidates in reviewState.deferred. Use complete:true only after the source review finishes, including a review with no findings. On terminal drafts, close generic review tasks with reviewState.resolvedDeferred:[{id,reason}]." +
      semanticFindingGuidance +
      reviewStateGuidance,
    handler: async (input) =>
      scanDraftToolResponse(
        await recordCodexSecurityWorkerScanDraft(context, input),
        input,
      ),
  });
}

interface CompactToolRegistration<Input> {
  name: string;
  title: string;
  description: string;
  inputSchema: ZodType<Input>;
  annotations: typeof readingAnnotations;
  handler: (value: Input, extra: ToolExtra) => Promise<object>;
}

function registerCompactTool<Input>(
  server: McpServer,
  { name, handler, ...config }: CompactToolRegistration<Input>,
): void {
  server.registerTool(
    name,
    { ...config, _meta: { ui: { visibility: ["model"] } } },
    async (input, extra) => {
      const value = await handler(input, extra);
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
    },
  );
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
