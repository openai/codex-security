export interface FunctionSpan {
  id: string; // UTF-8 byte interval within the Git blob, end exclusive.
  name: string;
  start: number; // Inclusive line numbers, starting at one.
  end: number;
}

export interface Entry {
  key: string; // Base64url of the Git path bytes, including for non-UTF-8 names.
  path: string;
  mode: string;
  oid: string;
  size: number;
  lines: number;
  unsupported?: string;
  functions: FunctionSpan[];
  unknownFunctions?: string;
}

export interface Plan {
  version: 1;
  evidencePolicy: "source-delivery-v1";
  assumptionPolicy?: "challenge-v1"; // Absent on boards planned before assumption review.
  repo: string;
  commit: string;
  tree: string;
  scope: string[];
  userContext?: string;
  digest: string; // Binds all plan fields and the ordered entries, including parser results.
  fileCount: number;
}

export interface Inventory {
  readonly plan: Plan;
  readonly files: readonly Entry[];
  readonly hasCitableSource: boolean;
  readonly workingDirectory: string;
  reauthorize(
    check: (path: string) => void,
    signal?: AbortSignal,
  ): Promise<boolean>;
  dispose(): Promise<void>;
}

export interface FileCoverage {
  key: string;
  path: string;
  oid: string;
  ticketId?: string;
  status: "reviewed" | "pending" | "unsupported" | "deferred" | "invalid";
  reason?: string;
  lines: number;
  functions: number;
  unknownFunctions?: string;
}

export interface Candidate {
  id: string;
  challengeId?: string;
  challengeTicketId?: string;
  path: string;
  start: number;
  end: number;
  title: string;
  hypothesis: string;
  ticketId?: string;
  status: "unvalidated" | "dismissed" | "deferred" | "validated" | "reportable";
  validation?: string;
  attackPath?: string;
  severity?: "low" | "medium" | "high" | "critical";
}

interface SourceCitation {
  path: string;
  start: number;
  end: number;
  quote: string;
}

export interface Challenge extends SourceCitation {
  id: string;
  sourceTicketId: string;
  ticketId?: string;
  condition: string;
  consequence: string;
  question: string;
  status:
    | "pending"
    | "held"
    | "deferred"
    | "invalid"
    | "supported"
    | "counterexample";
  reason?: string;
  evidence?: SourceCitation[];
  candidateId?: string;
  candidateTicketId?: string;
}

// A counterexample answers the question. It opens a separate candidate that
// needs validation before the scan can finish.
export const challengeResolved = (c: Challenge) =>
  c.status === "supported" || c.status === "counterexample";

export interface Coverage {
  cursor: number;
  boardId: string;
  plan: Plan;
  threatModel?: string;
  threatModelGap?: {
    ticketId: string;
    status: "pending" | "held";
    reason: string;
  };
  complete: boolean; // Full source coverage with all required challenges and candidates resolved.
  fileReviewComplete: boolean;
  functionReviewComplete: boolean;
  workflowComplete: boolean;
  totals: {
    files: number;
    reviewed: number;
    pending: number;
    unsupported: number;
    deferred: number;
    invalid: number;
    functions: number;
    reviewedFunctions: number;
    filesWithUnknownFunctions: number;
    lines: number;
    reviewedLines: number;
  };
  issues: string[];
  files: FileCoverage[];
  candidates: Candidate[];
  challenges: Challenge[];
}
