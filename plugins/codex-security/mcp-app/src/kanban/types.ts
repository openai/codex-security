import { randomBytes } from "node:crypto";

export function newId(): string {
  return randomBytes(16).toString("hex");
}

export interface Stage {
  name: string;
  prompt?: string;
  verifier?: string;
  final?: boolean;
  confidential?: boolean;
}

export interface Board {
  id?: string;
  revision?: number;
  name: string;
  prompt?: string;
  stages: Stage[];
}

export interface File {
  name: string;
  digest: string;
}

export interface Link {
  source: string;
  kind: string;
  target: string;
  revision?: number;
}

export interface Proposal {
  ref?: string;
  title: string;
  assignment: string;
  stage: string;
  files?: File[];
  dependencies?: string[];
}

export interface Report {
  revision: number;
  text: string;
  files?: File[];
}

export interface Ticket extends Proposal {
  confidential?: boolean;
  id: string;
  board_id: string;
  revision: number;
  closed: boolean;
  hold?: string;
  failures?: number;
  parent?: string;
  status: string;
  worker?: string;
  started?: string;
  claim_id?: string;
  reports?: Report[];
}

export interface Activity {
  id?: string;
  claim_id?: string;
  kind: string;
  text: string;
  at: string;
}

export interface Detail {
  ticket: Ticket;
  hold_diagnostic?: { message: string; remediation: string };
  children?: string[];
  dependents?: string[];
  links?: Link[];
  peers?: Record<string, TicketLabel>;
  focus_briefing?: string;
  more_relations?: boolean;
  activity?: Activity[];
}

export interface TicketLabel {
  title: string;
  stage: string;
  briefing?: string;
}

export interface Claim {
  isolated?: boolean;
  id: string;
  board: Board;
  ticket: Ticket;
  inputs?: Ticket[];
  deadline: string;
}

export interface RunProgress {
  phase: string;
  event?: string;
  idle_ms: number;
}

export interface ActiveRun {
  ticket_id: string;
  title: string;
  stage: string;
  worker: string;
  checked_in: string;
  progress?: RunProgress;
}

export interface FinishResult {
  ticket: Ticket;
  created: Record<string, string>;
}

export interface Change {
  cursor: number;
  at: string;
  kind: string;
  ticket_id?: string;
  revision?: number;
  created?: Record<string, string>;
}

export interface Changes {
  items: Change[];
  upper: number;
  next: number;
}

export interface Request {
  employee_id?: string;
  role?: string;
  grant_id?: string;
  isolated?: boolean;
  board_id?: string;
  template?: string;
  name?: string;
  ticket_id?: string;
  expected?: number;
  request_id?: string;
  board?: Board;
  ticket?: Proposal;
  tickets?: Proposal[];
  claim_id?: string;
  worker?: string;
  kind?: string;
  text?: string;
  stage?: string;
  files?: File[];
  dependencies?: string[];
  prepared?: Proposal[];
  links?: Link[];
  search?: string;
  board_order?: boolean;
  limit?: number;
  offset?: number;
  revision?: number;
  from?: string;
  to?: string;
  cursor?: number;
  upper?: number;
  detail_part?: string;
  activity_id?: string;
  progress?: RunProgress;
}

export interface ErrorResponse {
  claim_state?: string;
  status: number;
  message: string;
  revision?: number;
}

export interface Principal {
  employee_id?: string;
  grant_id?: string;
}

export interface Member {
  employee_id: string;
  role: string;
}

export interface WorkerGrant {
  id: string;
  board_id: string;
  issuer: string;
  expires_at: string;
  revoked: boolean;
}

export interface IssuedGrant extends WorkerGrant {
  secret: string;
}
export class KanbanError extends Error implements ErrorResponse {
  readonly status: number;
  readonly revision?: number;
  readonly claim_state?: string;
  constructor(
    status: number,
    message: string,
    revision?: number,
    claimState?: string,
  ) {
    super(message);
    this.name = "KanbanError";
    this.status = status;
    this.revision = revision || undefined;
    this.claim_state = claimState || undefined;
  }
  toJSON(): ErrorResponse {
    return {
      status: this.status,
      message: this.message,
      revision: this.revision,
      claim_state: this.claim_state,
    };
  }
}

export { newId as newID };

export interface EmptyClaim extends Omit<Claim, "id" | "board"> {
  id: "";
  board: { name: ""; stages: null };
}

export interface OperationResults {
  boards: Board[];
  board: Board;
  "board-save": Board;
  "board-create": Board;
  "board-delete": Record<string, never>;
  templates: string[];
  template: Board;
  "template-save": Board;
  create: Ticket;
  "create-batch": Ticket[];
  "ticket-page": { tickets: Ticket[]; next: number; upper: number };
  release: Record<string, never>;
  edit: Ticket;
  resume: Ticket;
  find: Ticket[];
  "agent-find": Ticket[];
  "viewer-find": Ticket[];
  "stage-counts": { stage: string; total: number }[];
  "viewer-stage-counts": OperationResults["stage-counts"];
  show: Detail;
  "agent-show": Detail;
  "viewer-show": Detail;
  "active-runs": ActiveRun[];
  "viewer-active-runs": ActiveRun[];
  claim: Claim | EmptyClaim;
  renew: EmptyClaim;
  stop: Ticket;
  fail: Record<string, never>;
  activity: Record<string, never>;
  finish: FinishResult;
  changes: Changes;
  members: Member[];
  "member-set": Record<string, never>;
  "worker-grant": IssuedGrant;
  "worker-grants": WorkerGrant[];
  "worker-revoke": Record<string, never>;
}

export type RequestBody = Request | string | Uint8Array;
