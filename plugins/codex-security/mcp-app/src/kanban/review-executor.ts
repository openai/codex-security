/** Byte intervals observed by the host in successful source-reader results.
 * Offsets are relative to sourcePath, with endByte exclusive. */
export type SourceDelivery = {
  startByte: number;
  endByte: number;
  sha256: string;
}[];

export interface StructuredReviewRequest {
  sourcePath?: string;
  prompt: string;
  schema: Record<string, unknown>;
  /** The scan host selects the source directory independently of the ticket. */
  workingDirectory: string;
  attemptId?: string;
  signal: AbortSignal;
}

export interface StructuredReviewExecutor {
  review(request: StructuredReviewRequest): Promise<{
    finalResponse: string;
    threadId?: string;
    turnId?: string;
    usage?: unknown;
    delivery?: SourceDelivery;
  }>;
  /** Hold the ticket when retrying cannot resolve the error. */
  isNonRetryable?(error: unknown): boolean;
}
