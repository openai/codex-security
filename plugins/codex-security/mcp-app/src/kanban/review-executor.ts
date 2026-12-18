export interface StructuredReviewRequest {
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
  }>;
  /** Hold the ticket when retrying cannot resolve the error. */
  isNonRetryable?(error: unknown): boolean;
}
