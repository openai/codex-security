/** Common inputs to a host-provided single review. */
export interface ReviewRequest {
  requestId: string;
  model: string;
  effort: string;
  trustedInstructions: string;
  prompt: string;
  schema: unknown;
}

export interface ReviewRunner<T extends ReviewRequest> {
  run: (request: T, options?: { signal?: AbortSignal }) => Promise<unknown>;
}
