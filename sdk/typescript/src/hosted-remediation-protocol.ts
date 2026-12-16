import type { Readable } from "node:stream";
import { runHostProtocol } from "./host-protocol.js";
import {
  HostedRemediationPreparationError,
  runHostedRemediationInternal,
  type HostedRemediationInput,
} from "./hosted-remediation.js";
import { isRecord } from "./record.js";

/** SDK launcher for prepared hosted checkouts; no local inference fallback. */
export async function runHostedRemediationProtocol(
  input: Readable,
  output: Parameters<typeof runHostProtocol>[1],
  signal?: AbortSignal,
  operation?: HostedRemediationInput["operation"],
): Promise<number> {
  return await runHostProtocol(
    input,
    output,
    {
      label: "Remediation",
      requestMethod: "execution.run",
      progressMethod: "remediation.progress",
      awaitCancellationReceipt: true,
      parallelExecutions: true,
      errorData: (error) =>
        error instanceof HostedRemediationPreparationError
          ? { reason: error.reason }
          : undefined,
      run: async (params, execute, signal, onEvent) => {
        if (
          operation !== undefined &&
          (!isRecord(params) || params["operation"] !== operation)
        ) {
          throw new Error(
            `Hosted ${operation} requires operation "${operation}".`,
          );
        }
        return await runHostedRemediationInternal(params, {
          signal,
          onEvent,
          executor: {
            run: (request, options) =>
              execute(
                request.requestId,
                request,
                (event) => {
                  if (isRecord(event)) options.onEvent?.(event);
                },
                undefined,
                options.signal,
              ),
          },
        });
      },
    },
    signal,
  );
}
