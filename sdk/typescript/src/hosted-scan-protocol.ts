import type { Readable } from "node:stream";
import { runHostProtocol } from "./host-protocol.js";
import {
  HostedScanPreparationError,
  runHostedScanInternal,
} from "./hosted-scan.js";
import {
  ScanExecutionEventSchema,
  ScanExecutionResultSchema,
} from "./scan-executor.js";

export async function runHostedScanProtocol(
  input: Readable,
  output: Parameters<typeof runHostProtocol>[1],
  signal?: AbortSignal,
  diff?: string,
): Promise<number> {
  return await runHostProtocol(
    input,
    output,
    {
      label: "Scan",
      requestMethod: "execution.run",
      awaitCancellationReceipt: true,
      errorData: (error) =>
        error instanceof HostedScanPreparationError
          ? { reason: error.reason }
          : undefined,
      run: async (params, execute, signal, onEvent) =>
        await runHostedScanInternal("cli", params, {
          signal,
          onEvent,
          diff,
          executor: {
            run: async (request, options) =>
              ScanExecutionResultSchema.parse(
                await execute(request.requestId, request, (event) => {
                  const parsed = ScanExecutionEventSchema.safeParse(event);
                  if (parsed.success) options.onEvent?.(parsed.data);
                }),
              ),
          },
        }),
    },
    signal,
  );
}
