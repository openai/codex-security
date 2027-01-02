import { finished, type Readable, type Writable } from "node:stream";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { serializeMessage } from "@modelcontextprotocol/sdk/shared/stdio.js";
import {
  ErrorCode,
  type JSONRPCMessage,
  type RequestId,
} from "@modelcontextprotocol/sdk/types.js";

// The native client's rmcp transport drops lines above 16 MiB, including the LF,
// without completing the request. Return a correlated error before that happens.
const NATIVE_STDIO_LINE_LIMIT_BYTES = 16 * 1024 * 1024;

export class CodexSecurityStdioTransport extends StdioServerTransport {
  private readonly stdout: Writable;
  private readonly resultReceipts = new Map<
    RequestId,
    () => Promise<unknown>
  >();

  constructor(
    stdin?: Readable,
    stdout: Writable = process.stdout,
    options?: ConstructorParameters<typeof StdioServerTransport>[2],
  ) {
    super(stdin, stdout, options);
    this.stdout = stdout;
  }

  afterResultSent(
    id: RequestId,
    signal: AbortSignal,
    receipt: () => Promise<unknown>,
  ) {
    if (signal.aborted) return;
    const attachedReceipt = async () => {
      if (!signal.aborted) await receipt();
    };
    this.resultReceipts.set(id, attachedReceipt);
    signal.addEventListener(
      "abort",
      () => {
        if (this.resultReceipts.get(id) === attachedReceipt)
          this.resultReceipts.delete(id);
      },
      { once: true },
    );
  }

  override async send(message: JSONRPCMessage): Promise<void> {
    if (
      !("result" in message || "error" in message) ||
      message.id === undefined
    ) {
      return this.writeLine(serializeMessage(message));
    }

    const receipt = this.resultReceipts.get(message.id);
    this.resultReceipts.delete(message.id);
    const line = serializeMessage(message);
    const bytes = Buffer.byteLength(line, "utf8");
    if (bytes <= NATIVE_STDIO_LINE_LIMIT_BYTES) {
      await this.writeLine(line);
      if ("result" in message) await receipt?.();
      return;
    }

    return this.writeLine(
      serializeMessage({
        jsonrpc: "2.0",
        id: message.id,
        error: {
          code: ErrorCode.InternalError,
          message:
            `MCP response size ${bytes} bytes exceeds the native stdio line limit of ${NATIVE_STDIO_LINE_LIMIT_BYTES} bytes. ` +
            "For paged reads, reduce the requested page byte budget and retry the same page. " +
            "The operation may already have completed; check its result before repeating a write.",
        },
      }),
    );
  }

  private readonly pending = new Set<(error: Error) => void>();
  private unwatch?: () => void;

  private writeLine(line: string): Promise<void> {
    return new Promise((resolve, reject) => {
      // stdout can close without firing a write callback. Share one watcher
      // across concurrent requests, removing it once all writes finish.
      this.unwatch ??= finished(this.stdout, { readable: false }, (error) => {
        this.unwatch?.();
        this.unwatch = undefined;
        const failure =
          error ??
          new Error("stdout closed before the MCP message was written");
        for (const fail of this.pending) fail(failure);
        this.pending.clear();
      });
      this.pending.add(reject);
      this.stdout.write(line, (error) => {
        if (error) {
          // Leave the watcher until the stream emits its error event.
          reject(error);
        } else if (!this.stdout.destroyed && this.pending.delete(reject)) {
          if (!this.pending.size) {
            this.unwatch?.();
            this.unwatch = undefined;
          }
          resolve();
        }
      });
    });
  }
}
