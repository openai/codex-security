import { onTestFinished } from "bun:test";
import { PassThrough, Writable } from "node:stream";
import type { HostDiagnosticBatch } from "../../src/host-protocol.js";

export type HostFrame<Review> = {
  jsonrpc: string;
  id: string | number | null;
  method?: string;
  params?: Review;
  cliDiagnostics?: HostDiagnosticBatch;
  result?: unknown;
  error?: { code: number };
};

export type Respond<Review> = (
  message: HostFrame<Review>,
  send: (value: object) => void,
  input: PassThrough,
) => void;

// Without a responder the first output frame stays blocked until its caller flushes it.
export function recordsHost<Review>(respond?: Respond<Review>) {
  const input = new PassThrough();
  const writing = Promise.withResolvers<() => void>();
  const messages: HostFrame<Review>[] = [];
  const send = (value: object) =>
    input.write(JSON.stringify({ jsonrpc: "2.0", ...value }) + "\n");
  const output = new Writable({
    write(chunk, _encoding, flush) {
      const message = JSON.parse(chunk.toString()) as HostFrame<Review>;
      messages.push(message);
      if (!respond) return writing.resolve(flush);
      if (message.method) queueMicrotask(() => respond(message, send, input));
      flush();
    },
  });
  onTestFinished(() => {
    input.destroy();
    output.destroy();
  });
  return { input, output, messages, send, writing: writing.promise };
}
