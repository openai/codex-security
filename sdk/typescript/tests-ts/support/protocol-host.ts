import { expect } from "bun:test";
import { PassThrough, Writable } from "node:stream";
import type { HostDiagnosticBatch } from "../../src/host-protocol.js";

type Frame = {
  jsonrpc: string;
  id?: string | number | null;
  method?: string;
  params?: unknown;
  cliDiagnostics?: HostDiagnosticBatch;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
};

export type HostMessage<Request> = Frame & {
  id: string | number | null;
  method: string;
  params: Request;
};

export function protocolHost<Request>(
  onRequest: (
    message: HostMessage<Request>,
    send: (value: unknown) => void,
    input: PassThrough,
  ) => void,
) {
  const stream = new PassThrough();
  const messages: Frame[] = [];
  const send = (value: unknown) => stream.write(JSON.stringify(value) + "\n");
  const isRequest = (frame: Frame): frame is HostMessage<Request> =>
    frame.method !== undefined && frame.id !== undefined;
  const output = new Writable({
    write(chunk, _encoding, callback) {
      const message: Frame = JSON.parse(chunk.toString());
      messages.push(message);
      if (isRequest(message))
        queueMicrotask(() => onRequest(message, send, stream));
      callback();
    },
  });
  return {
    stream,
    output,
    messages,
    send,
    get requests() {
      return messages.filter(isRequest);
    },
    [Symbol.dispose]() {
      stream.destroy();
      output.destroy();
    },
  };
}

export async function protocolError(
  launch: (input: PassThrough, output: Writable) => Promise<number>,
  params: unknown,
) {
  using host = protocolHost(({ id }, send) =>
    send({
      jsonrpc: "2.0",
      id,
      error: { code: -32000, message: "Unexpected execution" },
    }),
  );
  const done = launch(host.stream, host.output);
  host.send({ jsonrpc: "2.0", id: "run", method: "run", params });
  expect(await done).toBe(2);
  expect(host.messages).toMatchObject([
    { jsonrpc: "2.0", id: "run", error: { code: -32602 } },
  ]);
  return host.messages[0]!.error!;
}
