/** Embed a board in a Node application or connect to the same API over HTTP.
 * Importing this module does not open a store or start a service or worker. */
import { mkdirSync, createReadStream } from "node:fs";
import { join } from "node:path";
import { Artifacts } from "./artifacts.ts";
import { Client } from "./client.ts";
import { upload, download } from "./file-transfer.ts";
import { acquireEmbeddedLock } from "./register.ts";
import { Store } from "./store.ts";
import type { File, OperationResults, Request } from "./types.ts";

export * from "./types.ts";
export * from "./codex-worker.ts";
export type * from "./review-executor.ts";

export interface BoardConnection {
  call<K extends keyof OperationResults>(
    op: K,
    request: Request | string | Uint8Array,
    signal?: AbortSignal,
  ): Promise<OperationResults[K]>;
  put(filename: string, signal?: AbortSignal): Promise<File>;
  get(ref: File, destination: string, signal?: AbortSignal): Promise<void>;
  close(): void;
}

export function connectBoard({
  url,
  token,
}: {
  url: string;
  token?: string;
}): BoardConnection {
  const client = new Client(url, token);
  return {
    call: client.call.bind(client),
    get: client.get.bind(client),
    put: client.put.bind(client),
    close() {},
  };
}

/** Full local operator access. Use connectBoard for narrower credentials. */
export function openLocalBoard({
  dataDir,
}: {
  dataDir: string;
}): BoardConnection {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const lock = acquireEmbeddedLock(dataDir);
  let opened: Store | undefined;
  try {
    const blobs = new Artifacts(join(dataDir, "files"));
    const store = (opened = new Store(dataDir, (digest) =>
      blobs.published(digest),
    ));
    if (store.hasHostedBoards())
      throw new Error(
        "Connect to hosted stores through their authenticated API",
      );
    let closed = false,
      transfers = 0;
    async function transfer<T>(run: () => Promise<T>) {
      transfers++;
      try {
        return await run();
      } finally {
        if (--transfers === 0 && closed) lock.close();
      }
    }
    function check(signal?: AbortSignal) {
      if (closed) throw new Error("Board connection is closed");
      signal?.throwIfAborted();
    }
    return {
      async call(op, request, signal) {
        check(signal);
        // Expose the same value as an HTTP response (no undefined fields).
        return JSON.parse(JSON.stringify(store.dispatch(op, request)));
      },
      async put(filename, signal) {
        check(signal);
        return transfer(() =>
          upload(filename, signal, (digest, stream) =>
            blobs.put(digest, stream, { signal }),
          ),
        );
      },
      async get(ref, destination, signal) {
        check(signal);
        await transfer(() =>
          download(ref, destination, async () =>
            createReadStream(blobs.path(ref.digest), { signal }),
          ),
        );
      },
      close() {
        if (closed) return;
        closed = true;
        try {
          store.close();
        } finally {
          if (!transfers) lock.close();
        }
      },
    };
  } catch (error) {
    try {
      opened?.close();
    } finally {
      lock.close();
    }
    throw error;
  }
}
