import { once } from "node:events";
import { mkdirSync } from "node:fs";
import { createServer, type Server, type RequestListener } from "node:http";
import { isIPv6 } from "node:net";
import { join } from "node:path";
import { acquireListenerLock, acquireServerLock } from "./register.ts";
import { Artifacts } from "./artifacts.ts";
import { Store } from "./store.ts";
import { loopback } from "./client.ts";
import { createHandler, standaloneAccess } from "./server.ts";
import { Shares } from "./share.ts";

function address(input: string) {
  const m = /^(?:\[([^\]]+)\]|([^:[\]]*)):(\d+)$/.exec(input);
  if (!m || (m[1] && !isIPv6(m[1])) || Number(m[3]) > 65535)
    throw new Error("Expected HOST:PORT. Enclose IPv6 hosts in brackets.");
  return { host: m[1] || m[2], port: Number(m[3]) };
}
function close(server: Server) {
  const timer = setTimeout(() => server.closeAllConnections(), 5000);
  return new Promise<void>((resolve) =>
    server.close(() => {
      clearTimeout(timer);
      resolve();
    }),
  );
}

export interface StandaloneOptions {
  data?: string;
  listen?: string;
  shareListen?: string;
  shareOrigin?: string;
  signal?: AbortSignal;
  token?: string;
  viewerToken?: string;
}
/** Holds the directory lock until all listeners have stopped serving requests. */
export async function startStandalone(opts: StandaloneOptions = {}) {
  opts.signal?.throwIfAborted();
  const bind = address(opts.listen ?? "127.0.0.1:8060"),
    token = opts.token ?? process.env.KANBAN_TOKEN;
  if (!token && !loopback(bind.host))
    throw new Error("Set KANBAN_TOKEN for a non-loopback listener");
  if (!!opts.shareListen !== !!opts.shareOrigin)
    throw new Error("Specify --share-listen and --share-origin together");
  const sharing = opts.shareOrigin ? new Shares(opts.shareOrigin) : undefined;
  const data = opts.data ?? "data/kanban";
  mkdirSync(data, { recursive: true, mode: 0o700 });
  const lock = token?.length
    ? acquireListenerLock(data)
    : acquireServerLock(data);
  const servers: Server[] = [];
  let store: Store | undefined, closing: Promise<void> | undefined;
  const stop = () =>
    (closing ??= (async () => {
      opts.signal?.removeEventListener("abort", stop);
      try {
        await Promise.all(servers.map(close));
      } finally {
        try {
          store?.close();
        } finally {
          lock.close();
        }
      }
    })());
  async function listen(
    handler: RequestListener,
    on: ReturnType<typeof address>,
    requestTimeout: number,
  ) {
    const server = createServer(
      { headersTimeout: 10_000, requestTimeout, keepAliveTimeout: 60_000 },
      handler,
    );
    servers.push(server);
    server.listen(on);
    await once(server, "listening");
    const addr = server.address();
    if (!addr || typeof addr === "string")
      throw new Error("TCP listener unavailable");
    const host = isIPv6(addr.address) ? "[" + addr.address + "]" : addr.address;
    return "http://" + host + ":" + addr.port;
  }
  try {
    const blobs = new Artifacts(join(data, "files"));
    store = new Store(data, (d) => blobs.published(d));
    const handler = createHandler(
      blobs,
      standaloneAccess(
        store,
        token,
        opts.viewerToken ?? process.env.KANBAN_VIEWER_TOKEN,
      ),
    );
    const url = await listen(handler, bind, 0);
    const shareURL =
      sharing &&
      (await listen(
        sharing.handler(blobs, (op, body) => store!.dispatch(op, body)),
        address(opts.shareListen!),
        15_000,
      ));
    opts.signal?.throwIfAborted();
    opts.signal?.addEventListener("abort", stop, { once: true });
    return { url, shareURL, close: stop };
  } catch (e) {
    await stop();
    throw e;
  }
}
