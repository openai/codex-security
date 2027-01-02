import { createHash } from "node:crypto";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  statfsSync,
  unlinkSync,
} from "node:fs";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
  type RequestListener,
} from "node:http";
import { connect } from "node:net";
import { dirname, isAbsolute, join } from "node:path";
import { once } from "node:events";
import { Artifacts } from "./artifacts.ts";
import { loopback, validWorkerURL } from "./client.ts";
import {
  initUploadReceipts,
  mayAttach,
  mayDownload,
  recordUpload,
} from "./hosted-files.ts";
import { acquireServerLock } from "./register.ts";
import { createHandler, type Session } from "./server.ts";
import { Store } from "./store.ts";
import { KanbanError, type Principal } from "./types.ts";
import { markup } from "./ui/html.ts";
import { exampleBoard, exampleTask, quickstart } from "./setup.ts";

interface Config {
  dataDir: string;
  workerURL: string;
  maxUploadBytes: number;
  minFreeBytes: number;
  entrypoint: string;
}
const headers = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy":
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
};

function send(
  res: ServerResponse,
  status: number,
  type: string,
  data: string | Buffer,
) {
  res.writeHead(status, {
    ...headers,
    "Content-Type": type,
    "Content-Length": Buffer.byteLength(data),
  });
  res.end(data);
}
const html = (title: string, body: string) =>
  '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>' +
  title +
  "</title><main>" +
  body +
  "</main></html>";

function onboarding(path: string) {
  const file = readFileSync(path);
  const digest = createHash("sha256").update(file).digest("hex"),
    download = "/setup/downloads/" + digest + "/kanban.cjs";
  const landing = html(
    "Set up Agent Kanban",
    `<h1>Set up Agent Kanban</h1>
    <p>Save <a href="${download}">kanban.cjs</a> and its <a href="${download}.sha256">SHA-256 checksum</a> together. Verify the download and check the available commands.</p>
    <pre>sha256sum -c kanban.cjs.sha256
node kanban.cjs help</pre>
    <p>The <a href="/setup/quickstart.md">quickstart</a> walks through creating a board from an <a href="/setup/board.yaml">example workflow</a>, adding its <a href="/setup/task.md">first ticket</a>, and starting workers.</p>
    <p><a href="/boards">Open your boards</a></p>`,
  );
  const texts = new Map([
    ["/setup/release", download.slice(1) + "\n"],
    [download + ".sha256", digest + "  kanban.cjs\n"],
    ["/setup/board.yaml", exampleBoard],
    ["/setup/task.md", exampleTask],
    ["/setup/quickstart.md", quickstart],
  ]);
  return (route: string, res: ServerResponse) => {
    if (route === "/setup" || route === "/setup/")
      return send(res, 200, "text/html; charset=utf-8", landing);
    if (route === download) {
      res.setHeader("ETag", JSON.stringify(digest));
      res.setHeader("Content-Disposition", 'attachment; filename="kanban.cjs"');
      return send(res, 200, "application/octet-stream", file);
    }
    const text = texts.get(route);
    send(
      res,
      text === undefined ? 404 : 200,
      "text/plain; charset=utf-8",
      text ?? "Not found",
    );
  };
}

function uploads(store: Store, blobs: Artifacts, cfg: Config) {
  let reserved = 0n;
  const full = () =>
    new KanbanError(507, "not enough disk space for this attachment");
  return async (p: Principal, digest: string, req: IncomingMessage) => {
    const n = Number(req.headers["content-length"] ?? cfg.maxUploadBytes);
    if (!Number.isSafeInteger(n) || n < 0 || n > cfg.maxUploadBytes)
      throw new KanbanError(413, "attachment exceeds upload size limit");
    const { bavail, bsize } = statfsSync(blobs.root, { bigint: true });
    if (bavail * bsize < reserved + BigInt(n) + BigInt(cfg.minFreeBytes))
      throw full();
    reserved += BigInt(n);
    try {
      await blobs.put(digest, req, { maxBytes: cfg.maxUploadBytes });
      recordUpload(store, p, digest);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOSPC") throw full();
      throw e;
    } finally {
      reserved -= BigInt(n);
    }
  };
}

/** An embedding server supplies a verified identity to serveEmployee.
 * Forwarded headers never authenticate requests on the worker listener. */
export function openHosted(cfg: Config) {
  if (process.platform !== "linux")
    throw new Error("hosted serving requires Linux");
  if (
    !cfg.dataDir ||
    (cfg.workerURL && !validWorkerURL(cfg.workerURL)) ||
    [cfg.maxUploadBytes, cfg.minFreeBytes].some(
      (n) => !Number.isSafeInteger(n) || n <= 0,
    )
  )
    throw new Error("invalid hosted server configuration");
  const setup = onboarding(cfg.entrypoint);
  mkdirSync(cfg.dataDir, { recursive: true, mode: 0o700 });
  const lock = acquireServerLock(cfg.dataDir);
  let opened: Store | undefined;
  function close() {
    try {
      opened?.close();
    } finally {
      lock.close();
    }
  }
  try {
    const blobs = new Artifacts(join(cfg.dataDir, "files"));
    const store = (opened = new Store(
      cfg.dataDir,
      (d) => blobs.published(d),
      false,
      mayAttach,
    ));
    store.enableHosted();
    initUploadReceipts(store.db);
    const put = uploads(store, blobs, cfg);
    function session(p: Principal): Session {
      return {
        employee: p.employee_id,
        dispatch: (op, q) =>
          p.employee_id && op === "whoami"
            ? { employee_id: p.employee_id, worker_url: cfg.workerURL }
            : store.dispatchAs(p, op, q),
        allowUI: !!p.employee_id,
        allowFile: (d) => blobs.valid(d) && mayDownload(store, p, d),
        allowUpload: true,
        putFile: (digest, body) => put(p, digest, body),
      };
    }
    const worker = createHandler(blobs, (req) => {
      const values = req.headersDistinct.authorization;
      if (values?.length !== 1 || !values[0].startsWith("Bearer "))
        throw new KanbanError(401, "worker grant required");
      return session(store.authenticateGrant(values[0].slice(7)));
    });
    const serveWorker: RequestListener = function (req, res) {
      if (req.url?.startsWith("/worker/")) req.url = req.url.slice(7);
      return worker(req, res);
    };
    function serveEmployee(
      req: IncomingMessage,
      res: ServerResponse,
      employee_id: string,
    ) {
      if (
        !employee_id ||
        employee_id.length > 256 ||
        /[^!-~]|,/.test(employee_id)
      )
        return send(
          res,
          401,
          "application/json",
          JSON.stringify({
            status: 401,
            message: "verified employee identity required",
          }),
        );
      let url: URL;
      try {
        url = new URL(req.url ?? "/", "http://kanban.local");
      } catch {
        return send(res, 400, "text/plain", "Invalid request path");
      }
      const read = req.method === "GET" || req.method === "HEAD";
      if (read && url.pathname === "/api/whoami")
        return send(
          res,
          200,
          "application/json",
          JSON.stringify({ employee_id, worker_url: cfg.workerURL }),
        );
      if (
        read &&
        (url.pathname === "/setup" || url.pathname.startsWith("/setup/"))
      )
        return setup(url.pathname, res);
      const s = session({ employee_id });
      let parts: string[];
      try {
        parts = url.pathname.split("/").map(decodeURIComponent);
      } catch {
        return send(res, 400, "text/plain", "Invalid request path");
      }
      if (parts[1] === "boards" && parts[2] && parts[2] !== "new") {
        try {
          s.role = store.boardRole({ employee_id }, parts[2]);
        } catch (err) {
          if (read && err instanceof KanbanError && err.status === 404)
            return send(
              res,
              404,
              "text/html; charset=utf-8",
              html(
                "Board unavailable",
                String(
                  markup`<h1>Board unavailable</h1><p>Check the link or ask the board owner to share it with <code>${employee_id}</code>.</p><a href="/boards">Open your boards</a>`,
                ),
              ),
            );
          return createHandler(blobs, () => {
            throw err;
          })(req, res);
        }
      }
      return createHandler(blobs, () => s)(req, res);
    }
    return { serveWorker, serveEmployee, close };
  } catch (e) {
    close();
    throw e;
  }
}

async function prepareSocket(path: string) {
  if (!isAbsolute(path))
    throw new Error("--employee-socket requires an absolute path");
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = lstatSync(dir);
  if (
    !stat.isDirectory() ||
    stat.uid !== process.geteuid!() ||
    (stat.mode & 0o777) !== 0o700
  )
    throw new Error(
      "employee socket directory must be owned by the service account and have mode 0700",
    );
  if (!lstatSync(path, { throwIfNoEntry: false })?.isSocket()) return;
  const socket = connect(path);
  try {
    await once(socket, "connect", { signal: AbortSignal.timeout(1000) });
    throw new Error("employee socket is already listening");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ECONNREFUSED") throw e;
    unlinkSync(path);
  } finally {
    socket.destroy();
  }
}

export async function serveHosted(
  cfg: Config,
  path: string,
  listen: string,
  signal?: AbortSignal,
) {
  const addr = /^(\[[^\]]+\]|[^:]+):(\d+)$/.exec(listen),
    host = addr?.[1]?.replace(/^\[|\]$/g, ""),
    port = Number(addr?.[2]);
  if (!host || !loopback(host) || port > 65535)
    throw new Error("--worker-listen requires a loopback address and port");
  if (process.env.KANBAN_TOKEN || process.env.KANBAN_VIEWER_TOKEN)
    throw new Error("hosted mode cannot use standalone tokens");
  signal?.throwIfAborted();
  if (process.platform !== "linux")
    throw new Error("hosted serving requires Linux");
  const service = openHosted(cfg);
  const employees = createServer((req, res) => {
    const ids = req.headersDistinct["x-kanban-employee"];
    service.serveEmployee(req, res, ids?.length === 1 ? ids[0] : "");
  });
  const workers = createServer(service.serveWorker);
  try {
    await prepareSocket(path);
    employees.listen(path);
    await once(employees, "listening");
    chmodSync(path, 0o600);
    workers.listen(port, host);
    await once(workers, "listening");
    console.error(
      "Kanban employee socket %s, worker API %j",
      path,
      workers.address(),
    );
    if (!signal?.aborted)
      await new Promise<void>((ok, fail) => {
        employees.once("error", fail);
        workers.once("error", fail);
        signal?.addEventListener("abort", () => ok(), { once: true });
      });
  } finally {
    const timer = setTimeout(() => {
      employees.closeAllConnections();
      workers.closeAllConnections();
    }, 5000).unref();
    await Promise.all(
      [employees, workers].map(
        (s) => new Promise<void>((r) => s.close(() => r())),
      ),
    );
    clearTimeout(timer);
    service.close();
  }
}
