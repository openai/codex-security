import { createHash, timingSafeEqual } from "node:crypto";
import { open } from "node:fs/promises";
import type {
  IncomingMessage,
  RequestListener,
  ServerResponse,
} from "node:http";
import { extname } from "node:path";
import { pipeline } from "node:stream/promises";
import type { Artifacts } from "./artifacts.ts";
import { loopback } from "./client.ts";
import type { Store } from "./store.ts";
import {
  KanbanError,
  newId,
  type Board,
  type Detail,
  type RequestBody,
} from "./types.ts";
import { asset } from "./ui/assets.ts";
import { renderPage } from "./ui/page.ts";
import { fileMedia } from "./ui/files.ts";

export type Dispatch = (op: string, body: RequestBody) => unknown;
export interface Session {
  dispatch: Dispatch;
  readOnly?: boolean;
  employee?: string;
  role?: string;
  allowUI?: boolean;
  allowFile?: (digest: string, name: string) => boolean | Promise<boolean>;
  allowUpload?: boolean;
  putFile?: (digest: string, body: IncomingMessage) => Promise<void>;
}
export type Authorize = (
  req: IncomingMessage,
  url: URL,
) => Session | Promise<Session>;
const notFound = () => new KanbanError(404, "Not found");

export function matchesToken(candidate: string, configured: string): boolean {
  const digest = (s: string) => createHash("sha256").update(s).digest();
  return (
    configured !== "" && timingSafeEqual(digest(candidate), digest(configured))
  );
}

export function viewerDispatch(dispatch: Dispatch): Dispatch {
  const visible = (b: Board) => ({
    ...b,
    stages: b.stages.filter((s) => !s.confidential),
  });
  return (op, body) => {
    switch (op) {
      case "boards":
        return (dispatch(op, body) as Board[]).map(visible);
      case "board":
        return visible(dispatch(op, body) as Board);
      case "show":
      case "find":
      case "stage-counts":
      case "active-runs":
        return dispatch("viewer-" + op, body);
      default:
        throw new KanbanError(403, "Not available to viewers");
    }
  };
}

export function standaloneAccess(
  store: Store,
  token = "",
  viewerToken = "",
): Authorize {
  if (store.hasHostedBoards())
    throw new Error(
      "This directory was opened in hosted mode. Supply --employee-socket.",
    );
  if (viewerToken && (!token || matchesToken(token, viewerToken)))
    throw new Error(
      "KANBAN_VIEWER_TOKEN requires a different, nonempty KANBAN_TOKEN",
    );
  if (!token && store.hasProtectedDefinitions())
    throw new Error("Set KANBAN_TOKEN to serve protected board data.");
  const authority = token ? store : store.tokenless();
  const operator: Session = {
    dispatch: (op, body) => authority.dispatch(op, body),
    allowFile: () => true,
    allowUpload: true,
  };
  const viewer: Session = {
    dispatch: viewerDispatch(operator.dispatch),
    readOnly: true,
  };
  return (req) => {
    if (!token) {
      const host = req.headers.host ?? "";
      if (
        !/^(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\])(?::[0-9]+)?$/.test(host) ||
        !loopback(host.replace(/:\d+$/, ""))
      )
        throw new KanbanError(
          403,
          "Use a loopback hostname or configure KANBAN_TOKEN.",
        );
      return operator;
    }
    const auth = req.headers.authorization ?? "";
    let candidate = "";
    if (auth.startsWith("Bearer ")) candidate = auth.slice(7);
    else if (/^Basic /i.test(auth)) {
      const decoded = Buffer.from(auth.slice(6), "base64").toString();
      if (decoded.includes(":"))
        candidate = decoded.slice(decoded.indexOf(":") + 1);
    }
    if (matchesToken(candidate, token)) return operator;
    if (matchesToken(candidate, viewerToken)) return viewer;
    throw new KanbanError(401, "Authentication required");
  };
}

function json(res: ServerResponse, status: number, value: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(value) + "\n");
}

export async function readBody(
  req: IncomingMessage,
  max: number,
): Promise<Buffer> {
  if (Number(req.headers["content-length"]) > max)
    throw new KanbanError(413, "Request body too large");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    if ((size += chunk.length) > max)
      throw new KanbanError(413, "Request body too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}

async function serveFile(
  blobs: Artifacts,
  digest: string,
  name: string,
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
) {
  if (!/^[a-f0-9]{64}$/.test(digest)) throw notFound();
  const file = await open(blobs.path(digest), "r").catch((error) => {
    if (error.code === "ENOENT") throw notFound();
    throw error;
  });
  try {
    const stat = await file.stat();
    if (!stat.isFile()) throw notFound();
    const media = fileMedia(name);
    const disposition =
      media && url.searchParams.get("download") !== "1"
        ? "inline"
        : "attachment";
    const filename = encodeURIComponent(name).replace(
      /['()*]/g,
      (c) => "%" + c.charCodeAt(0).toString(16),
    );
    res.setHeader("Content-Type", media ?? "application/octet-stream");
    res.setHeader(
      "Content-Disposition",
      `${disposition}; filename*=UTF-8''${filename}`,
    );
    res.setHeader("Content-Security-Policy", "default-src 'none'; sandbox");
    res.setHeader("Accept-Ranges", "bytes");
    res.setHeader("Last-Modified", stat.mtime.toUTCString());
    let start = 0,
      end = stat.size - 1;
    const range = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range ?? "");
    if (range && (range[1] || range[2])) {
      start = range[1]
        ? Number(range[1])
        : Math.max(0, stat.size - Number(range[2]));
      if (range[1] && range[2]) end = Math.min(end, Number(range[2]));
      if (start > end) {
        res.writeHead(416, { "Content-Range": "bytes */" + stat.size });
        res.end();
        return;
      }
      res.statusCode = 206;
      res.setHeader("Content-Range", `bytes ${start}-${end}/${stat.size}`);
    }
    res.setHeader("Content-Length", end - start + 1);
    if (req.method === "HEAD" || !stat.size) res.end();
    else
      await pipeline(
        file.createReadStream({ start, end, autoClose: false }),
        res,
      );
  } finally {
    await file.close();
  }
}

function checkOrigin(req: IncomingMessage) {
  const site = req.headers["sec-fetch-site"];
  if (site === "same-origin" || site === "none") return;
  if (!site) {
    if (!req.headers.origin) return;
    try {
      if (new URL(req.headers.origin).host === req.headers.host) return;
    } catch {
      /* Malformed origin. */
    }
  }
  throw new KanbanError(403, "Cross-origin writes are forbidden");
}

export function createHandler(
  blobs: Artifacts,
  authorize: Authorize,
): RequestListener {
  async function handle(req: IncomingMessage, res: ServerResponse) {
    let url: URL, parts: string[];
    try {
      url = new URL(req.url ?? "/", "http://kanban.local");
      parts = url.pathname.slice(1).split("/").map(decodeURIComponent);
    } catch {
      throw new KanbanError(400, "Invalid request path");
    }
    const authorized = await authorize(req, url);
    const session =
      authorized.role === "reader"
        ? { ...authorized, readOnly: true }
        : authorized;
    const read = req.method === "GET" || req.method === "HEAD";
    const media = req.headers["content-type"]
      ?.split(";")[0]
      .trim()
      .toLowerCase();
    if (!read) {
      if (session.readOnly) {
        res.setHeader("Allow", "GET, HEAD");
        throw new KanbanError(405, "Read-only view");
      }
      checkOrigin(req);
      if (req.method === "POST" && parts[0] === "api" && parts.length === 2) {
        if (media !== "application/json")
          throw new KanbanError(415, "Expected application/json");
        let raw: Buffer;
        try {
          raw = await readBody(req, 32 << 20);
        } catch (e) {
          if (e instanceof KanbanError && e.status === 413)
            res.setHeader("Kanban-Outcome", "final");
          throw e;
        }
        try {
          const result = await session.dispatch(parts[1], raw);
          res.setHeader("Kanban-Outcome", "final");
          json(res, 200, result);
        } catch (e) {
          if (e instanceof KanbanError)
            res.setHeader("Kanban-Outcome", "final");
          throw e;
        }
        return;
      }
      if (
        req.method === "PUT" &&
        parts[0] === "files" &&
        parts.length === 2 &&
        session.allowUpload
      ) {
        if (session.putFile) await session.putFile(parts[1], req);
        else await blobs.put(parts[1], req);
        res.writeHead(204);
        res.end();
        return;
      }
      if (
        req.method === "POST" &&
        parts[0] === "boards" &&
        parts[2] === "members" &&
        parts.length === 3 &&
        session.employee
      ) {
        if (media !== "application/x-www-form-urlencoded")
          throw new KanbanError(415, "Expected form data");
        const form = new URLSearchParams(
          (await readBody(req, 32 << 20)).toString(),
        );
        const op = form.get("action");
        if (op !== "member-set" && op !== "worker-revoke")
          throw new KanbanError(400, "Invalid membership action");
        await session.dispatch(op, {
          request_id: newId(),
          board_id: parts[1],
          employee_id: form.get("employee_id") ?? "",
          role: form.get("role") ?? "",
          grant_id: form.get("grant_id") ?? "",
        });
        res.writeHead(303, {
          Location: "/boards/" + encodeURIComponent(parts[1]) + "/members",
        });
        res.end();
        return;
      }
      throw notFound();
    }
    if (
      parts[0] === "files" &&
      parts.length === 3 &&
      !session.readOnly &&
      (await session.allowFile?.(parts[1], parts[2]))
    ) {
      return serveFile(blobs, parts[1], parts[2], req, res, url);
    }
    if (session.allowUI === false) throw notFound();
    // Recheck this revision's visible files on every request, even for a known digest.
    if (
      parts[0] === "boards" &&
      parts[2] === "tickets" &&
      parts[4] === "revision" &&
      parts[6] === "files" &&
      parts.length === 9
    ) {
      const revision = Number(parts[5]),
        [, board, , ticket, , , , digest, name] = parts;
      if (!Number.isSafeInteger(revision) || revision < 1) throw notFound();
      const { ticket: detail } = session.dispatch("show", {
        board_id: board,
        ticket_id: ticket,
        revision,
        detail_part: "ticket",
      }) as Detail;
      const match = (f: { digest: string; name: string }) =>
        f.digest === digest && f.name === name;
      if (
        !detail.files?.some(match) &&
        !detail.reports?.some((r) => r.files?.some(match))
      )
        throw notFound();
      return serveFile(blobs, digest, name, req, res, url);
    }
    if (parts[0] === "assets") {
      const name = parts.slice(1).join("/");
      const content = asset(name);
      if (content === undefined) throw notFound();
      const type =
        extname(name) === ".js"
          ? "text/javascript"
          : extname(name) === ".css"
            ? "text/css"
            : "text/plain";
      res.writeHead(200, { "Content-Type": type + "; charset=utf-8" });
      res.end(content);
      return;
    }
    const page = renderPage(session, url, parts);
    res.writeHead(page.status ?? 200, {
      "Content-Type": page.contentType ?? "text/html; charset=utf-8",
      "Content-Security-Policy":
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    });
    res.end(page.body);
  }
  return (req, res) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Cache-Control", "no-store");
    void handle(req, res).catch((e: unknown) => {
      if (res.destroyed) return;
      if (res.headersSent) {
        res.destroy();
        return;
      }
      if (!(e instanceof KanbanError)) console.error(e);
      const error =
        e instanceof KanbanError
          ? e
          : new KanbanError(500, "Server operation failed");
      if (error.status === 401)
        res.setHeader(
          "WWW-Authenticate",
          'Basic realm="Kanban", charset="UTF-8"',
        );
      json(res, error.status, error);
    });
  };
}
