import { createHmac } from "node:crypto";
import type { RequestListener } from "node:http";
import type { Artifacts } from "./artifacts.ts";
import {
  createHandler,
  matchesToken,
  readBody,
  viewerDispatch,
  type Dispatch,
} from "./server.ts";
import { KanbanError, type Board } from "./types.ts";

const cookiePrefix = "__Host-kanban-share-";
const idPattern = /^[0-9a-f]{32}$/;
const notFound = () => new KanbanError(404, "Board not found");
const badOrigin =
  "Specify an HTTPS origin with no credentials, path, query, or fragment.";
const landing =
  '<!doctype html><html lang="en"><meta charset="utf-8"><title>Read-only board link</title><p id="status">Open the original share link to view this board.</p><script defer src="/share.js"></script></html>';
const exchange = `(async () => {
  const token = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
  if (!token) return;
  try {
    const response = await fetch(location.pathname, {method:"POST", body:token, credentials:"same-origin", redirect:"error"});
    if (response.ok) return location.replace("/boards/" + location.pathname.split("/")[2]);
  } catch {}
  document.getElementById("status").textContent = "This link could not be opened. Ask for a fresh board link.";
})();`;

export class Shares {
  #origin: string;
  #key: Buffer;
  constructor(origin: string, key = process.env.KANBAN_SHARE_KEY ?? "") {
    const u = URL.parse(origin);
    if (!u || u.protocol !== "https:" || origin !== u.origin)
      throw new Error(badOrigin);
    if (key.length !== 64 || !/^[0-9a-f]+$/i.test(key))
      throw new Error(
        "KANBAN_SHARE_KEY must be a separate 32-byte random key encoded as 64 hex characters",
      );
    this.#key = Buffer.from(key, "hex");
    this.#origin = origin;
  }

  #credential(purpose: "session" | "link", id: string) {
    return createHmac("sha256", this.#key)
      .update(["kanban-share-v1", purpose, this.#origin, id].join("\n"))
      .digest("base64url");
  }
  link(id: string) {
    if (!idPattern.test(id))
      throw new Error("Supply --board with the 32-character board ID");
    return this.#origin + "/share/" + id + "#" + this.#credential("link", id);
  }

  handler(blobs: Artifacts, dispatch: Dispatch): RequestListener {
    const viewer = viewerDispatch(dispatch);
    const pages = createHandler(blobs, (req, url) => {
      const allowed = new Set<string>();
      for (const cookie of req.headers.cookie?.split(/;\s*/) ?? []) {
        if (!cookie.startsWith(cookiePrefix)) continue;
        const n = cookie.indexOf("="),
          id = cookie.slice(cookiePrefix.length, n);
        if (
          idPattern.test(id) &&
          matchesToken(cookie.slice(n + 1), this.#credential("session", id))
        )
          allowed.add(id);
      }
      if (!allowed.size && !url.pathname.startsWith("/assets/"))
        throw new KanbanError(403, "Open the original read-only share link.");
      const onBoard = /^\/boards\/([^/]+)/.exec(url.pathname)?.[1];
      if (onBoard) {
        if (!allowed.has(onBoard)) throw notFound();
        allowed.clear();
        allowed.add(onBoard);
      }
      return {
        readOnly: true,
        dispatch: (op, body) => {
          // Page rendering only uses structured requests. The share listener accepts no RPCs.
          if (typeof body === "string" || body instanceof Uint8Array)
            throw notFound();
          if (op === "boards") {
            const list: Board[] = [];
            for (const id of [...allowed].sort()) {
              try {
                list.push(viewer("board", { board_id: id }) as Board);
              } catch (e) {
                if (!(e instanceof KanbanError && e.status === 404)) throw e;
              }
            }
            const start = body.offset ?? 0;
            return list.slice(start, start + (body.limit ?? 50));
          }
          if (!allowed.has(body.board_id ?? "")) throw notFound();
          return viewer(op, body);
        },
      };
    });
    return (req, res) => {
      const path = (req.url ?? "").split("?")[0];
      const id = /^\/share\/([0-9a-f]{32})$/.exec(path)?.[1];
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Referrer-Policy", "no-referrer");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader(
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
      );
      if (id && req.method === "POST") {
        if (req.headers.origin !== this.#origin) {
          res.writeHead(403).end("Invalid origin");
          return;
        }
        const expected = this.#credential("link", id);
        void readBody(req, expected.length).then(
          (raw) => {
            if (!matchesToken(raw.toString(), expected)) {
              res.writeHead(403).end("Invalid link");
              return;
            }
            const cookie =
              cookiePrefix +
              id +
              "=" +
              this.#credential("session", id) +
              "; Path=/; Secure; HttpOnly; SameSite=Strict";
            res.writeHead(204, { "Set-Cookie": cookie }).end();
          },
          () => res.writeHead(403).end("Invalid link"),
        );
        return;
      }
      if (req.method !== "GET" && req.method !== "HEAD") {
        res
          .writeHead(405, { Allow: id ? "GET, HEAD, POST" : "GET, HEAD" })
          .end();
        return;
      }
      if (id)
        res
          .writeHead(200, { "Content-Type": "text/html; charset=utf-8" })
          .end(landing);
      else if (path === "/share.js")
        res.writeHead(200, { "Content-Type": "text/javascript" }).end(exchange);
      else pages(req, res);
    };
  }
}
