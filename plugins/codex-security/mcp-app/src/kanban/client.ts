import { upload, download } from "./file-transfer.ts";
import { closeSync, fstatSync, lstatSync, openSync, readSync } from "node:fs";
import { isIPv4, isIPv6 } from "node:net";
import {
  KanbanError,
  type ErrorResponse,
  type File,
  type OperationResults,
} from "./types.ts";

export { KanbanError };
export const defaultURL = "http://127.0.0.1:8060";
export function loopback(host: string): boolean {
  return (
    host === "localhost" ||
    (isIPv4(host) && host.startsWith("127.")) ||
    host === "[::1]" ||
    (!!isIPv6(host) && new URL(`http://[${host}]`).hostname === "[::1]")
  );
}

export interface WorkerCredential {
  version: number;
  worker_url: string;
  board_id: string;
  grant_id: string;
  expires_at: string;
  secret: string;
}

export function validWorkerURL(url: string): boolean {
  try {
    const u = new URL(url);
    return (
      !u.username &&
      !u.password &&
      !/[?#\\]/.test(url) &&
      /^https?:\/\/[^/?#@]+\/worker$/.test(url) &&
      u.pathname === "/worker" &&
      (u.protocol === "https:" ||
        (u.protocol === "http:" && loopback(u.hostname)))
    );
  } catch {
    return false;
  }
}

export function readWorkerCredential(path: string): WorkerCredential {
  const before = lstatSync(path);
  if (!before.isFile() || before.mode & 0o077)
    throw new Error(
      "worker credential must be a private regular file (chmod 600)",
    );
  const fd = openSync(path, "r");
  try {
    const after = fstatSync(fd);
    if (
      before.ino !== after.ino ||
      before.dev !== after.dev ||
      !after.isFile() ||
      after.mode & 0o077
    )
      throw new Error("worker credential changed while opening");
    const buf = Buffer.alloc(16_385);
    let n = 0;
    while (n < buf.length) {
      const count = readSync(fd, buf, n, buf.length - n, null);
      if (!count) break;
      n += count;
    }
    if (n < buf.length) {
      let c: WorkerCredential | undefined;
      try {
        c = JSON.parse(buf.toString("utf8", 0, n));
      } catch {
        /* Report a malformed credential without printing its bytes. */
      }
      const id = /^[0-9a-f]{32}$/;
      if (
        c?.version === 1 &&
        id.test(c.board_id) &&
        id.test(c.grant_id) &&
        /^kb1_[0-9a-f]{64}$/.test(c.secret) &&
        Number.isFinite(Date.parse(c.expires_at)) &&
        validWorkerURL(c.worker_url)
      )
        return c;
    }
    throw new Error("invalid worker credential file");
  } finally {
    closeSync(fd);
  }
}

async function errorResponse(response: Response): Promise<KanbanError> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const part of response.body ?? []) {
    if ((size += part.length) > 1024 * 1024) break;
    chunks.push(part);
  }
  let error: Partial<ErrorResponse> | undefined;
  try {
    error = JSON.parse(Buffer.concat(chunks).toString());
  } catch {
    /* Proxy responses may be plain text. */
  }
  return new KanbanError(
    response.status,
    error?.message ?? `${response.status} ${response.statusText}`,
    error?.revision,
    error?.claim_state,
  );
}

/** All requests, including file transfers, stay on the configured authority. */
export class Client {
  readonly url: string;
  #token: string;
  constructor(url: string, token = "") {
    const u = new URL(url);
    if (
      !["http:", "https:"].includes(u.protocol) ||
      u.username ||
      u.password ||
      /[?#]/.test(url)
    )
      throw new Error(
        "expected an HTTP(S) coordinator URL without credentials, query or fragment",
      );
    this.url = u.href.replace(/\/+$/, "");
    this.#token = token;
  }
  async #request(
    method: string,
    path: string,
    signal?: AbortSignal,
    body?: RequestInit["body"],
    media?: string,
    length?: number,
  ) {
    const headers = new Headers();
    if (this.#token) headers.set("Authorization", `Bearer ${this.#token}`);
    if (media) headers.set("Content-Type", media);
    if (length !== undefined) headers.set("Content-Length", String(length));
    const timeout = AbortSignal.timeout(600_000);
    const init = {
      method,
      headers,
      body,
      duplex: "half" as const,
      redirect: "manual" as const,
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    };
    const response = await fetch(this.url + path, init);
    if (!response.ok) throw await errorResponse(response);
    return response;
  }
  call<K extends keyof OperationResults>(
    op: K,
    request: unknown,
    signal?: AbortSignal,
  ): Promise<OperationResults[K]>;
  call<T = unknown>(
    op: string,
    request: unknown,
    signal?: AbortSignal,
  ): Promise<T>;
  async call(
    op: string,
    request: unknown,
    signal?: AbortSignal,
  ): Promise<unknown> {
    if (op === "." || op === "..") throw new Error("invalid operation");
    const raw =
      request instanceof Uint8Array
        ? Buffer.from(request)
        : typeof request === "string"
          ? request
          : JSON.stringify(request);
    return (
      await this.#request(
        "POST",
        "/api/" + encodeURIComponent(op),
        signal,
        raw,
        "application/json",
      )
    ).json();
  }
  async put(filename: string, signal?: AbortSignal): Promise<File> {
    return upload(filename, signal, async (digest, stream, size) => {
      const response = await this.#request(
        "PUT",
        "/files/" + digest,
        signal,
        stream,
        "application/octet-stream",
        size,
      );
      await response.body?.cancel();
    });
  }
  async get(
    ref: File,
    destination: string,
    signal?: AbortSignal,
  ): Promise<void> {
    return download(ref, destination, async () => {
      const response = await this.#request(
        "GET",
        `/files/${ref.digest}/${encodeURIComponent(ref.name)}`,
        signal,
      );
      return response.body ?? [];
    });
  }
}
