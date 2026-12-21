import type { Session } from "../server.ts";
import {
  KanbanError,
  type Request,
  type OperationResults,
  type Ticket,
} from "../types.ts";

class Markup {
  readonly #value: string;
  constructor(value: string) {
    this.#value = value;
  }
  toString() {
    return this.#value;
  }
}
type Value = string | number | boolean | Markup | null | undefined | Value[];
function escape(value: Value): string {
  if (Array.isArray(value)) return value.map(escape).join("");
  if (value instanceof Markup) return value.toString();
  if (value == null || typeof value === "boolean") return "";
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("\r", "&#13;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/** Only markup composed by this tag bypasses HTML escaping. */
export function markup(
  strings: TemplateStringsArray,
  ...values: Value[]
): Markup {
  return new Markup(
    strings.reduce((s, part, i) => s + part + escape(values[i]), ""),
  );
}
export type { Markup };
export function call<K extends keyof OperationResults>(
  s: Session,
  op: K,
  request: Request,
): OperationResults[K] {
  return s.dispatch(op, request) as OperationResults[K];
}
export function missing(): never {
  throw new KanbanError(404, "Page not found");
}
export const boardPath = (id?: string) =>
  "/boards/" + encodeURIComponent(id ?? "");
export const ticketPath = (board: string, id: string) =>
  boardPath(board) + "/tickets/" + encodeURIComponent(id);
export function offset(url: URL, key: string) {
  const n = Number(url.searchParams.get(key));
  return Number.isSafeInteger(n) && n > 0 ? n : 0;
}
export function query(url: URL, key: string, value: string | number) {
  const p = new URLSearchParams(url.search);
  p.set(key, String(value));
  return "?" + p;
}
export function pager(
  url: URL,
  key: string,
  size: number,
  more: boolean,
  label: string,
  cls = "pagination",
) {
  const n = offset(url, key);
  return (
    (n > 0 || more) &&
    markup`<nav class="${cls}" aria-label="${label} pages">${n > 0 && markup`<a href="${query(url, key, Math.max(0, n - size))}">← Previous</a>`} ${more && markup`<a rel="next" href="${query(url, key, n + size)}">Next →</a>`}</nav>`
  );
}
export const refresh = markup`<button class="button secondary" type="button" data-refresh>↻ Refresh</button>`;
export const submit = (label: string, style = "primary") =>
  markup`<button class="button ${style}" type="submit">${label}</button><span class="form-status" role="status"></span>`;
export const closeDialog = markup`<button class="icon-button" type="button" data-close aria-label="Close">×</button>`;
export function badge(t: Ticket) {
  const status = t.closed
    ? "Closed"
    : t.claim_id
      ? "Running"
      : t.hold
        ? "Needs attention"
        : t.status;
  return markup`<span class="badge ${t.hold ? "attention" : status.toLowerCase()}">${status}</span>`;
}
export const timer = (t: Ticket) =>
  t.claim_id &&
  markup`<time data-started="${t.started}" datetime="${t.started}">${t.started}</time>`;
