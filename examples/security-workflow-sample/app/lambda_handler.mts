import { createDatabase } from "./data.mts";
import { routeRequest } from "./server.mts";

type Event = {
  requestContext?: { http?: { method?: string } };
  rawPath?: string;
  rawQueryString?: string;
  headers?: Record<string, string>;
};

export function handler(event: Event) {
  const headers = { "content-type": "application/json" };
  if ((event.requestContext?.http?.method ?? "GET") !== "GET")
    return {
      statusCode: 405,
      headers,
      body: JSON.stringify({ error: "method not allowed" }),
    };
  const path =
    (event.rawPath ?? "/") +
    (event.rawQueryString ? "?" + event.rawQueryString : "");
  const authorization =
    Object.entries(event.headers ?? {}).findLast(
      ([name]) => name.toLowerCase() === "authorization",
    )?.[1] ?? "";
  const db = createDatabase();
  try {
    const [statusCode, body] = routeRequest(path, authorization, db);
    return { statusCode, headers, body: JSON.stringify(body) };
  } finally {
    db.close();
  }
}
