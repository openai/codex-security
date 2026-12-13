import { setImmediate } from "node:timers/promises";
import { afterEach, expect, jest, mock, test } from "bun:test";
import {
  hostedScannerHttp,
  type HostedScannerHttpOptions,
  hostedScannerToken,
} from "../src/hosted-scanner-http.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const url = new URL(
  "https://semgrep.dev/api/v1/deployments/example/findings?page=1",
);
function get(options: HostedScannerHttpOptions) {
  return hostedScannerHttp(options).getJson(url, "Bearer synthetic");
}

const now = Date.UTC(2026, 10, 6, 8, 49, 20, 250);
afterEach(() => jest.useRealTimers());

const overlay =
  "hosted scanners resolve caller token overrides using the host's environment casing";
test(overlay, () => {
  if (runTestInSubprocess(import.meta.path, overlay)) return;
  process.env["SEMGREP_APP_TOKEN"] = "synthetic-host-token";
  const environment = Object.create(process.env, {
    Semgrep_App_Token: { value: "synthetic-caller-token", enumerable: true },
  });
  const token = hostedScannerToken(
    environment,
    "SEMGREP_APP_TOKEN",
    undefined,
    url.origin,
  );
  expect(token).toBe(
    process.platform === "win32"
      ? "synthetic-caller-token"
      : "synthetic-host-token",
  );
});

function limited(hint: string, cancel: () => void) {
  return new Response(new ReadableStream({ cancel }), {
    status: 429,
    headers: { "Retry-After": hint },
  });
}

test.each([
  ["010", 10_000, null],
  ["Fri, 06 Nov 2026 08:48:05 GMT", 5_000, "Fri, 06 Nov 2026 08:48:00 GMT"],
  ["Fri, 06 Nov 2026 08:49:30 GMT", 9_750, null],
  ["Friday, 06-Nov-26 08:49:30 GMT", 9_750, "unusable date"],
  ["Fri Nov  6 08:49:30 2026", 9_750, null],
  ["Sunday, 06-Nov-94 08:49:37 GMT", 0, null],
  ["Sat, 31 Dec 2016 23:59:60 GMT", 1000, "Sat, 31 Dec 2016 23:59:59 GMT"],
] as const)(
  "releases the 429 body and waits for Retry-After %s",
  async (hint, delay, serverDate) => {
    jest.useFakeTimers({ now });
    const released = Promise.withResolvers<void>();
    const fetch = mock(async () => Response.json({ complete: true }));
    const response = limited(hint, released.resolve);
    if (serverDate) response.headers.set("Date", serverDate);
    fetch.mockResolvedValueOnce(response);
    const result = get({ fetch });
    await released.promise;
    if (delay > 0) {
      jest.advanceTimersByTime(delay - 1);
      await setImmediate();
      expect(fetch).toHaveBeenCalledTimes(1);
      jest.advanceTimersByTime(1);
    }
    expect(await result).toEqual({ complete: true });
    expect(fetch).toHaveBeenCalledTimes(2);
  },
);

test("retries the same URL when a transport rewrites its request path", async () => {
  const paths: string[] = [];
  const original = url.pathname;
  await get({
    fetch: async (requestUrl) => {
      requestUrl.pathname = `/proxy${requestUrl.pathname}`;
      paths.push(requestUrl.pathname);
      return paths.length === 1
        ? new Response(null, { status: 429, headers: { "Retry-After": "0" } })
        : Response.json({});
    },
  });
  expect(paths).toEqual([`/proxy${original}`, `/proxy${original}`]);
  expect(url.pathname).toBe(original);
});

test.each(["caller", "transport"])(
  "a %s abort during Retry-After prevents the second GET",
  async (mode) => {
    jest.useFakeTimers({ now });
    const caller = new AbortController();
    const transport = new AbortController();
    const released = Promise.withResolvers<void>();
    const fetch = mock(async () => limited("10", released.resolve));
    const result = hostedScannerHttp(
      { fetch, signal: transport.signal },
      caller.signal,
    ).getJson(url, "Bearer synthetic");
    await released.promise;
    const controller = mode === "caller" ? caller : transport;
    controller.abort(new Error("Collection stopped"));
    await expect(result).rejects.toBe(controller.signal.reason);
    jest.advanceTimersByTime(10_000);
    expect(fetch).toHaveBeenCalledTimes(1);
  },
);

test("unusable or long hints and other HTTP errors fail on the first response with raw details", async () => {
  jest.useFakeTimers({ now });
  const detail = "vendor detail: synthetic-token\n\u001b[31mretry later";
  for (const [status, hint] of [
    [429, null],
    [429, "-1"],
    [429, "1.5"],
    [429, "1e0"],
    [429, "0, 1"],
    [429, "11"],
    [429, "9".repeat(400)],
    [429, "Fri, 06 Nov 2026 08:49:31 GMT"],
    [429, "Tuesday, 06-Nov-74 08:49:30 GMT"],
    [429, "2026-11-06"],
    [429, "Fri, 31 Feb 2023 08:49:30 GMT"],
    [429, "Fri, 30 Dec 2016 23:59:60 GMT"],
    [503, "0"],
  ] as const) {
    const fetch = mock(
      async () =>
        new Response(detail, {
          status,
          headers: hint === null ? {} : { "Retry-After": hint },
        }),
    );
    await expect(get({ fetch })).rejects.toThrow(
      `GET ${url.origin}${url.pathname} failed (HTTP ${status})${hint ? `; Retry-After: ${hint}` : ""}: ${detail}`,
    );
    expect(fetch).toHaveBeenCalledTimes(1);
  }
});

test("does not retry a fetch rejection", async () => {
  const error = new TypeError("connection reset");
  const fetch = mock(async () => {
    throw error;
  });
  await expect(get({ fetch })).rejects.toBe(error);
  expect(fetch).toHaveBeenCalledTimes(1);
});

test("bounds a streamed scanner error while retaining its status and diagnostic prefix", async () => {
  const cancel = mock(() => {});
  const prefix = "λ".repeat(32 * 1024);
  const response = new Response(
    new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(prefix + "trailing"));
      },
      cancel,
    }),
    { status: 503 },
  );
  await expect(get({ fetch: async () => response })).rejects.toThrow(
    `failed (HTTP 503): ${prefix}\nShowing the first 65536 bytes`,
  );
  expect(cancel).toHaveBeenCalledTimes(1);
});

test("stops reading at the error byte limit without waiting for another chunk", async () => {
  const cancel = mock(() => {});
  const pull = mock(() => {
    throw new Error("unexpected read past the limit");
  });
  const response = new Response(
    new ReadableStream(
      {
        start(controller) {
          controller.enqueue(new Uint8Array(32 * 1024).fill(97));
          controller.enqueue(new Uint8Array(32 * 1024).fill(98));
        },
        pull,
        cancel,
      },
      { highWaterMark: 0 },
    ),
    { status: 503 },
  );
  await expect(get({ fetch: async () => response })).rejects.toThrow(
    "Showing the first 65536 bytes",
  );
  expect(pull).not.toHaveBeenCalled();
  expect(cancel).toHaveBeenCalledTimes(1);
});

test("an interrupted error body retains the HTTP status, received text and transport cause", async () => {
  const failure = new Error("scanner disconnected");
  let sent = false;
  const response = new Response(
    new ReadableStream<Uint8Array>({
      pull(controller) {
        if (sent) return controller.error(failure);
        sent = true;
        controller.enqueue(new TextEncoder().encode("upstream maintenance"));
      },
    }),
    { status: 502 },
  );
  const error = get({ fetch: async () => response });
  await expect(error).rejects.toMatchObject({
    message: expect.stringMatching(
      /failed \(HTTP 502\): upstream maintenance\n.*scanner disconnected/,
    ),
    cause: failure,
  });
});
