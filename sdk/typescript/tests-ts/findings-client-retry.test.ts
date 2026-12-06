import { responding } from "./support/responses.js";
import { expect, test, mock } from "bun:test";
import { workflowDestination } from "../src/finding-workflow.js";
import {
  FindingsClient,
  type FindingsRequest,
} from "../src/findings-client.js";
import { rejecting } from "./support/errors.js";

const scope = { repositoryId: "synthetic-repository" };
const neighborhood = {
  finding: { findingId: "synthetic" },
  potentialDuplicates: [],
};

function syntheticClient(
  request: FindingsRequest,
  retries?: ConstructorParameters<typeof FindingsClient>[3],
) {
  return new FindingsClient(
    "http://synthetic.test",
    undefined,
    request,
    retries,
  );
}

function clientRecordingDelays(request: FindingsRequest) {
  const delays: number[] = [];
  const client = syntheticClient(request, {
    wait: async (delay) => {
      delays.push(delay);
    },
    random: () => 0,
  });
  return { client, delays };
}

test.each([301, 302, 303, 307, 308])(
  "follows a same-origin HTTP %i with Fetch's method and body",
  async (status) => {
    const controller = new AbortController();
    const request = mock(async (url: URL, init: RequestInit) => {
      expect(init.redirect).toBe("manual");
      expect(init.signal).toBe(controller.signal);
      if (url.pathname.endsWith("/bulk/findings")) {
        return new Response(null, {
          status,
          headers: { Location: Buffer.from("../reçu").toString("latin1") },
        });
      }
      expect(url.href).toBe("https://service.test/v1/re%C3%A7u");
      expect(init.method ?? "GET").toBe(status >= 307 ? "POST" : "GET");
      expect(init.body).toBe(
        status >= 307
          ? JSON.stringify({ findings: [], repositoryId: scope.repositoryId })
          : undefined,
      );
      expect(new Headers(init.headers).get("content-type")).toBe(
        status >= 307 ? "application/json" : null,
      );
      return Response.json([]);
    });
    const client = new FindingsClient(
      "https://service.test",
      controller.signal,
      request,
    );
    await expect(client.publish([], scope.repositoryId)).resolves.toEqual([]);
    expect(request).toHaveBeenCalledTimes(2);
  },
);

test.each(["lookup", "publish", "groups"] as const)(
  "%s stops when a redirect chain leaves the findings service origin",
  async (operation) => {
    const request = mock(async (url: URL, init: RequestInit) => {
      expect(url.origin).toBe("https://service.test");
      expect(init.redirect).toBe("manual");
      return new Response(new ReadableStream(), {
        status: 308,
        headers: {
          "Content-Type": "application/json",
          Location:
            url.pathname === "/next" ? "//service.test:8443/result" : "/next",
        },
      });
    });
    const client = new FindingsClient(
      "https://service.test",
      undefined,
      request,
      { wait: rejecting("Unexpected retry") },
    );
    const result =
      operation === "lookup"
        ? client.potentialDuplicates("synthetic", scope)
        : operation === "publish"
          ? client.publish([], scope.repositoryId)
          : client.storeDedupeGroups([["a", "b"]]);
    await expect(result).rejects.toMatchObject({ status: 308 });
    expect(request).toHaveBeenCalledTimes(2);
  },
);

test.each([
  "Application/JSON; charset=utf-8",
  "Application/vnd.synthetic.findings+JSON; charset=utf-8",
])("lookup retains %s errors", async (mediaType) => {
  const message = "No current embedding exists in the requested repository. 🧪";
  const client = syntheticClient(async () =>
    Response.json(
      { error: "finding_not_indexed", message },
      {
        status: 404,
        headers: { "Content-Type": mediaType },
      },
    ),
  );
  await expect(
    client.potentialDuplicates("synthetic", scope),
  ).rejects.toMatchObject({
    code: "finding_not_indexed",
    status: 404,
    message: expect.stringContaining(message),
  });
});

test("publishing preserves conflict details without retrying", async () => {
  const message = "The finding belongs to another repository.";
  let requests = 0;
  const client = syntheticClient(async () => {
    requests++;
    return Response.json(
      { error: "finding_conflict", message },
      { status: 409 },
    );
  });
  await expect(client.publish([], scope.repositoryId)).rejects.toMatchObject({
    code: "finding_conflict",
    status: 409,
    message: expect.stringContaining(message),
  });
  expect(requests).toBe(1);
});

test("publish preserves cancellation during a JSON error read", async () => {
  const controller = new AbortController();
  const reason = new Error("Synthetic caller cancellation");
  const request = mock(async (_url: URL, init: RequestInit) => {
    expect(init.signal).toBe(controller.signal);
    const response = new Response(null, {
      status: 409,
      headers: { "Content-Type": "application/problem+json" },
    });
    response.json = async () => {
      controller.abort(reason);
      throw new DOMException("Synthetic aborted body read", "AbortError");
    };
    return response;
  });
  const client = new FindingsClient(
    "http://synthetic.test",
    controller.signal,
    request,
  );
  await expect(client.publish([], scope.repositoryId)).rejects.toBe(reason);
  expect(request).toHaveBeenCalledTimes(1);
});

test.each([
  '{"error":"unknown","message":"untrusted text"}',
  '{"error":',
  "null",
  '{"error":"finding_conflict","message":123}',
])(
  "keeps the HTTP diagnostic for a non-contract response: %s",
  async (body) => {
    const client = syntheticClient(
      async () =>
        new Response(body, {
          status: 409,
          headers: { "Content-Type": "application/json" },
        }),
    );
    await expect(client.storeDedupeGroups([["a", "b"]])).rejects.toMatchObject({
      status: 409,
      code: undefined,
      message: "Findings API POST /v1/dedupe-groups failed (HTTP 409).",
    });
  },
);

test("preserves an error code when the service omits a message", async () => {
  const client = syntheticClient(async () =>
    Response.json({ error: "not_found" }, { status: 404 }),
  );
  await expect(client.publish([], scope.repositoryId)).rejects.toMatchObject({
    code: "not_found",
    status: 404,
    message: "Findings API POST /v1/bulk/findings failed (HTTP 404).",
  });
});

test("structured errors preserve retries and Retry-After", async () => {
  let requests = 0;
  const message = "Embedding credentials are unavailable.";
  const { client, delays } = clientRecordingDelays(async () => {
    requests++;
    return Response.json(
      { error: "embedding_unavailable", message },
      { status: 503, headers: { "Retry-After": "12" } },
    );
  });
  await expect(client.storeDedupeGroups([["a", "b"]])).rejects.toMatchObject({
    code: "embedding_unavailable",
    status: 503,
    retryAfter: "12",
    message: expect.stringContaining(message),
  });
  expect(requests).toBe(3);
  expect(delays).toEqual([12000, 12000]);
});

test("lookup retries network and truncated JSON responses within the attempt budget", async () => {
  let requests = 0;
  const { client, delays } = clientRecordingDelays(async () => {
    requests++;
    if (requests === 1) throw new TypeError("fetch failed");
    if (requests === 2) return new Response('{"finding":');
    return Response.json(neighborhood);
  });
  expect(
    (await client.potentialDuplicates("synthetic", scope)).finding.findingId,
  ).toBe("synthetic");
  expect(requests).toBe(3);
  expect(delays).toHaveLength(2);
  expect(delays[1]!).toBeGreaterThan(delays[0]!);
});

test.each([
  [400, 1],
  [401, 1],
  [403, 1],
  [404, 1],
  [409, 1],
  [501, 1],
  [408, 3],
  [429, 3],
  [500, 3],
  [502, 3],
  [503, 3],
  [504, 3],
])("lookup attempts HTTP %i %i times", async (status, attempts) => {
  const request = mock(responding("unavailable", status));
  const { client, delays } = clientRecordingDelays(request);
  await expect(client.potentialDuplicates("synthetic", scope)).rejects.toThrow(
    `HTTP ${status}`,
  );
  expect(request).toHaveBeenCalledTimes(attempts);
  expect(delays).toHaveLength(attempts - 1);
});

test("group write retries the identical payload after a lost acknowledgement", async () => {
  const bodies: unknown[] = [];
  const groups = [["synthetic-a", "synthetic-b"]];
  const client = syntheticClient(
    async (_url, init) => {
      bodies.push(init.body);
      if (bodies.length === 1) throw new TypeError("fetch failed");
      if (bodies.length === 2) return new Response("{", { status: 201 });
      return Response.json({ groups });
    },
    { wait: async () => {} },
  );
  await client.storeDedupeGroups(groups);
  expect(bodies).toEqual(Array(3).fill(JSON.stringify({ groups })));
});

test("cancellation interrupts a pending retry and prevents another request", async () => {
  const controller = new AbortController();
  const observeRequests = mock(responding("busy", 429));
  const client = new FindingsClient(
    "http://synthetic.test",
    controller.signal,
    observeRequests,
    {
      wait: async () => {
        controller.abort("synthetic cancellation");
      },
    },
  );
  await expect(client.potentialDuplicates("synthetic", scope)).rejects.toBe(
    "synthetic cancellation",
  );
  expect(observeRequests).toHaveBeenCalledTimes(1);
});

test.each(["lookup", "publish", "groups"] as const)(
  "%s delivers HTTP failures without waiting for response cleanup",
  async (operation) => {
    const cancel = mock(() => new Promise<void>(() => {}));
    const client = syntheticClient(
      async () => new Response(new ReadableStream({ cancel }), { status: 503 }),
      { wait: async () => {} },
    );
    const result =
      operation === "lookup"
        ? client.potentialDuplicates("synthetic", scope)
        : operation === "publish"
          ? client.publish([], scope.repositoryId)
          : client.storeDedupeGroups([["synthetic-a", "synthetic-b"]]);
    await expect(result).rejects.toThrow("HTTP 503");
    expect(cancel).toHaveBeenCalledTimes(operation === "publish" ? 1 : 3);
  },
);

test.each(["/service?source=example#fragment", "/service/"])(
  "preserves base pathname %s across requests and workflow identity",
  async (path) => {
    const urls: string[] = [];
    const base = `http://synthetic:password@synthetic.test${path}`;
    const client = new FindingsClient(base, undefined, async (url) => {
      urls.push(url.href);
      return Response.json(
        url.pathname.endsWith("bulk/findings") ? [] : neighborhood,
      );
    });
    await client.publish([], scope.repositoryId);
    await client.potentialDuplicates("a/b", scope);
    await client.storeDedupeGroups([["a", "b"]]);
    expect(urls).toEqual([
      "http://synthetic:password@synthetic.test/service/v1/bulk/findings",
      "http://synthetic:password@synthetic.test/service/v1/finding/a%2Fb/potential-duplicates?repositoryId=synthetic-repository",
      "http://synthetic:password@synthetic.test/service/v1/dedupe-groups",
    ]);
    expect(workflowDestination(base)).toBe("http://synthetic.test/service/");
  },
);
