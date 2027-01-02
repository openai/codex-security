import { legacyFindings } from "./plugin-root.js";
import { expect, mock, test } from "bun:test";
import { workflowDestination } from "../src/finding-workflow.js";
import {
  FindingsClient,
  type FindingsRequest,
} from "../src/findings-client.js";

const example = (await legacyFindings()).findings[0]!;
const findings = ["a", "b"].map((findingId) => ({ ...example, findingId }));
const repositoryId = "repo+1";
const groups = [["a", "b"]];
const neighborhood = {
  finding: findings[0]!,
  potentialDuplicates: [findings[1]!],
};
const origin = "https://service.test";

function service(...responses: (Response | Error)[]) {
  const controller = new AbortController();
  const request = mock<FindingsRequest>(async () => {
    const result = responses.shift();
    if (!result) throw new Error("Unexpected findings request");
    if (result instanceof Error) throw result;
    return result;
  });
  const wait = mock(async (_ms: number) => {});
  const client = new FindingsClient(origin, controller.signal, request, {
    wait,
    random: () => 0.25,
  });
  return {
    controller,
    request,
    wait,
    delays: () => wait.mock.calls.map(([ms]) => ms),
    lookup: () => client.potentialDuplicates("a", { repositoryId }),
    publish: () => client.publish(findings, repositoryId),
    store: () => client.storeDedupeGroups(groups),
  };
}
const acknowledgement = () => Response.json(["b", "a"]);
function redirect(status: number, location: string) {
  return new Response(null, { status, headers: { Location: location } });
}

test.each([
  [301, "GET"],
  [302, "GET"],
  [303, "GET"],
  [307, "POST"],
  [308, "POST"],
] as const)(
  "HTTP %d follows a relative UTF-8 Location with %s",
  async (status, method) => {
    const f = service(
      redirect(status, Buffer.from("../reçu").toString("latin1")),
      acknowledgement(),
    );
    expect(await f.publish()).toEqual(["b", "a"]);
    const [url, init] = f.request.mock.calls[1]!;
    expect(url.href).toBe("https://service.test/v1/re%C3%A7u");
    expect(init.method ?? "GET").toBe(method);
    const type = new Headers(init.headers).get("content-type");
    if (method === "POST") {
      expect(type).toBe("application/json");
      expect(JSON.parse(String(init.body))).toEqual({ findings, repositoryId });
    } else {
      expect(type).toBeNull();
      expect(init.body).toBeUndefined();
    }
    for (const [, options] of f.request.mock.calls) {
      expect(options.redirect).toBe("manual");
      expect(options.signal).toBe(f.controller.signal);
    }
  },
);

test.each([
  ["lookup", "//service.test:8443/result"],
  ["publish", "http://service.test/result"],
  ["store", "https://other.test/result"],
] as const)(
  "%s stops before a second redirect to %s",
  async (operation, location) => {
    const cancel = mock(() => new Promise<void>(() => {}));
    const f = service(
      redirect(307, "/next"),
      new Response(new ReadableStream({ cancel }), {
        status: 308,
        headers: { Location: location, "Content-Type": "application/json" },
      }),
    );
    await expect(f[operation]()).rejects.toMatchObject({
      status: 308,
      message: expect.stringContaining("leaves the configured service origin"),
    });
    expect(f.request.mock.calls.map(([, options]) => options.redirect)).toEqual(
      ["manual", "manual"],
    );
    expect(f.request.mock.calls[1]![0].href).toBe(origin + "/next");
    expect(cancel).toHaveBeenCalledTimes(1);
    expect(f.wait).not.toHaveBeenCalled();
  },
);

test("bulk acknowledgements match each occurrence even when IDs repeat", async () => {
  const submitted = [...findings, findings[0]!];
  const publish = (receipt: string[]) =>
    new FindingsClient(origin, undefined, async () =>
      Response.json(receipt),
    ).publish(submitted, repositoryId);
  expect(await publish(["b", "a", "a"])).toEqual(["b", "a", "a"]);
  await expect(publish(["b", "b", "a"])).rejects.toThrow("did not acknowledge");
});

test("bulk acknowledgements use the IDs sent before an in-flight edit", async () => {
  const publish = (acknowledged: string) => {
    const finding = { ...example, findingId: "original" };
    const client = new FindingsClient(origin, undefined, async (_, options) => {
      const sent = JSON.parse(String(options.body));
      expect(sent.findings[0].findingId).toBe("original");
      finding.findingId = "edited";
      return Response.json([acknowledged]);
    });
    return client.publish([finding], repositoryId);
  };

  await expect(publish("edited")).rejects.toThrow("did not acknowledge");
  expect(await publish("original")).toEqual(["original"]);
});

test("publishing permits 20 redirects and refuses the 21st", async () => {
  const chain = Array.from({ length: 20 }, () => redirect(308, "/next"));
  expect(await service(...chain, acknowledgement()).publish()).toEqual([
    "b",
    "a",
  ]);
  const loop = service(...chain, redirect(308, "/loop"), acknowledgement());
  await expect(loop.publish()).rejects.toThrow(
    "Too many findings service redirects",
  );
  expect(loop.request).toHaveBeenCalledTimes(21);
});

test("an abort before publication prevents dispatch to a custom transport", async () => {
  const f = service(acknowledgement());
  const reason = new Error("canceled");
  f.controller.abort(reason);
  await expect(f.publish()).rejects.toBe(reason);
  expect(f.request).not.toHaveBeenCalled();
});

test("an abort during redirect cleanup prevents forwarding the request", async () => {
  const f = service();
  f.request.mockResolvedValueOnce(
    new Response(
      new ReadableStream({
        cancel() {
          f.controller.abort("stopped");
        },
      }),
      {
        status: 307,
        headers: { Location: "/next" },
      },
    ),
  );
  await expect(f.publish()).rejects.toBe("stopped");
  expect(f.request).toHaveBeenCalledTimes(1);
});

test.each([
  ["lookup", 404, "finding_not_indexed", "Application/JSON ; charset=utf-8"],
  [
    "publish",
    409,
    "finding_conflict",
    "Application/vnd.synthetic.findings+JSON; charset=utf-8",
  ],
  ["store", 400, "invalid_request", "application/problem+json"],
] as const)(
  "%s preserves a structured HTTP %d error in %s (%s)",
  async (operation, status, code, media) => {
    const message = "Evidence unavailable 🧪";
    const f = service(
      Response.json(
        { error: code, message },
        { status, headers: { "Content-Type": media } },
      ),
    );
    await expect(f[operation]()).rejects.toMatchObject({
      code,
      status,
      message:
        operation === "lookup"
          ? expect.stringMatching(
              /HTTP 404.*Import the finding with its repositoryId.*Evidence unavailable 🧪/,
            )
          : expect.stringContaining(message),
    });
    expect(f.request).toHaveBeenCalledTimes(1);
  },
);

test("publishing returns the caller's abort reason when a JSON error body is interrupted", async () => {
  const body = Response.json(null, {
    status: 409,
    headers: { "Content-Type": "application/problem+json" },
  });
  const f = service(body);
  const reason = new Error("stopped");
  body.json = async () => {
    f.controller.abort(reason);
    throw new DOMException("body interrupted", "AbortError");
  };
  await expect(f.publish()).rejects.toBe(reason);
});

test.each([
  ['{"error":', undefined],
  ["null", undefined],
  ['{"error":"constructor","message":"private"}', undefined],
  ['{"error":"unknown","message":"private"}', undefined],
  ['{"error":"finding_conflict","message":123}', undefined],
  ['{"error":"finding_conflict"}', "finding_conflict"],
  ['{"error":"finding_conflict","extra":"private"}', "finding_conflict"],
])(
  "uses the HTTP diagnostic for JSON without a valid message (%s)",
  async (body, code) => {
    const f = service(
      new Response(body, {
        status: 409,
        headers: { "Content-Type": "application/json" },
      }),
    );
    await expect(f.store()).rejects.toMatchObject({
      status: 409,
      code,
      message: "Findings API POST /v1/dedupe-groups failed (HTTP 409).",
    });
  },
);

test("a group write honors the structured service delay through exhaustion", async () => {
  const failure = () =>
    Response.json(
      { error: "embedding_unavailable", message: "No credentials" },
      { status: 503, headers: { "Retry-After": "12" } },
    );
  const f = service(failure(), failure(), failure());
  await expect(f.store()).rejects.toMatchObject({
    code: "embedding_unavailable",
    status: 503,
    retryAfter: "12",
    message: expect.stringContaining("No credentials"),
  });
  expect(f.delays()).toEqual([12000, 12000]);
});

test("a group write replays the same payload after lost and truncated acknowledgements", async () => {
  const f = service(
    new TypeError("lost reply"),
    new Response("{", { status: 201 }),
    Response.json({ groups }),
  );
  await f.store();
  expect(
    f.request.mock.calls.map(([, init]) => JSON.parse(String(init.body))),
  ).toEqual([{ groups }, { groups }, { groups }]);
});

test("lookup accepts the requested singleton and its source context", async () => {
  const singleton = {
    finding: findings[0]!,
    potentialDuplicates: [],
    repositoryIds: { a: [repositoryId] },
    sourceSnapshots: {
      a: { repositoryId, revision: "abc", snapshotDigest: null },
    },
  };
  expect(await service(Response.json(singleton)).lookup()).toEqual(singleton);
});

test.each([
  {
    body: { finding: findings[1], potentialDuplicates: [] },
    reason: "different finding",
  },
  {
    body: { ...neighborhood, potentialDuplicates: [{ findingId: "b" }] },
    reason: "invalid neighborhood",
  },
  {
    body: { ...neighborhood, repositoryIds: { a: "repo" } },
    reason: "invalid neighborhood",
  },
  {
    body: { ...neighborhood, repositoryIds: { ["__proto__"]: 123 } },
    reason: "invalid neighborhood",
  },
  {
    body: { ...neighborhood, sourceSnapshots: { ["__proto__"]: false } },
    reason: "invalid neighborhood",
  },
])(
  "lookup rejects $reason without retrying (case %#)",
  async ({ body, reason }) => {
    const f = service(Response.json(body));
    await expect(f.lookup()).rejects.toThrow(reason);
    expect(f.request).toHaveBeenCalledTimes(1);
    expect(f.wait).not.toHaveBeenCalled();
  },
);

test("lookup recovers on its last attempt after a lost connection and truncated JSON", async () => {
  const f = service(
    new TypeError("network"),
    new Response('{"finding":'),
    Response.json(neighborhood),
  );
  expect(await f.lookup()).toEqual(neighborhood);
  expect(f.delays()).toEqual([1250, 2500]);
});

test("absolute Retry-After uses the service clock on each response", async () => {
  const busy = (date: string, retryAfter: string) =>
    new Response(null, {
      status: 429,
      headers: { Date: date, "Retry-After": retryAfter },
    });
  const f = service(
    busy("Sat, 01 Jan 2000 00:00:00 GMT", "Sat, 01 Jan 2000 00:00:12 GMT"),
    busy("Fri, 01 Jan 2100 00:00:00 GMT", "Fri, 01 Jan 2100 00:00:07 GMT"),
    Response.json(neighborhood),
  );
  expect(await f.lookup()).toEqual(neighborhood);
  expect(f.delays()).toEqual([12_000, 7_000]);
});

test.each([
  ["later", "0.5"],
  ["1e6", "0x100"],
  ["12.5", "+60"],
])(
  "invalid Retry-After values %s and %s preserve the jittered backoff",
  async (first, second) => {
    const busy = (value: string) =>
      new Response(null, { status: 429, headers: { "Retry-After": value } });
    const f = service(busy(first), busy(second), Response.json(neighborhood));
    expect(await f.lookup()).toEqual(neighborhood);
    expect(f.delays()).toEqual([1250, 2500]);
  },
);

test.each([
  [401, 1],
  [403, 1],
  [501, 1],
  [408, 3],
  [500, 3],
  [502, 3],
  [504, 3],
])("HTTP %d permits %d lookup attempts", async (status, count) => {
  const f = service();
  f.request.mockResolvedValue(new Response(null, { status }));
  await expect(f.lookup()).rejects.toThrow("HTTP " + status);
  expect(f.request).toHaveBeenCalledTimes(count);
  expect(f.wait).toHaveBeenCalledTimes(count - 1);
});

test("a retry delay that finishes after cancellation cannot start another lookup", async () => {
  const f = service(new Response(null, { status: 429 }));
  f.wait.mockImplementationOnce(async () => f.controller.abort("stopped"));
  await expect(f.lookup()).rejects.toBe("stopped");
  expect(f.request).toHaveBeenCalledTimes(1);
});

test.each([
  ["lookup", 3],
  ["publish", 1],
  ["store", 3],
] as const)(
  "%s releases all %d gateway bodies without waiting for cleanup",
  async (operation, count) => {
    const cancel = mock(() => new Promise<void>(() => {}));
    const f = service();
    f.request.mockImplementation(
      async () => new Response(new ReadableStream({ cancel }), { status: 503 }),
    );
    await expect(f[operation]()).rejects.toThrow("HTTP 503");
    expect(cancel).toHaveBeenCalledTimes(count);
  },
);

test.each(
  [{ ids: ["a", "b"] }, ["a"], ["a", "a"], ["a", "c"], ["a", "b", "a"]].map(
    (receipt) => ({ receipt }),
  ),
)(
  "rejects an incomplete or foreign publication receipt $receipt",
  async ({ receipt }) => {
    const f = service(Response.json(receipt));
    await expect(f.publish()).rejects.toThrow(
      "did not acknowledge all published finding IDs",
    );
    expect(f.request).toHaveBeenCalledTimes(1);
  },
);

test.each(["/service?source=example#fragment", "/service/ "])(
  "retains the base path %s on every endpoint and strips credentials from workflow state",
  async (path) => {
    const encoded = {
      ...neighborhood,
      finding: { ...example, findingId: "a/b" },
    };
    const f = service(
      acknowledgement(),
      Response.json(encoded),
      Response.json(encoded),
      Response.json({}),
    );
    const base = "https://user:password@service.test" + path;
    const client = new FindingsClient(base, undefined, f.request);
    await client.publish(findings, repositoryId);
    await client.potentialDuplicates("a/b", { repositoryId });
    await client.potentialDuplicates("a/b", { allRepositories: true });
    await client.storeDedupeGroups([]);
    await client.storeDedupeGroups(groups);
    expect(f.request.mock.calls.map(([url]) => url.href)).toEqual([
      "https://user:password@service.test/service/v1/bulk/findings",
      "https://user:password@service.test/service/v1/finding/a%2Fb/potential-duplicates?repositoryId=repo%2B1",
      "https://user:password@service.test/service/v1/finding/a%2Fb/potential-duplicates?allRepositories=true",
      "https://user:password@service.test/service/v1/dedupe-groups",
    ]);
    expect(workflowDestination(base)).toBe("https://service.test/service/");
  },
);
