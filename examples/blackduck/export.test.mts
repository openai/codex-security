import assert from "node:assert/strict";
import { test } from "node:test";
import { exportBom } from "./export.mts";

const env = {
  BLACKDUCK_URL: "https://scanner.example.test/hub/",
  BLACKDUCK_PROJECT_ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  BLACKDUCK_VERSION_ID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
  BLACKDUCK_TOKEN: "example",
};
const api = env.BLACKDUCK_URL + "api/";
const href =
  api +
  "projects/" +
  env.BLACKDUCK_PROJECT_ID +
  "/versions/" +
  env.BLACKDUCK_VERSION_ID +
  "/vulnerable-bom-components";
const media = "application/vnd.blackducksoftware.bill-of-materials-6+json";

function exportPages(pages: unknown[]) {
  let offset = 0;
  return exportBom(env, async (url, options) => {
    assert.equal(options?.redirect, "error");
    const headers = new Headers(options?.headers);
    if (options?.method === "POST") {
      assert.equal(url, api + "tokens/authenticate");
      assert.equal(headers.get("authorization"), "token example");
      return Response.json({ bearerToken: "session" });
    }
    assert.equal(headers.get("authorization"), "Bearer session");
    assert.equal(headers.get("accept"), media);
    assert.equal(url, href + "?offset=" + offset + "&limit=250");
    assert.ok(offset < pages.length);
    return Response.json(pages[offset++], {
      headers: { "Content-Type": media + "; charset=utf-8" },
    });
  });
}

const first = { _meta: { href }, items: [{ a: 1, b: 2 }], totalCount: 2 };
const last = {
  _meta: { href: href + "?offset=1" },
  items: [{ c: 3 }],
  totalCount: 2,
};

test("exports an authenticated complete BOM in page order", async () => {
  assert.deepEqual(await exportPages([first, last]), {
    _meta: { href },
    totalCount: 2,
    items: [...first.items, ...last.items],
  });
});

test("refuses ambiguous, inconsistent and repeated pages", async () => {
  for (const [page, reason] of [
    [
      { ...last, _meta: { href: "https://other.example.test/bom" } },
      /different Black Duck collection/,
    ],
    [
      { ...last, _meta: { href: href + "?offset=1&offset=1" } },
      /ambiguous offset/,
    ],
    [{ ...last, _meta: { href, links: [{ rel: "next" }] } }, /next link/],
    [{ ...last, totalCount: 3 }, /changed/],
    [{ ...last, items: [] }, /Incomplete/],
    [{ ...last, items: [{ b: 2, a: 1 }] }, /Repeated row/],
  ] as const)
    await assert.rejects(exportPages([first, page]), reason);
});
