import { expect, test } from "bun:test";
import {
  cloudPublishUrl,
  DEFAULT_CLOUD_BASE_URL,
} from "../src/cloud-endpoint.js";

function publishUrl(value: string) {
  return cloudPublishUrl({ CODEX_SECURITY_CLOUD_PUBLISH_URL: value });
}

test("blank overrides fall back to the default endpoint", () => {
  expect(publishUrl("   ")).toBe(`${DEFAULT_CLOUD_BASE_URL}/cli/findings`);
});

test("returns the validated endpoint, preserving encoded path delimiters", () => {
  expect(publishUrl(" https://CLOUD.example.test:443/%23a%3Fb ")).toBe(
    "https://cloud.example.test/%23a%3Fb",
  );
});

test.each(["localhost", "127.1.2.3", "[::1]"])(
  "accepts loopback HTTP for %s",
  (host) => {
    const url = `http://${host}:8080/publish`;
    expect(publishUrl(url)).toBe(url);
  },
);

test.each([
  "http://cloud.example.test/publish",
  "https://user:secret@cloud.example.test/publish",
  "https://cloud.example.test/publish?token=1",
  "https://cloud.example.test/publish#fragment",
  "https://cloud.example.test/publish?",
  "https://cloud.example.test/publish#",
  "ftp://cloud.example.test/publish",
  "not a url",
])("rejects invalid override %s", (url) => {
  expect(() => publishUrl(url)).toThrow("CODEX_SECURITY_CLOUD_PUBLISH_URL");
});
