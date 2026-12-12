import { fileURLToPath } from "node:url";
import { expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { relativePatchPath } from "../src/patch-byte-path.js";

const key = (path: string) => Buffer.from(path).toString("latin1");

test("native Node resolves filesystem spelling and Windows path aliases", () => {
  execFileSync("node", [
    "--experimental-strip-types",
    fileURLToPath(
      new URL("./fixtures/patch-byte-path-node.ts", import.meta.url),
    ),
  ]);
});

test.each(["linux", "darwin"] as const)(
  "%s retains distinct raw-byte names",
  (platform) => {
    const raw = Buffer.concat([
      Buffer.from("/repo/name-"),
      Buffer.from([0xff]),
    ]).toString("latin1");
    const unicode = key("/repo/name-\ufffd");
    expect(relativePatchPath(key("/repo"), raw, platform)).toBe(
      Buffer.concat([Buffer.from("name-"), Buffer.from([0xff])]).toString(
        "latin1",
      ),
    );
    expect(relativePatchPath(raw, unicode, platform)).not.toBe("");
    expect(
      relativePatchPath(key("/repo/RÉPO"), key("/repo/répo"), platform),
    ).toBe(key("../répo"));
  },
);
