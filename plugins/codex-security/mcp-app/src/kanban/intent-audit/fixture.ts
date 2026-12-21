import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";

export const callers = ["src/desk.mjs", "src/kiosk.mjs"] as const;
export const policy = "SECURITY.md";
export const sink = "src/labels.mjs";
export const paths = [policy, ...callers, sink] as const;
export const hash = (value: string | Buffer) =>
  createHash("sha256").update(value).digest("hex");

// Both the review inventory and the scripted outcomes describe these bytes.
export const pin =
  "9e236c4b9faec8c3709326fee5a9d0e8311c8b3c65fb1d6e882206e5921898d1";

export async function readFixture(pluginRoot: string) {
  const dir = join(pluginRoot, "examples/intent-audit/fixture");
  const found = (await readdir(dir, { recursive: true }))
    .map((p) => p.replaceAll("\\", "/"))
    .filter((p) => p !== "src")
    .sort();
  if (JSON.stringify(found) !== JSON.stringify(paths))
    throw new Error("Expected the shipped photo pickup fixture in " + dir);
  const files = await Promise.all(
    paths.map(async (path) => {
      const bytes = await readFile(join(dir, path));
      return { path, digest: hash(bytes), text: bytes.toString("utf8") };
    }),
  );
  const actual = hash(JSON.stringify(files.map((f) => [f.path, f.digest])));
  if (actual !== pin)
    throw new Error(
      `Photo pickup source changed. Expected ${pin}, got ${actual}.`,
    );
  return { dir, files };
}
export type Fixture = Awaited<ReturnType<typeof readFixture>>;

export function locate<P extends (typeof paths)[number]>(
  { files }: Fixture,
  citation: { path: P; quote: string },
) {
  const { path, quote } = citation;
  const file = files.find((f) => f.path === path);
  const offset = file?.text.indexOf(quote) ?? -1;
  if (
    !file ||
    !quote.trim() ||
    offset < 0 ||
    offset !== file.text.lastIndexOf(quote)
  )
    throw new Error(
      `Expected a unique verbatim quote in ${path}. Received ${JSON.stringify(quote)}.`,
    );
  const start = file.text.slice(0, offset).split("\n").length;
  const end = file.text
    .slice(0, offset + quote.trimEnd().length)
    .split("\n").length;
  return {
    path,
    start,
    end,
    quote,
    sha256: hash(quote),
    fileSha256: file.digest,
  };
}
