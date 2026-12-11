import { expect, test } from "bun:test";
import type { FrozenDependencyAdvisory } from "../src/exploitability/advisory.js";
import type { DependencyPackage } from "../src/exploitability/package.js";
import { lookupLeadSources } from "../src/lead-source.js";

const revision = "a".repeat(40);
const patch = "b".repeat(40);
const github = "https://github.com/example/codec";
const api = "https://api.github.com/repos/example/codec";
const raw = `https://raw.githubusercontent.com/example/codec/${revision}/`;
const npm = { ecosystem: "npm", name: "@example/codec" };
const registry = "https://registry.npmjs.org/%40example%2Fcodec/1.2.3";
const release = {
  name: npm.name,
  version: "1.2.3",
  repository: { url: "git+" + github + ".git" },
  gitHead: revision,
};

function advisory(pkg: DependencyPackage): FrozenDependencyAdvisory {
  return {
    id: "CVE-2099-9191",
    url: "https://example.invalid",
    affected: [{ package: pkg, versions: ["1.2.3"] }],
  };
}

function replay(records: Record<string, unknown>) {
  const calls: string[] = [];
  const fetcher = async (url: string, init: RequestInit) => {
    if (init.credentials !== "omit" || init.redirect !== "error")
      throw Error("Unsafe fetch");
    calls.push(url);
    const body = records[url];
    if (body === undefined) return new Response(null, { status: 404 });
    return typeof body === "string" ? new Response(body) : Response.json(body);
  };
  return { calls, fetcher };
}

test("a patch supplies filenames, the release supplies bytes and a missing file does not stop the lookup", async () => {
  const commit = `${api}/commits/${patch}`;
  const { fetcher, calls } = replay({
    [registry]: release,
    [commit]: {
      sha: patch,
      files: [
        { filename: "test/guard.ts" },
        { filename: "examples/decoder.ts" },
        { filename: "../elsewhere.ts" },
        { filename: "src/new.ts" },
        { filename: "src/guard.ts", previous_filename: "src/parser.ts" },
      ],
    },
    [raw + "src/parser.ts"]: "export function parse() {}",
  });
  const record = advisory(npm);
  record.body = `See [the parser](${github}/blob/main/lib/src/parser.ts#L3).`;
  record.references = [
    { type: "FIX", url: github + "/commit/" + patch },
    { type: "FIX", url: "https://example.invalid/commit/" + patch },
  ];
  const files = await lookupLeadSources(
    npm,
    "1.2.3",
    [record],
    undefined,
    fetcher,
  );
  expect(calls).toEqual([
    registry,
    commit,
    raw + "src/new.ts",
    raw + "src/parser.ts",
    raw + "lib/src/parser.ts",
  ]);
  expect(files).toEqual([
    {
      url: raw + "src/parser.ts",
      revisionUrl: registry,
      path: "src/parser.ts",
      commit: revision,
      content: "export function parse() {}",
    },
  ]);
});

test("release, repository and package identities must match", async () => {
  const record = advisory(npm);
  record.body = github + "/blob/main/src/decode.ts";
  const { fetcher, calls } = replay({});
  for (const [name, version] of [
    [npm.name, "1.2.4"],
    ["@example/private", "1.2.3"],
    [npm.name, "1.2.3+internal"],
  ] as const)
    expect(
      await lookupLeadSources(
        { ...npm, name },
        version,
        [record],
        undefined,
        fetcher,
      ),
    ).toEqual([]);
  expect(calls).toEqual([]);
  for (const fields of [
    { name: "unrelated" },
    { version: "1.2.4" },
    { repository: { url: "https://github.com.example.invalid/example/codec" } },
    { gitHead: "main" },
  ]) {
    const bad = replay({ [registry]: { ...release, ...fields } });
    expect(
      await lookupLeadSources(npm, "1.2.3", [record], undefined, bad.fetcher),
    ).toEqual([]);
    expect(bad.calls).toEqual([registry]);
  }
});

test("Go receiver hints use the versioned public module's origin", async () => {
  const pkg = { ecosystem: "Go", name: "example.org/codec" };
  const record = advisory(pkg);
  record.affected[0]!.ecosystem_specific = {
    imports: [{ path: pkg.name + "/wire", symbols: ["Reader.Decode"] }],
  };
  const revisionUrl =
    "https://proxy.golang.org/example.org/codec/@v/v1.2.3.info";
  const { calls, fetcher } = replay({
    [revisionUrl]: {
      Version: "v1.2.3",
      Origin: {
        VCS: "git",
        URL: github,
        Hash: revision,
        Subdir: "modules/codec",
      },
    },
    [raw + "modules/codec/wire/reader.go"]: "func (r Reader) Decode() {}",
  });
  const files = await lookupLeadSources(
    pkg,
    "v1.2.3",
    [record],
    undefined,
    fetcher,
  );
  expect(files[0]?.revisionUrl).toBe(revisionUrl);
  expect(calls).toEqual([revisionUrl, raw + "modules/codec/wire/reader.go"]);
});

test("PyPI checks project identity at the exact tag before looking for referenced files", async () => {
  const pkg = { ecosystem: "PyPI", name: "example-codec" };
  const record = advisory(pkg);
  record.references = [{ type: "PACKAGE", url: github }];
  record.body = "Check `codec/input.py:12` before parsing.";
  const revisionUrl = api + "/git/ref/tags/1.2.3";
  for (const name of ["example_codec", "other"]) {
    const { fetcher } = replay({
      [revisionUrl]: {
        ref: "refs/tags/1.2.3",
        object: { type: "commit", sha: revision },
      },
      [raw + "pyproject.toml"]: `[project]\nname="${name}"\n`,
      [raw + "codec/input.py"]: "def parse(): pass",
    });
    const sources = await lookupLeadSources(
      pkg,
      "1.2.3",
      [record],
      undefined,
      fetcher,
    );
    expect(sources.length).toBe(name === "other" ? 0 : 1);
  }
});

test("cancellation during lookup propagates", async () => {
  const controller = new AbortController();
  await expect(
    lookupLeadSources(
      npm,
      "1.2.3",
      [advisory(npm)],
      controller.signal,
      async () => {
        controller.abort(new Error("stop"));
        throw new Error("interrupted");
      },
    ),
  ).rejects.toThrow("stop");
});
