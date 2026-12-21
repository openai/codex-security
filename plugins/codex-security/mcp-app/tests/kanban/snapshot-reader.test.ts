import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { link, mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { z } from "zod";
import {
  serveSnapshot,
  connect,
  auth,
  probe,
  type Endpoint,
} from "./fixtures/snapshot-client.ts";
import { temporaryDirectory } from "../support/temporary-directories.ts";

const hash = (bytes: string | Buffer) =>
  createHash("sha256").update(bytes).digest("hex");
const read = z.strictObject({
  path: z.string(),
  text: z.string(),
  start: z.number(),
  end: z.number(),
  sha256: z.string(),
  rangeSha256: z.string(),
  startByte: z.number(),
  endByte: z.number(),
  nextOffset: z.number().nullable(),
});
const list = z.strictObject({
  paths: z.array(z.string()),
  next: z.string().nullable(),
});
const search = z.strictObject({
  matches: z.array(z.strictObject({ path: z.string(), line: z.number() })),
  next: z.string().nullable(),
});

test(
  "worker source tools over a pool’s loopback endpoint",
  { timeout: 60_000 },
  async (t) => {
    const root = await temporaryDirectory("source-tools-", true);
    let client: Awaited<ReturnType<typeof connect>>["client"] | undefined,
      server: Endpoint | undefined;
    t.after(async () => {
      try {
        try {
          await client?.close();
        } finally {
          await server?.close();
        }
      } finally {
        await rm(root, { recursive: true, force: true, maxRetries: 10 });
      }
    });
    const workspace = join(root, "workspace"),
      source = join(workspace, "source");
    await mkdir(source, { recursive: true });

    const privateText = "Control sample kept outside the snapshot";
    const inside = (p: string) => join(source, p);
    const outside = join(root, "private.txt");
    await writeFile(outside, privateText);

    const lines = [
      "\uFEFF// consent\r\n",
      "// 世界\n",
      "return '📷';\r\n",
      "done",
    ];
    const code = lines.join("");
    const huge = '📷\t"中\\'.repeat(8_000) + "\r\n";
    const numbered = Array.from(
      { length: 205 },
      (_, i) => "pkg/" + String(i).padStart(3, "0") + ".js",
    );
    const match = "find('.*')";
    const bodies: Record<string, string | Buffer> = {
      "text/写真.ts": code,
      "text/empty": "",
      "text/lf": "\n",
      "text/long.ts": "intro\n" + huge + "done",
      "pkg-other/more.js": match,
      "changed/example.ts": "before",
      "binary/file": Buffer.from([0x65, 0x80]),
    };
    for (const [i, name] of numbered.entries())
      bodies[name] =
        i < 150 ? "nothing to see\n" : "before\n" + match + "\n" + match;

    const db = new DatabaseSync(join(workspace, "snapshot.sqlite3"));
    try {
      db.exec(
        "CREATE TABLE files(path TEXT PRIMARY KEY, oid TEXT NOT NULL) WITHOUT ROWID; BEGIN",
      );
      const insert = db.prepare("INSERT INTO files VALUES (?, ?)");
      function pin(path: string, value: string | Buffer) {
        const oid = createHash(path === "text/写真.ts" ? "sha256" : "sha1")
          .update("blob " + Buffer.byteLength(value) + "\0")
          .update(value)
          .digest("hex");
        insert.run(path, oid);
      }
      for (const [name, body] of Object.entries(bodies)) {
        await mkdir(dirname(inside(name)), { recursive: true });
        await writeFile(inside(name), body);
        pin(name, body);
      }
      // A matching hash alone does not make a link a snapshot file.
      for (const name of ["hard/file", "leaf/file", "parent/private.txt"])
        pin(name, privateText);
      db.exec("COMMIT");
    } finally {
      db.close();
    }
    await writeFile(inside("pkg/unlisted.js"), match);
    await mkdir(inside("hard"));
    await link(outside, inside("hard/file"));
    await symlink(root, inside("parent"), "junction");
    if (process.platform !== "win32") {
      await mkdir(inside("leaf"));
      await symlink(outside, inside("leaf/file"));
    }

    const endpoint = (server = await serveSnapshot(workspace));
    assert.equal(new URL(endpoint.url).hostname, "127.0.0.1");
    const { client: reader, call } = await connect(endpoint);
    client = reader;
    async function denied(name: string, args: Record<string, unknown>) {
      const result = await reader.callTool({ name, arguments: args });
      assert.equal(result.isError, true, name + " " + JSON.stringify(args));
      assert.ok(!JSON.stringify(result).includes(privateText));
    }

    await t.test(
      "source is accessible only through this pool’s authenticated loopback endpoint",
      async (sub) => {
        const other = await serveSnapshot(workspace);
        sub.after(() => other.close());
        const bearer = auth(endpoint.token),
          path = "text/写真.ts";
        const ok = await probe(endpoint, bearer, path);
        assert.equal(ok.status, 200);
        assert.ok(ok.body.includes(hash(code)));
        const cases: Record<string, string>[] = [
          {},
          auth("incorrect"),
          auth(other.token),
          { ...bearer, Host: "elsewhere.invalid" },
          { ...bearer, Origin: "https://elsewhere.invalid" },
        ];
        for (const headers of cases) {
          const { status, body } = await probe(endpoint, headers, path);
          assert.ok(status >= 400 && status < 500);
          assert.ok(
            !body.includes(hash(code)) &&
              !body.includes("世界") &&
              !body.includes(endpoint.token),
          );
        }
      },
    );
    await t.test(
      "concurrent workers using the same request IDs get their own bytes",
      async (sub) => {
        const worker = await connect(endpoint);
        sub.after(() => worker.client.close());
        const [codePage, lfPage] = await Promise.all([
          call("read_source", { path: "text/写真.ts" }, read),
          worker.call("read_source", { path: "text/lf" }, read),
        ]);
        assert.equal(codePage.text, code);
        assert.equal(lfPage.text, "\n");
      },
    );
    await t.test("a worker gets only the three read tools", async () => {
      const { tools, nextCursor } = await reader.listTools();
      assert.deepEqual(tools.map((x) => x.name).sort(), [
        "list_source",
        "read_source",
        "search_source",
      ]);
      assert.equal(nextCursor, undefined);
      await denied("run_codex_security_example_audit", {});
    });
    await t.test(
      "line ranges preserve original UTF-8 bytes and file-relative offsets",
      async () => {
        const path = "text/写真.ts",
          expected = lines.slice(1, 3).join(""),
          startByte = Buffer.byteLength(lines[0]!);
        assert.deepEqual(
          await call("read_source", { path, start: 2, end: 3 }, read),
          {
            path,
            text: expected,
            start: 2,
            end: 3,
            sha256: hash(code),
            rangeSha256: hash(expected),
            startByte,
            endByte: startByte + Buffer.byteLength(expected),
            nextOffset: null,
          },
        );
        assert.equal((await call("read_source", { path }, read)).text, code);
        assert.equal(
          (await call("read_source", { path, start: 4 }, read)).text,
          "done",
        );
        for (const [name, text, end] of [
          ["empty", "", 0],
          ["lf", "\n", 1],
        ] as const) {
          const path = "text/" + name;
          assert.deepEqual(await call("read_source", { path }, read), {
            path,
            text,
            start: 1,
            end,
            sha256: hash(text),
            rangeSha256: hash(text),
            startByte: 0,
            endByte: end,
            nextOffset: null,
          });
        }
        await denied("read_source", { path: "binary/file" });
        for (const interval of [
          { start: 0 },
          { start: 3, end: 2 },
          { start: 5 },
          { offset: -1 },
          { offset: 1 },
        ])
          await denied("read_source", { path, ...interval });
      },
    );
    await t.test(
      "a long line can be read and verified through its final byte",
      async () => {
        const path = "text/long.ts",
          chunks: string[] = [];
        const rangeSha256 = hash(huge),
          sha256 = hash(bodies[path]!);
        let offset = 0;
        for (;;) {
          const page = await call(
            "read_source",
            { path, start: 2, end: 2, offset },
            read,
          );
          assert.equal(page.sha256, sha256);
          assert.equal(page.rangeSha256, rangeSha256);
          assert.equal(page.start, 2);
          assert.equal(page.end, 2);
          assert.ok(page.text.length > 0);
          assert.equal(page.startByte, 6 + offset);
          offset += Buffer.byteLength(page.text);
          assert.equal(page.endByte, 6 + offset);
          chunks.push(page.text);
          if (page.nextOffset === null) break;
          assert.equal(page.nextOffset, offset);
        }
        assert.ok(chunks.length > 1);
        assert.ok(
          chunks.join("") === huge,
          "resumed bytes differ from the selected line",
        );
      },
    );

    await t.test(
      "pagination covers the entire directory, including matches beyond an empty search page",
      async () => {
        function advance(after: string, next: string | null) {
          assert.ok(next === null || next > after);
          return next;
        }
        const listed: string[] = [];
        let cursor: string | null = "";
        do {
          const page: z.infer<typeof list> = await call(
            "list_source",
            { directory: "pkg", after: cursor || undefined },
            list,
          );
          listed.push(...page.paths);
          cursor = advance(cursor, page.next);
        } while (cursor !== null);
        assert.deepEqual(listed, numbered);
        const hits: { path: string; line: number }[] = [];
        cursor = "";
        do {
          const page: z.infer<typeof search> = await call(
            "search_source",
            { directory: "pkg", text: match, after: cursor || undefined },
            search,
          );
          if (!cursor) {
            assert.deepEqual(page.matches, []);
            assert.ok(page.next);
          }
          hits.push(...page.matches);
          cursor = advance(cursor, page.next);
        } while (cursor !== null);
        assert.deepEqual(
          hits,
          numbered.slice(150).map((path) => ({ path, line: 2 })),
        );
      },
    );

    await t.test(
      "workers cannot read outside source or enumerate other directories",
      async () => {
        for (const path of [
          "../snapshot.sqlite3",
          "../../private.txt",
          "pkg/../../../private.txt",
          outside,
          "..\\..\\private.txt",
          "C:\\private.txt",
          "pkg/unlisted.js",
        ])
          await denied("read_source", { path });
        for (const directory of ["..", "pkg/../../..", root, "..\\.."]) {
          await denied("list_source", { directory });
          await denied("search_source", { directory, text: "sample" });
        }
        for (const name of ["list_source", "search_source"])
          await denied(name, {
            directory: "pkg",
            after: "../../private.txt",
            ...(name === "search_source" && { text: "sample" }),
          });
      },
    );
    await t.test(
      "read and search enforce file identity on every request",
      async () => {
        assert.equal(
          (await call("read_source", { path: "changed/example.ts" }, read))
            .text,
          "before",
        );
        await writeFile(inside("changed/example.ts"), privateText);
        for (const path of [
          "changed/example.ts",
          "hard/file",
          "parent/private.txt",
          ...(process.platform === "win32" ? [] : ["leaf/file"]),
        ]) {
          await denied("read_source", { path });
          await denied("search_source", {
            directory: path.split("/")[0],
            text: "sample",
          });
        }
      },
    );
  },
);
