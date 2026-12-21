import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { copyFile, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createInterface } from "node:readline";
import { once } from "node:events";
import { newId } from "../../src/kanban/types.ts";
import sources from "../../src/kanban/ui/asset-list.json" with { type: "json" };

test(
  "standalone CLI works outside the plugin checkout",
  { timeout: 60_000 },
  async (t) => {
    const dir = await mkdtemp(join(tmpdir(), "kanban-cli-"));
    const signal = t.signal;
    const bin = join(dir, "kanban.cjs");
    let server: ReturnType<typeof spawn> | undefined;
    t.after(async () => {
      if (
        server &&
        server.pid &&
        server.exitCode === null &&
        server.signalCode === null
      ) {
        const done = once(server, "exit");
        server.kill();
        await done;
      }
      await rm(dir, { recursive: true, force: true });
    });
    await copyFile(
      new URL("../../.preview/mcp/kanban.cjs", import.meta.url),
      bin,
    );
    const env = {
      ...process.env,
      NODE_PATH: "",
      KANBAN_TOKEN: "operator",
      KANBAN_VIEWER_TOKEN: "",
      KANBAN_URL: "",
      KANBAN_EMPLOYEE_ORIGIN: "",
    };
    const opts = { cwd: dir, env, signal };
    server = spawn(
      process.execPath,
      [bin, "serve", "--listen", "127.0.0.1:0"],
      { cwd: dir, env, stdio: ["ignore", "ignore", "pipe"] },
    );
    const child = server;
    const url = await new Promise<string>((resolve, reject) => {
      const lines: string[] = [];
      createInterface(child.stderr!).on("line", (line) => {
        const match = /^Kanban listening on (http:\S+)/.exec(line);
        if (match) resolve(match[1]);
        else lines.push(line);
      });
      child.once("error", reject);
      child.once("exit", () =>
        reject(new Error(lines.join("\n") || "Server exited before listening")),
      );
    });
    env.KANBAN_URL = url;
    for (const [path, source] of Object.entries(sources)) {
      const result = await fetch(url + "/assets/" + path, {
        headers: { Authorization: "Bearer operator" },
        signal,
      });
      assert.equal(result.status, 200, path);
      const expected = await readFile(
        new URL("../../" + source, import.meta.url),
      );
      assert.ok(expected.equals(Buffer.from(await result.arrayBuffer())), path);
    }
    function invoke(args: string[], input = "") {
      return new Promise<string>((resolve, reject) => {
        const child = execFile(
          process.execPath,
          [join(dir, "kanban.cjs"), ...args],
          opts,
          (err, stdout, stderr) => {
            if (err) reject(new Error(stderr || err.message));
            else resolve(stdout);
          },
        );
        child.stdin?.end(input);
      });
    }
    const cli = async (args: string[], input?: string) =>
      JSON.parse(await invoke(args, input));
    const def =
      "name: Example\nstages:\n  - name: Review\n    prompt: Check the evidence.\n  - name: Done\n    final: true\n";
    await writeFile(join(dir, "board.yaml"), def);
    // A pre-existing CLI receipt must still replay after moving the store.
    const receipt =
      '{"request_id":"first-save","board":{"name":"Example","stages":[{"name":"Review","prompt":"Check the evidence."},{"name":"Done","final":true}]},"ticket":{"title":"","assignment":"","stage":""},"from":"0001-01-01T00:00:00Z","to":"0001-01-01T00:00:00Z"}';
    const existing = await cli(["rpc", "board-save"], receipt);
    const b = await cli([
      "board-save",
      "--file",
      "board.yaml",
      "--request-id",
      "first-save",
    ]);
    assert.deepEqual(b, existing);
    await writeFile(join(dir, "typo.yaml"), def.replace("final", "fianl"));
    await assert.rejects(
      invoke(["board-save", "--file", "typo.yaml"]),
      /fianl/,
    );
    const scope = ["--board", b.id];
    assert.equal((await cli(["board", ...scope])).name, "Example");
    await cli(["template-save", "--name", "Sample", ...scope, "--expected=1"]);
    assert.deepEqual(await cli(["templates"]), ["Sample"]);
    const copy = await cli([
      "board-create",
      "--template",
      "Sample",
      "--name",
      "Copy",
    ]);
    assert.notEqual(copy.id, b.id);
    const attachment = await cli(["upload", "--file", "board.yaml"]);
    const create = [
      "create",
      ...scope,
      "--stage",
      "Review",
      "--title",
      "Read the policy",
      "--assignment",
      "-",
      "--file",
      "board.yaml",
      "--request-id",
      newId(),
    ];
    const text = "\n# Policy\n\nInterpret **as Markdown**.\n";
    const ticket = await cli(create, text);
    assert.deepEqual(await cli(create, text), ticket);
    assert.equal(ticket.assignment, text);
    assert.deepEqual(ticket.files, [attachment]);
    await invoke([
      "download",
      "--digest",
      attachment.digest,
      "--file",
      "saved",
    ]);
    assert.equal(await readFile(join(dir, "saved"), "utf8"), def);
    const ticketScope = [...scope, "--ticket", ticket.id];
    const renamed = await cli([
      "edit",
      ...ticketScope,
      "--expected",
      "1",
      "--title=Renamed",
    ]);
    assert.equal(renamed.title, "Renamed");
    await assert.rejects(
      invoke(["edit", ...ticketScope, "--expected", "1", "--title", "Stale"]),
      /current revision 2/,
    );
    assert.equal(renamed.assignment, text);
    assert.deepEqual(renamed.files, [attachment]);
    const historical = await cli(["show", ...ticketScope, "--revision", "1"]);
    assert.equal(historical.ticket.title, "Read the policy");
    assert.equal(
      (
        await cli(
          ["rpc", "find"],
          JSON.stringify({ board_id: b.id, search: "Renamed" }),
        )
      ).length,
      1,
    );
    await assert.rejects(
      invoke(["board-delete", ...scope, "--name", "Example"]),
      /--expected/,
    );
    await cli([
      "board-delete",
      ...scope,
      "--name",
      "Example",
      "--expected",
      "1",
    ]);
    assert.deepEqual(
      (await cli(["boards"])).map((b: { name: string }) => b.name),
      ["Copy"],
    );
    await assert.rejects(
      invoke(["find", ...scope, "--unknown"]),
      /Unexpected argument/,
    );
    assert.match(await invoke(["help", "edit"]), /--depends/);
  },
);
