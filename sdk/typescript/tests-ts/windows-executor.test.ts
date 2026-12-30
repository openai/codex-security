import { expect, test } from "bun:test";
import { createInterface } from "node:readline";
import { PassThrough } from "node:stream";
import { relayWindowsExecutor } from "../src/windows-executor.js";
import { withCredentialHomeLock } from "../src/runtime.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

function peer() {
  const input = new PassThrough();
  const output = new PassThrough();
  const lines = createInterface({ input: output })[Symbol.asyncIterator]();
  return {
    input,
    output,
    send: (line: string) => input.write(line + "\n"),
    read: async () => (await lines.next()).value,
  };
}

test("Windows executors share native startup across clients without waiting for tool exit or replaying failed spawns", async () => {
  await using home = await scopedTemporaryDirectory("windows-exec-");
  const a = peer(),
    b = peer(),
    first = peer(),
    second = peer();
  const running = [
    relayWindowsExecutor(home.path, a, first),
    relayWindowsExecutor(home.path, b, second),
  ];
  try {
    const launch =
      '{"id":1,"method":"process/start","params":{"processId":"one"}}';
    a.send(launch);
    expect(await first.read()).toBe(launch);
    const fs =
      '{"id":"2","method":"fs/readFile","params":{"sandbox":{},"path":"AGENTS.md"}}';
    b.send(launch);
    const stop =
      '{"id":4,"method":"process/terminate","params":{"processId":"one"}}';
    b.send(stop);

    // Neither a server callback with the same ID nor an unrelated reply
    // acknowledges the launch. Full-duplex traffic must still flow.
    const callback = '{"id":1,"method":"networkPolicy/decide","params":{}}';
    first.send(callback);
    expect(await a.read()).toBe(callback);
    const answer = '{"id":1,"result":{}}';
    a.send(answer);
    expect(await first.read()).toBe(answer);
    const read =
      '{"id":3,"method":"process/read","params":{"seq":9223372036854775807}}';
    b.send(read);
    expect(await second.read()).toBe(read);
    first.send('{"id":3,"result":{}}');
    expect(await a.read()).toBe('{"id":3,"result":{}}');

    first.send(answer);
    expect(await a.read()).toBe(answer);
    expect(await second.read()).toBe(launch);
    expect(await second.read()).toBe(stop);
    second.send(answer);
    expect(await b.read()).toBe(answer);
    b.send(fs);
    expect(await second.read()).toBe(fs);
    second.send('{"id":"2","error":{"message":"denied"}}');
    expect(await b.read()).toContain("denied");
    b.send(launch);
    expect(await second.read()).toBe(launch);
    const failed =
      '{"id":1,"error":{"message":"CreateProcessWithLogonW failed: 1326","data":{"kind":"spawnFailed"}}}';
    second.send(failed);
    expect(await b.read()).toBe(failed);
    b.send(fs);
    expect(await second.read()).toBe(fs);
    // Disconnect during a request without ever receiving a response.
  } finally {
    a.input.end();
    b.input.end();
    await Promise.all(running);
    first.input.end();
    second.input.end();
  }
  await withCredentialHomeLock(home.path, async () => {});
});

test("Windows logon lock is released if the executor disconnects during a blocked write", async () => {
  await using home = await scopedTemporaryDirectory("windows-exec-");
  const client = peer();
  const input = new PassThrough();
  const output = new PassThrough({ highWaterMark: 1 });
  const blocked = new Promise<void>((resolve) =>
    output.once("readable", () => resolve()),
  );
  const running = relayWindowsExecutor(home.path, client, { input, output });
  client.send('{"id":1,"method":"process/start"}');
  await blocked;
  output.destroy();
  await running;
  client.input.end();
  input.end();
  await withCredentialHomeLock(home.path, async () => {});
});
