import { expect, spyOn, test } from "bun:test";
import { jsonLines } from "../src/json-lines.js";
import { PassThrough } from "node:stream";
import { text } from "node:stream/consumers";
import * as sandbox from "../src/windows-sandbox.js";
import { relayWindowsExecutor } from "../src/windows-executor.js";
import { withCredentialHomeLock } from "../src/runtime.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

function pipes() {
  return { input: new PassThrough(), output: new PassThrough() };
}

function peer() {
  const { input, output } = pipes();
  const lines = jsonLines(output)[Symbol.asyncIterator]();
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
    const callback =
      '{"id":1,"method":"networkPolicy/decide","params":{"text":"one\u2028two"}}';
    first.send(callback);
    expect(await a.read()).toBe(callback);
    const answer = '{"id":1,"result":{"text":"one\u2029two"}}';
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

test.each(["client", "server"] as const)(
  "forwards buffered Windows executor messages at %s EOF",
  async (side) => {
    await using home = await scopedTemporaryDirectory("windows-exec-");
    const client = pipes();
    const server = pipes();
    const [sender, receiver] =
      side === "client" ? [client, server] : [server, client];
    const running = relayWindowsExecutor(home.path, client, server);
    const messages = '{"id":1,"result":{}}\n{"id":2,"result":{"text":"last"}}';
    sender.input.end(messages);
    await running;
    receiver.input.end();
    expect(await text(receiver.output.end())).toBe(messages + "\n");
  },
);

test("Windows executor input EOF interrupts a blocked write", async () => {
  await using home = await scopedTemporaryDirectory("windows-exec-");
  const client = pipes();
  const server = {
    input: new PassThrough(),
    output: new PassThrough({ highWaterMark: 1 }),
  };
  const running = relayWindowsExecutor(home.path, client, server);
  // A full pipe read can pause the input before its final chunk and EOF.
  const message = '{"id":1,"method":"process/read"}'.padEnd(2047) + "\n";
  client.input.write(message.repeat(32));
  client.input.end("{}\n");
  await running;
  server.input.end();
  expect(await text(server.output.end())).toBe(message);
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

const start =
  '{"id":7,"method":"process/start","params":{"processId":"p","sandbox":{"permissions":"original"},"argv":["synthetic"],"seq":9223372036854775807}}';
const rejected =
  '{"id":7,"error":{"code":-32603,"message":"CreateProcessWithLogonW failed: 1326","data":{"kind":"spawnFailed"}}}';
const fsRead =
  '{"id":7,"method":"fs/readFile","params":{"sandbox":{},"path":"AGENTS.md"}}';
const fsFailed =
  '{"id":7,"error":{"code":-32603,"message":"fs sandbox helper failed with status exit code: 1: windows sandbox failed: CreateProcessWithLogonW failed: 1326"}}';

async function withRelay(
  check: (
    client: ReturnType<typeof peer>,
    server: ReturnType<typeof peer>,
  ) => Promise<void>,
) {
  await using home = await scopedTemporaryDirectory("windows-recovery-");
  const client = peer();
  const server = peer();
  const running = relayWindowsExecutor(home.path, client, server);
  try {
    await check(client, server);
  } finally {
    client.input.end();
    await running;
    server.input.end();
  }
}

test("repeated rotations retry only rejected native logons, retaining the original permissions and one response", async () => {
  using wait = spyOn(sandbox, "waitForWindowsSetup").mockResolvedValue(true);
  await withRelay(async (client, server) => {
    for (const [request, error] of [
      [start, rejected],
      [fsRead, fsFailed],
    ] as const) {
      client.send(request);
      expect(await server.read()).toBe(request);
      for (let i = 0; i < 2; i++) {
        server.send(error);
        // A failed launch must stay internal until recovery finishes.
        const next = await server.read();
        expect(next).toBe(request);
      }
      const ok = '{"id":7,"result":{"ok":true}}';
      server.send(ok);
      expect(await client.read()).toBe(ok);
    }
  });
  expect(wait).toHaveBeenCalledTimes(4);
});

test("logon recovery stops at the retry limit, on lockout, and for ambiguous or mutating operations", async () => {
  using wait = spyOn(sandbox, "waitForWindowsSetup").mockResolvedValue(true);
  await withRelay(async (client, server) => {
    client.send(start);
    for (let i = 0; i < 3; i++) {
      expect(await server.read()).toBe(start);
      server.send(rejected);
    }
    expect(await client.read()).toBe(rejected);
    expect(wait).toHaveBeenCalledTimes(2);
    for (const [request, error] of [
      [start, rejected.replace("1326", "1909")],
      [start, rejected.replace("spawnFailed", "sandboxPreparation")],
      [start, rejected.replace("-32603", "-32602")],
      [
        start,
        rejected.replace("CreateProcess", "child reported CreateProcess"),
      ],
      [
        start,
        '{"id":7,"result":{"message":"CreateProcessWithLogonW failed: 1326"}}',
      ],
      [fsRead.replace("readFile", "writeFile"), fsFailed],
      [fsRead.replace("readFile", "open"), fsFailed],
    ] as const) {
      client.send(request);
      expect(await server.read()).toBe(request);
      server.send(error);
      expect(await client.read()).toBe(error);
    }
    expect(wait).toHaveBeenCalledTimes(2);
    wait.mockResolvedValueOnce(false);
    client.send(start);
    expect(await server.read()).toBe(start);
    server.send(rejected);
    expect(await client.read()).toBe(rejected);
    expect(wait).toHaveBeenCalledTimes(3);
  });
});

test("termination during recovery and process activity prevent redispatch", async () => {
  const waiting = Promise.withResolvers<void>();
  using wait = spyOn(sandbox, "waitForWindowsSetup").mockImplementation(
    async (_, signal) => {
      waiting.resolve();
      await new Promise<void>((resolve) =>
        signal.addEventListener("abort", () => resolve(), { once: true }),
      );
      return false;
    },
  );
  await withRelay(async (client, server) => {
    client.send(start);
    expect(await server.read()).toBe(start);
    server.send(rejected);
    await waiting.promise;
    const stop =
      '{"id":8,"method":"process/terminate","params":{"processId":"p"}}';
    client.send(stop);
    expect(await server.read()).toBe(stop);
    expect(await client.read()).toBe(rejected);
    client.send(start);
    expect(await server.read()).toBe(start);
    const output =
      '{"method":"process/output","params":{"processId":"p","seq":1}}';
    server.send(output);
    expect(await client.read()).toBe(output);
    server.send(rejected);
    expect(await client.read()).toBe(rejected);
    expect(wait).toHaveBeenCalledTimes(1);
  });
});
