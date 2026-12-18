import { parentPort, workerData } from "node:worker_threads";
import { Store } from "../../src/kanban/store.ts";
import type { Request } from "../../src/kanban/types.ts";

const { dir, op, request, gate, count } = workerData as {
  dir: string;
  op: "claim" | "board-save";
  request: Request;
  gate: Int32Array;
  count: number;
};

function waitForPeers(index: number) {
  if (Atomics.add(gate, index, 1) + 1 === count) Atomics.notify(gate, index);
  let ready: number;
  while ((ready = Atomics.load(gate, index)) < count)
    Atomics.wait(gate, index, ready);
}

// Race both the catalog opens and the subsequent requests.
waitForPeers(0);
const store = new Store(dir);
let id;
try {
  waitForPeers(1);
  id = store.dispatch(op, request).id;
} finally {
  store.close();
}
parentPort!.postMessage(id);
