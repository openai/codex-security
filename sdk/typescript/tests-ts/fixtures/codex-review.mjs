import { appendFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { send } from "./app-server-messages.mjs";

const [transcript, script] = process.argv.slice(2);
const {
  requestError,
  turns,
  stderr,
  exitBeforeReply,
  ephemeral = true,
  earlyTurnId,
} = JSON.parse(script);
const threadId = "review-thread";
let turnNumber = 0;
let turnId;
let messages;
let waitingFor;
if (stderr) process.stderr.write(stderr);

// Wait for a tool response before delivering the next server message.
function emitMessages() {
  while (messages.length) {
    const message = messages.shift();
    if (typeof message === "string") {
      process.stdout.write(message + "\n");
      continue;
    }
    const params = { threadId, ...message.params };
    if (params.turn) params.turn.id ??= turnId;
    else params.turnId ??= turnId;
    send({ ...message, params });
    if (message.id !== undefined) {
      waitingFor = message.id;
      return;
    }
  }
}

for await (const line of createInterface({ input: process.stdin })) {
  appendFileSync(transcript, line + "\n");
  const { id, method } = JSON.parse(line);
  if (exitBeforeReply) process.exit(7);
  if (method === "initialize") send({ id, result: {} });
  else if (method === "account/login/start")
    send({ id, result: { type: "apiKey" } });
  else if (method === "thread/start") {
    if (requestError) send({ id, error: requestError });
    else
      send({
        id,
        result: { thread: { id: threadId, ephemeral, path: null } },
      });
  } else if (method === "turn/start") {
    messages = turns[turnNumber++];
    if (!messages) throw new Error("Unexpected review turn");
    turnId = "turn-" + turnNumber;
    send({
      method: "turn/started",
      params: { threadId, turn: { id: earlyTurnId ?? turnId } },
    });
    send({ id, result: { turn: { id: turnId } } });
    emitMessages();
  } else if (waitingFor !== undefined && id === waitingFor) {
    waitingFor = undefined;
    emitMessages();
  }
}
