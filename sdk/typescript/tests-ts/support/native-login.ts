import assert from "node:assert/strict";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { once } from "node:events";
import { rename, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { json } from "node:stream/consumers";
import { chatGptTokens } from "./chatgpt-credentials.ts";

// Native Codex replaces the complete file when it saves a login.
export async function signIn(
  path: string,
  token = "token-1",
  day = 1,
  account = "one",
) {
  const saved = path + ".new";
  const login = {
    auth_mode: "chatgpt",
    tokens: { ...chatGptTokens, refresh_token: token, account_id: account },
    last_refresh: new Date(Date.now() + (day - 1) * 86400000).toISOString(),
  };
  await writeFile(saved, JSON.stringify(login), { mode: 0o600 });
  await rename(saved, path);
}

type OpenStdio = (child: ChildProcessWithoutNullStreams) => {
  lines: AsyncIterable<string>;
  send(message: object): void;
  sendRequest(id: number, method: string, params: object): void;
  close(): Promise<void>;
};

/** Renew synthetic logins using native Codex and single-use tokens. */
export async function nativeLogin(command: string, open: OpenStdio) {
  let token = 1;
  const attempts: string[] = [];
  const accounts = ["one", "two"].map((id) => ({
    id,
    workspace_backend_origin: "https://workspace.invalid",
    account_routing_override: "NO_CONSTRAINT",
  }));
  const server = createServer(async (req, res) => {
    if (req.url?.startsWith("/backend-api/wham/accounts/check"))
      return res.end(JSON.stringify({ accounts }));
    if (req.url !== "/token") return res.writeHead(404).end();
    const { refresh_token } = (await json(req)) as typeof chatGptTokens;
    attempts.push(refresh_token);
    if (refresh_token !== `token-${token}`)
      return res
        .writeHead(401)
        .end('{"error":{"code":"refresh_token_reused"}}');
    res.end(
      JSON.stringify({ ...chatGptTokens, refresh_token: `token-${++token}` }),
    );
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const url = `http://127.0.0.1:${address.port}`;
  const args = [
    "app-server",
    "-c",
    `chatgpt_base_url="${url}/backend-api"`,
    "-c",
    `openai_base_url="${url}"`,
  ];

  async function renew(home: string, afterLoading?: () => Promise<void>) {
    const env = {
      PATH: process.env["PATH"],
      HOME: home,
      CODEX_HOME: home,
      CODEX_REFRESH_TOKEN_URL_OVERRIDE: `${url}/token`,
    };
    const codex = open(spawn(command, args, { env }));
    try {
      const clientInfo = { name: "login-test", version: "0" };
      codex.sendRequest(1, "initialize", { clientInfo });
      for await (const line of codex.lines) {
        const { id, error } = JSON.parse(line);
        assert.equal(error, undefined);
        if (id === 2) return;
        if (id !== 1) continue;
        await afterLoading?.();
        codex.send({ method: "initialized" });
        codex.sendRequest(2, "account/read", { refreshToken: true });
      }
      assert.fail("Codex exited before answering account/read");
    } finally {
      await codex.close();
    }
  }
  return { attempts, renew, close: () => void server.close() };
}
