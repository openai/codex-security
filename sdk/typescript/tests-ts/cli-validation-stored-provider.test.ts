import { expect, spyOn, test } from "bun:test";
import * as childProcess from "node:child_process";
import { realpath } from "node:fs/promises";
import { dirname, join } from "node:path";
import { runCodexSkillCommand } from "../src/cli.js";
import { preparePrivateLaunchRoot } from "../src/runtime.js";
import { chatGptTokens } from "./support/chatgpt-credentials.js";
import {
  agentAnswer,
  checkPackage,
  preparePackage,
} from "./support/dependency-cli-fixture.js";
import {
  loopbackCodexEnvironment,
  loopbackModel,
  responseStream,
} from "./support/loopback-model.js";
import { nativeTestTimeoutMs } from "./support/native-request.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const name =
  "stored account validation keeps literal provider headers private in the coordinator and reviewer";
test(
  name,
  async () => {
    if (runTestInSubprocess(import.meta.path, name)) return;
    await using home = await scopedTemporaryDirectory("stored-provider-");
    await using repo = await scopedTemporaryDirectory("subject-");
    preparePackage(repo.path);
    const state = join(home.path, "state");
    const token = "synthetic-private-gateway";
    const managed = join(state, "codex-home");
    await Bun.write(
      join(home.path, "config.toml"),
      "[analytics]\nenabled=false\n",
    );
    await Bun.write(
      join(home.path, "auth.json"),
      JSON.stringify({
        auth_mode: "chatgpt",
        tokens: chatGptTokens,
        last_refresh: new Date().toISOString(),
      }),
    );
    using spawns = spyOn(childProcess, "spawn");
    const requests: string[][] = [];
    const files: string[] = [];
    using server = loopbackModel(async ({ body }, headers) => {
      requests.push([headers.get("authorization")!, headers.get("x-gateway")!]);
      expect(await Bun.file(join(managed, "config.toml")).text()).not.toContain(
        token,
      );
      const args = spawns.mock.calls.findLast(([, args]) =>
        args?.includes("--profile"),
      )?.[1];
      if (args) {
        const link = join(
          managed,
          args[args.indexOf("--profile") + 1] + ".config.toml",
        );
        const target = await realpath(link);
        expect(dirname(target)).toBe(await preparePrivateLaunchRoot([]));
        files.push(link, target);
      }
      const prompt = JSON.parse(body)
        .input.findLast((item: { role: string }) => item.role === "user")
        .content.at(-1).text;
      return responseStream(requests.length, agentAnswer(prompt));
    });
    const config = join(home.path, "project.json");
    await Bun.write(
      config,
      JSON.stringify({
        auth: "chatgpt",
        codex: {
          model: "gpt-5.4-mini",
          model_provider: "fixture",
          model_providers: {
            fixture: {
              name: "Loopback",
              wire_api: "responses",
              requires_openai_auth: true,
              base_url: new URL("/v1", server.url).href,
              http_headers: { "X-Gateway": token },
            },
          },
        },
      }),
    );
    const result = await checkPackage(
      repo.path,
      ["--config", config, "--json"],
      {
        environment: {
          ...loopbackCodexEnvironment(home.path),
          CODEX_SECURITY_STATE_DIR: state,
        },
        onCodex: (args, output, env, prompt) =>
          runCodexSkillCommand(args, output, undefined, env, prompt),
      },
    );
    expect(result.status, result.stderr + result.stdout).toBe(0);
    expect(requests.length).toBeGreaterThanOrEqual(2);
    for (const request of requests)
      expect(request).toEqual(["Bearer " + chatGptTokens.access_token, token]);
    expect(files.length).toBeGreaterThan(0);
    for (const path of files) expect(await Bun.file(path).exists()).toBe(false);
    for (const [, args] of spawns.mock.calls)
      expect(args?.join(" ")).not.toContain(token);
    for await (const path of new Bun.Glob("**/*.{jsonl,log,toml}").scan(
      managed,
    ))
      expect(await Bun.file(join(managed, path)).text(), path).not.toContain(
        token,
      );
    expect(result.stdout + result.stderr).not.toContain(token);
  },
  nativeTestTimeoutMs,
);
