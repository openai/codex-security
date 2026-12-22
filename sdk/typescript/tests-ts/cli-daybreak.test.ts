import { expect, test } from "bun:test";
import {
  appServerCyberAccessProgram,
  preferredPatchModel,
} from "../src/cli-daybreak.js";
import type { JsonObject } from "../src/config.js";

type Request = Parameters<typeof appServerCyberAccessProgram>[4];

function select(
  request: Request,
  config: JsonObject = {},
  provider = "openai",
) {
  return appServerCyberAccessProgram(
    config,
    "selected-model",
    provider,
    "selected-thread",
    request,
  );
}

const cliFlag = { name: "cli_daybreak", enabled: true };
const keyFlag = { name: "api_key_cyber_access_programs", enabled: true };

function withFeatures(request: Request, apiKeyGate = true): Request {
  return (method, params) =>
    method === "experimentalFeature/list"
      ? Promise.resolve({
          data: [cliFlag, { ...keyFlag, enabled: apiKeyGate }],
        })
      : request(method, params);
}

function catalog(
  programs?: readonly string[],
  model = "selected-model",
): JsonObject {
  return {
    data: [
      {
        model,
        ...(programs && { availableAccessPrograms: { cyber: [...programs] } }),
      },
    ],
  };
}

test.each([
  [false, "gpt-6-sol", "gpt-6-sol"],
  [true, "gpt-6.3-astra", "gpt-6-astra"],
] as const)(
  "multi-pass respects Blue while selecting by Red availability (%p)",
  async (red, solver, reviewer) => {
    const config = { model_reasoning_effort: "high" };
    const request: Request = async (_, params): Promise<JsonObject> =>
      params["cursor"]
        ? catalog(red ? ["daybreakRed"] : ["standard"])
        : {
            data: ["gpt-6-sol", "gpt-6.3-astra", "gpt-6-astra"].map(
              (model) => ({
                model,
                supportedReasoningEfforts: [{ reasoningEffort: "high" }],
                availableAccessPrograms: { cyber: ["daybreakBlue"] },
              }),
            ),
            nextCursor: "next",
          };
    const choose = async (role: "solver" | "behavior") =>
      (await preferredPatchModel(config, "daybreakBlue", request, role))
        .entry?.["model"];
    expect(await choose("solver")).toBe(solver);
    expect(await choose("behavior")).toBe(reviewer);
    config.model_reasoning_effort = "unsupported";
    expect(await choose("behavior")).toBeUndefined();
  },
);

test("prefers Blue for the selected hidden model on a later catalog page", async () => {
  const program = await select(
    withFeatures(async (method, params): Promise<JsonObject> => {
      if (method === "account/read" && params["refreshToken"] === false)
        return { account: { type: "apiKey" } };
      if (method !== "model/list" || !params["includeHidden"])
        return { data: [] };
      if (params["cursor"] === "next-page")
        return catalog(["standard", "daybreakRed", "daybreakBlue"]);
      return {
        ...catalog(["daybreakRed"], "other-model"),
        nextCursor: "next-page",
      };
    }),
    { daybreak: true, features: { cli_daybreak: false } },
  );
  expect(program).toBe("daybreakBlue");
});

test.each([
  [true, "apiKey", true, ["daybreakRed"], "daybreakRed"],
  [false, "apiKey", false, ["standard"], undefined],
  [false, "chatgpt", false, ["standard"], "standard"],
  [false, "apiKey", true, ["daybreakBlue"], undefined],
  [true, "apiKey", true, [], undefined],
  [true, "apiKey", true, undefined, undefined],
] as const)(
  "selects from native programs for daybreak=%p account=%s enabled=%p programs=%j",
  async (daybreak, account, gate, programs, expected) => {
    const request = withFeatures(
      async (method) =>
        method === "account/read"
          ? { account: { type: account } }
          : catalog(programs),
      gate,
    );
    expect(
      await select(request, {
        daybreak,
        features: { api_key_cyber_access_programs: !gate },
      }),
    ).toBe(expected);
  },
);

test("leaves the program unset when the selected model is absent", async () => {
  const request = withFeatures(async (method) =>
    method === "account/read"
      ? { account: { type: "apiKey" } }
      : catalog(["daybreakBlue"], "other-model"),
  );
  expect(await select(request, { daybreak: true })).toBeUndefined();
});

test("uses the thread's effective API-key gate from the second feature page", async () => {
  const program = await select(
    async (method, params): Promise<JsonObject> => {
      if (method === "experimentalFeature/list") {
        if (params["threadId"] !== "selected-thread") return { data: [] };
        if (params["cursor"] === "api-key-page") return { data: [keyFlag] };
        return { data: [cliFlag], nextCursor: "api-key-page" };
      }
      if (method === "account/read") return { account: { type: "apiKey" } };
      return catalog(["standard"]);
    },
    { features: { api_key_cyber_access_programs: false } },
  );
  expect(program).toBe("standard");
});

test("managed feature disable supersedes raw Daybreak settings for programs and patch models", async () => {
  const request: Request = async (method, params): Promise<JsonObject> => {
    if (method !== "experimentalFeature/list") throw Error(method);
    if (params["cursor"] === "second")
      return { data: [{ ...cliFlag, enabled: false }] };
    return { data: [keyFlag], nextCursor: "second" };
  };
  const config = { daybreak: true, features: { cli_daybreak: true } };
  expect(await select(request, config, "custom")).toBeUndefined();
  expect(await preferredPatchModel(config, undefined, request)).toEqual({
    reason: "Codex did not confirm Daybreak is enabled",
  });
});

test("rejects Daybreak with a custom provider only when enabled", async () => {
  const request = withFeatures(async (method) => {
    throw Error(method);
  });
  expect(await select(request, {}, "custom")).toBeUndefined();
  await expect(select(request, { daybreak: true }, "custom")).rejects.toThrow(
    "Daybreak requires the OpenAI model provider",
  );
});

test("distinguishes a signed-out account from an incompatible model", async () => {
  const config = { daybreak: true };
  await expect(
    select(
      withFeatures(async () => ({ account: null })),
      config,
    ),
  ).rejects.toThrow(
    "Daybreak requires a signed-in ChatGPT account or an OpenAI API key",
  );
  const request = withFeatures(async (method) =>
    method === "account/read"
      ? { account: { type: "apiKey" } }
      : catalog(["standard"]),
  );
  await expect(select(request, config)).rejects.toThrow(
    "Daybreak is unavailable for model selected-model",
  );
});

test("surfaces feature and account diagnostics, tolerates a failed catalog", async () => {
  const failure = new Error("native failure detail");
  const fail = async () => {
    throw failure;
  };
  await expect(select(fail)).rejects.toBe(failure);
  await expect(select(withFeatures(fail), { daybreak: true })).rejects.toBe(
    failure,
  );
  expect(await select(withFeatures(fail))).toBeUndefined();
});
