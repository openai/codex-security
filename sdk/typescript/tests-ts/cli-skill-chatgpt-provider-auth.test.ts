import { expect, test } from "bun:test";
import { parse as parseToml, stringify } from "smol-toml";
import { inlineToml, type JsonObject } from "../src/config.js";
import { runProviderSkill } from "./support/cli-provider-authentication.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const envKey =
  process.platform === "win32" ? "gateway_api_key" : "GATEWAY_API_KEY";
const bearer = { experimental_bearer_token: "SYNTHETIC_FALLBACK_KEY" };
const key = { env_key: envKey };
const provider = {
  name: "Synthetic gateway",
  base_url: "https://gateway.example.test/v1",
  wire_api: "responses",
};

test.each([
  ["validate", "override", { ...key, ...bearer, requires_openai_auth: false }],
  ["validate", "ambient", { ...key, ...bearer, requires_openai_auth: false }],
  ["patch", "ambient", { ...key, requires_openai_auth: true }],
  ["verify-fix", "profile", bearer],
] as const)(
  "%s uses stored ChatGPT auth instead of gateway credentials from %s",
  async (command, source, credentials) => {
    await using temp = await scopedTemporaryDirectory("chatgpt-provider-");
    const config: JsonObject = {
      model_provider: "gateway",
      model_providers: { gateway: { ...provider, ...credentials } },
    };
    const explicit = source === "override";
    const ambient =
      source === "profile"
        ? { profile: "selected", profiles: { selected: config } }
        : config;
    const environment = { GATEWAY_API_KEY: "SYNTHETIC_GATEWAY_KEY" };
    const result = await runProviderSkill(temp.path, {
      command,
      auth: "chatgpt",
      storedCredentials: true,
      environment,
      overrides: explicit
        ? Object.entries(config).map(
            ([name, value]) => `${name}=${inlineToml(value)}`,
          )
        : [],
      ambientConfig: explicit ? undefined : stringify(ambient),
    });
    expect(result.status, result.stderr).toBe(0);
    const expected = { gateway: { ...provider, requires_openai_auth: true } };
    expect(parseToml(result.launch.config)["model_providers"]).toEqual(
      expected,
    );
    expect(result.launch.environment).toEqual(
      "env_key" in credentials ? {} : environment,
    );
    const override = result.launch.args.findLast((arg: string) =>
      arg.startsWith("model_providers="),
    );
    if (explicit)
      expect(parseToml(override)["model_providers"]).toEqual(expected);
    else expect(override).toBeUndefined();
    expect(result.requests.map((request) => request.method)).not.toContain(
      "account/login/start",
    );
  },
);
