import type { JsonObject } from "./multi-pass/host.js";
import { asRecord, isArray, isRecord } from "./record.js";

export const PREFERRED_PATCH_MODEL = "gpt-6.2-astra";

type CyberAccessProgram = "standard" | "daybreakBlue" | "daybreakRed";

export type AppServerRequest = (
  method: string,
  params: JsonObject,
) => Promise<JsonObject>;

async function* listEntries(
  request: AppServerRequest,
  method: string,
  params: JsonObject,
) {
  const seen = new Set<string>();
  while (true) {
    const { data, nextCursor } = await request(method, params);
    if (Array.isArray(data)) {
      for (const row of data) if (isRecord(row)) yield row;
    }
    if (typeof nextCursor !== "string") return;
    if (seen.has(nextCursor))
      throw new Error(`Codex repeated a pagination cursor for ${method}.`);
    seen.add(nextCursor);
    params = { ...params, cursor: nextCursor };
  }
}

export async function daybreakFeatures(
  request: AppServerRequest,
  threadId?: string,
) {
  const features = new Map<string, unknown>();
  const flags = listEntries(
    request,
    "experimentalFeature/list",
    threadId === undefined ? {} : { threadId },
  );
  for await (const { name, enabled } of flags) {
    if (typeof name === "string") features.set(name, enabled);
    if (threadId !== undefined && features.get("cli_daybreak") === false) break;
    if (
      features.has("cli_daybreak") &&
      features.has("api_key_cyber_access_programs") &&
      (threadId !== undefined || features.has("api_key_model_discovery"))
    )
      break;
  }
  return features;
}

async function findModel(
  request: AppServerRequest,
  model: string,
  includeHidden: boolean,
) {
  for await (const entry of listEntries(request, "model/list", {
    includeHidden,
  })) {
    if (entry["model"] === model) return entry;
  }
  return undefined;
}

export async function modelCyberAccess(
  model: string,
  request: AppServerRequest,
) {
  const entry = await findModel(request, model, true);
  const access = asRecord(entry?.["availableAccessPrograms"]);
  const programs = access?.["cyber"];
  return {
    programs: isArray(programs) ? programs : undefined,
    availability: access?.["daybreakAvailability"],
  };
}

export async function daybreakAccountType(request: AppServerRequest) {
  const { account } = await request("account/read", { refreshToken: false });
  return asRecord(account)?.["type"];
}

function daybreakProgram(programs: unknown[]) {
  return (["daybreakBlue", "daybreakRed"] as const).find((program) =>
    programs.includes(program),
  );
}

// App-server clients resolve Daybreak from the catalog before starting a turn,
// just as native Codex exec does; the config key alone does not select a program.
export async function appServerCyberAccessProgram(
  config: JsonObject,
  model: string | undefined,
  provider: string | undefined,
  threadId: string,
  request: AppServerRequest,
  patchModel?: Record<string, unknown>,
): Promise<CyberAccessProgram | undefined> {
  const features = await daybreakFeatures(request, threadId);
  if (features.get("cli_daybreak") === false) {
    if (patchModel && config["daybreak"] === true)
      throw new Error("Codex disabled Daybreak for the selected patch model.");
    return undefined;
  }

  if (!features.has("cli_daybreak")) {
    throw new Error("Codex did not report the effective cli_daybreak feature");
  }
  const enabled = config["daybreak"] === true;
  if (provider !== "openai") {
    if (enabled) throw new Error("Daybreak requires the OpenAI model provider");
    return undefined;
  }

  if (enabled) {
    const account = await daybreakAccountType(request);
    if (account !== "chatgpt" && account !== "apiKey") {
      throw new Error(
        "Daybreak requires a signed-in ChatGPT account or an OpenAI API key",
      );
    }
  }

  if (model === undefined) return undefined;
  const programs =
    patchModel?.["model"] === model
      ? asRecord(patchModel?.["availableAccessPrograms"])?.["cyber"]
      : (await modelCyberAccess(model, request).catch(() => undefined))
          ?.programs;
  if (!Array.isArray(programs) || !programs.length) return undefined;
  if (enabled) {
    const program = daybreakProgram(programs);
    if (program) return program;
    throw new Error(
      `Daybreak is unavailable for model ${model}; turn it off or choose a compatible model`,
    );
  }
  if (!programs.includes("standard")) return undefined;
  const account = await daybreakAccountType(request).catch(() => undefined);
  return account === "chatgpt" ||
    (account === "apiKey" &&
      features.get("api_key_cyber_access_programs") === true)
    ? "standard"
    : undefined;
}

export function daybreakUnavailable(availability: unknown) {
  return (
    availability === "enrollmentRequired" ||
    availability === "unavailableForModel"
  );
}

// A catalog row is a hint. Inference still enforces model and program access.
export async function preferredPatchModel(
  config: JsonObject,
  program: CyberAccessProgram | undefined,
  request: AppServerRequest,
): Promise<{ entry?: Record<string, unknown>; reason: string }> {
  const daybreak = program
    ? program !== "standard"
    : config["daybreak"] === true;
  if (daybreak && !program) {
    const features = await daybreakFeatures(request).catch(() => undefined);
    if (features?.get("cli_daybreak") !== true)
      return { reason: "Codex did not confirm Daybreak is enabled" };
  }
  const entry = await findModel(request, PREFERRED_PATCH_MODEL, false).catch(
    () => undefined,
  );
  if (!entry || entry["hidden"] === true)
    return {
      reason: `Codex did not list ${PREFERRED_PATCH_MODEL} as available`,
    };
  const efforts = entry["supportedReasoningEfforts"];
  if (
    !Array.isArray(efforts) ||
    !efforts.some(
      (effort) =>
        isRecord(effort) &&
        effort["reasoningEffort"] === config["model_reasoning_effort"],
    )
  )
    return {
      reason: `Codex did not confirm effort support for ${PREFERRED_PATCH_MODEL}`,
    };

  const access = asRecord(entry["availableAccessPrograms"]);
  const programs = Array.isArray(access?.["cyber"]) ? access["cyber"] : [];
  const availability = access?.["daybreakAvailability"];
  const requested =
    program ?? (daybreak ? daybreakProgram(programs) : "standard");
  if (
    !requested ||
    !programs.includes(requested) ||
    (daybreak && daybreakUnavailable(availability))
  )
    return {
      reason: `Codex did not confirm the requested access for ${PREFERRED_PATCH_MODEL}`,
    };
  return { entry, reason: "preferred for patching" };
}
