import { createHash } from "node:crypto";
import { constants, open, readFile, realpath } from "node:fs/promises";
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import { parse } from "smol-toml";
import { z } from "zod";

export const modelFileSettings = [
  "model_instructions_file",
  "experimental_compact_prompt_file",
  "model_catalog_json",
] as const;
const modelInputSettings = [
  "model_instructions_file",
  "developer_instructions",
] as const;

const fileInput = z
  .object({
    // Preview SDK recipes only recorded the digest.
    path: z.string().min(1).optional(),
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
  })
  .nullable();
export const modelFileInputsSchema = z.partialRecord(
  z.enum(modelInputSettings),
  fileInput,
);
export type ModelFileInputs = z.output<typeof modelFileInputsSchema>;

export function modelFilePath(value: string, directory: string): string {
  const expanded = value.replace(/^~(?=[/\\]|$)/u, () => homedir());
  // POSIX resolves a symlink followed by .. through the symlink's destination.
  return process.platform !== "win32" && isAbsolute(expanded)
    ? expanded
    : resolve(directory, expanded);
}

async function readModelInput(
  setting: (typeof modelInputSettings)[number],
  value: unknown,
  signal?: AbortSignal,
) {
  signal?.throwIfAborted();
  if (typeof value !== "string") return null;
  const hash = createHash("sha256");
  if (setting === "developer_instructions")
    return { sha256: hash.update(value).digest("hex") };
  if (!value) return null;
  const file = await open(value, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    if (!(await file.stat()).isFile())
      throw new Error(`Expected a regular file for ${setting}: ${value}`);
    return {
      path: value,
      sha256: hash.update(await file.readFile({ signal })).digest("hex"),
    };
  } finally {
    await file.close();
  }
}

export async function readModelFileInputs(
  config: Record<string, unknown>,
): Promise<ModelFileInputs> {
  const inputs: ModelFileInputs = {};
  for (const setting of modelInputSettings)
    inputs[setting] = await readModelInput(setting, config[setting]);
  return inputs;
}

export class DeepScanModelInputRecoveryError extends Error {}

/** Read the user and native profile settings Codex loads beneath worker overrides. */
export async function* workerConfigDocuments(
  environment: NodeJS.ProcessEnv,
  nativeProfile?: string,
  signal?: AbortSignal,
) {
  const home = environment.CODEX_HOME || join(homedir(), ".codex");
  const files = ["config.toml"];
  if (nativeProfile) files.push(nativeProfile + ".config.toml");
  for (const file of files) {
    let config;
    const path = resolve(home, file);
    let physical;
    try {
      physical = await realpath(path);
      config = parse(await readFile(physical, { encoding: "utf8", signal }));
    } catch (cause) {
      signal?.throwIfAborted();
      if (
        file === "config.toml" &&
        (cause as NodeJS.ErrnoException).code === "ENOENT"
      )
        continue;
      throw new DeepScanModelInputRecoveryError(
        `Could not read the Deep Scan's model settings in ${file}: ${cause instanceof Error ? cause.message : String(cause)}`,
        { cause },
      );
    }
    yield { home, config, path, physical };
  }
}

export async function workerModelInputConfig(
  environment: Record<string, string>,
  runtime: { config: Record<string, unknown>; nativeProfile?: string },
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const inherited: Record<string, unknown> = {};
  for await (const { home, config } of workerConfigDocuments(
    environment,
    runtime.nativeProfile,
    signal,
  )) {
    for (const key of modelInputSettings) {
      const value = config[key];
      if (typeof value === "string")
        inherited[key] =
          key === "developer_instructions" || !value
            ? value
            : modelFilePath(value, home);
    }
  }
  return { ...inherited, ...runtime.config };
}

export async function validateModelFileInputs(
  saved: ModelFileInputs,
  config: Record<string, unknown>,
  signal: AbortSignal,
): Promise<void> {
  for (const setting of modelInputSettings) {
    const expected = saved[setting];
    if (expected === undefined) continue;
    let actual;
    try {
      actual = await readModelInput(setting, config[setting], signal);
    } catch (cause) {
      signal.throwIfAborted();
      throw new DeepScanModelInputRecoveryError(
        `Could not read the saved Deep Scan's ${setting}: ${cause instanceof Error ? cause.message : String(cause)}. Restore the original input and resume this scan.`,
        { cause },
      );
    }
    if (
      (expected?.path !== undefined && actual?.path !== expected.path) ||
      actual?.sha256 !== expected?.sha256
    )
      throw new DeepScanModelInputRecoveryError(
        `The saved Deep Scan's ${setting} changed. Restore the original input and resume this scan, or start a new scan.`,
      );
  }
}
