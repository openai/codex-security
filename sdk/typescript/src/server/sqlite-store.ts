import { delimiter, isAbsolute, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { isNumberObject } from "node:util/types";
import { z } from "zod";
import {
  matchesStoredGroups,
  requireNeighborhood,
  serviceFinding,
  serviceNeighborhood,
  storedGroups,
} from "../deduplication/finding-schema.js";
import {
  bundledPluginRoot,
  workbenchEnvironment,
  runWorkbench,
  type WorkbenchCommandOptions,
} from "../runtime.js";
import { checkEmittedJsonNumber } from "../external-import-contract.js";
import { FindingsError } from "./errors.js";
import {
  embeddingNorm,
  type EmbeddedFinding,
  type FindingNeighborhood,
  type FindingSearchScope,
  type FindingStoreCommands,
} from "../finding-store.js";
import type { FindingsStore } from "./storage.js";

const id = z.string().min(1);
const count = z.int().nonnegative();
const database = z.object({ databasePath: id });
const inserted = z.object({ findingIds: z.array(id) });
const selection = z.object({ findingId: id });
const submission = z.object({
  entries: z.array(
    z.object({
      finding: serviceFinding,
      embedding: z.object({
        model: z.string(),
        vector: z.custom((v) => Array.isArray(v) && !!embeddingNorm(v)),
      }),
    }),
  ),
});
const groups = z.object({ groups: z.array(z.array(id)) });
const pagination = z.object({ limit: count, offset: count });
const page = pagination.extend({
  findings: z.array(serviceFinding),
  total: count,
  nextOffset: count.nullable(),
});

// The server promises complete findings, even when local historical rows are sparse.
const replies: {
  [K in keyof FindingStoreCommands]: (
    body: unknown,
    input: unknown,
  ) => FindingStoreCommands[K]["output"] | undefined;
} = {
  "database-info": (body) => (database.validate(body) ? body : undefined),
  "store-findings": (body, input) =>
    inserted.validate(body) && isDeepStrictEqual(body.findingIds, input)
      ? body
      : undefined,
  "store-dedupe-groups": (body, input) =>
    groups.validate(input) && matchesStoredGroups(body, input.groups)
      ? body
      : undefined,
  "list-dedupe-groups": (body, input) =>
    selection.validate(input) &&
    storedGroups.validate(body) &&
    body.groups.every((group) => group.findingIds.includes(input.findingId))
      ? body
      : undefined,
  "list-stored-findings": (body, input) => {
    if (!pagination.validate(input)) return;
    const { limit, offset } = input;
    if (!page.validate(body) || body.limit !== limit || body.offset !== offset)
      return;
    const size = Math.min(limit, Math.max(0, body.total - offset));
    const end = offset + size;
    if (
      body.findings.length === size &&
      body.nextOffset === (end < body.total ? end : null)
    )
      return body;
  },
  "find-potential-duplicates": (body, input) => {
    if (!selection.validate(input)) return;
    requireNeighborhood(body, input.findingId, serviceNeighborhood);
    return body;
  },
};

// Validate the actual wire snapshot before writing. Only IDs are needed later.
function submissionIds(input: string) {
  const request: unknown = JSON.parse(input);
  if (!submission.validate(request))
    throw new FindingsError(
      "invalid_request",
      "Each stored entry must contain a complete finding and a comparable embedding.",
    );
  return request.entries.map(({ finding }) => finding.findingId);
}

function storedField(_key: string, value: unknown) {
  if (isNumberObject(value)) value = +value;
  checkEmittedJsonNumber(value, checkStoredNumber);
  return value;
}

function checkStoredNumber(value: number) {
  if (!Number.isFinite(value))
    throw new TypeError(
      "Stored finding JSON cannot contain non-finite numbers.",
    );
}

export class SqliteFindingsStore implements FindingsStore {
  private options?: Promise<WorkbenchCommandOptions>;

  constructor(private readonly environment: NodeJS.ProcessEnv = process.env) {}

  async initialize(): Promise<void> {
    await this.run("database-info", undefined);
  }

  async insert(entries: readonly EmbeddedFinding[], repositoryId?: string) {
    const { findingIds } = await this.run("store-findings", {
      entries,
      repositoryId,
    });
    return findingIds;
  }

  list(page: FindingStoreCommands["list-stored-findings"]["input"]) {
    return this.run("list-stored-findings", page);
  }

  findPotentialDuplicates(
    findingId: string,
    scope: FindingSearchScope,
  ): Promise<FindingNeighborhood> {
    return this.run("find-potential-duplicates", { findingId, scope });
  }

  async storeDedupeGroups(groups: readonly string[][]) {
    const reply = await this.run("store-dedupe-groups", { groups });
    return reply.groups;
  }

  async listDedupeGroups(findingId: string) {
    return (await this.run("list-dedupe-groups", { findingId })).groups;
  }

  private async run<K extends keyof FindingStoreCommands>(
    command: K,
    payload: FindingStoreCommands[K]["input"],
  ): Promise<FindingStoreCommands[K]["output"]> {
    const input = JSON.stringify(
      payload,
      command === "store-findings" ? storedField : undefined,
    );
    const ids = command === "store-findings" ? submissionIds(input) : undefined;
    const options = await (this.options ??= this.resolveOptions().catch(
      (error: unknown) => {
        this.options = undefined;
        throw error;
      },
    ));
    const result = await runWorkbench(options, [command], input);
    const error = result["error"];
    if (error === undefined) {
      // Reading the caller's object again can rerun getters or observe later edits.
      const request: unknown =
        ids ?? (input === undefined ? undefined : JSON.parse(input));
      const reply = replies[command](result, request);
      if (reply) return reply;
      throw new FindingsError(
        "internal_error",
        `Invalid findings database reply for ${command}.`,
      );
    }
    if (error === "finding_conflict")
      throw new FindingsError(
        error,
        command === "store-findings"
          ? "A finding identity conflicts with stored data."
          : "Every dedupe group member must already exist in the findings database.",
      );
    if (error === "finding_not_indexed")
      throw new FindingsError(
        error,
        "The finding has no current embedding in the requested scope. Prepare its local embeddings or insert it with the matching repositoryId before requesting potential duplicates.",
      );
    if (error === "embedding_failed")
      throw new FindingsError(
        error,
        "A stored embedding cannot be compared. Reimport the finding.",
      );
    throw new FindingsError(
      "internal_error",
      typeof result["message"] === "string"
        ? result["message"]
        : "Unexpected findings database error.",
    );
  }

  private async resolveOptions(): Promise<WorkbenchCommandOptions> {
    const protectedRoot = process.cwd();
    const environment: NodeJS.ProcessEnv = workbenchEnvironment(
      this.environment,
    );
    for (const [name, value] of Object.entries(environment)) {
      if (name.toUpperCase() !== "PATH" || value === undefined) continue;
      environment[name] = value
        .split(delimiter)
        .map((entry) => {
          const directory =
            process.platform === "win32"
              ? entry.replace(/^"(.*)"$/u, "$1")
              : entry;
          if (!directory) return directory;
          if (process.platform === "win32") return resolve(directory);
          // Keep POSIX symlink/.. traversal intact.
          return isAbsolute(directory)
            ? directory
            : `${protectedRoot}/${directory}`;
        })
        .join(delimiter);
    }
    return {
      protectedRoot,
      pluginRoot: await bundledPluginRoot(),
      environment,
      stateDirectory: environment["CODEX_SECURITY_STATE_DIR"],
      failureMessage: "Could not access the findings database",
    };
  }
}
