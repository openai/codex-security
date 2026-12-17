import { delimiter, isAbsolute, resolve } from "node:path";
import { isNumberObject } from "node:util/types";
import {
  bundledPluginRoot,
  workbenchEnvironment,
  runWorkbench,
  type WorkbenchCommandOptions,
} from "../runtime.js";
import { FindingsError } from "./errors.js";
import type {
  EmbeddedFinding,
  FindingDedupeGroup,
  FindingNeighborhood,
  FindingSearchScope,
  FindingStoreCommands,
  FindingsPage,
} from "../finding-store.js";
import type { FindingsStore } from "./storage.js";

export class SqliteFindingsStore implements FindingsStore {
  private options?: Promise<WorkbenchCommandOptions>;

  constructor(private readonly environment: NodeJS.ProcessEnv = process.env) {}

  async initialize(): Promise<void> {
    await this.run("database-info", undefined);
  }

  async insert(
    entries: readonly EmbeddedFinding[],
    repositoryId?: string,
  ): Promise<string[]> {
    const result = await this.run("store-findings", {
      entries,
      repositoryId,
    });
    return result.findingIds;
  }

  list(page: { limit: number; offset: number }): Promise<FindingsPage> {
    return this.run("list-stored-findings", page);
  }

  findPotentialDuplicates(
    findingId: string,
    scope: FindingSearchScope,
  ): Promise<FindingNeighborhood> {
    return this.run("find-potential-duplicates", { findingId, scope });
  }

  async storeDedupeGroups(
    groups: readonly string[][],
  ): Promise<FindingDedupeGroup[]> {
    const result = await this.run("store-dedupe-groups", { groups });
    return result.groups;
  }

  async listDedupeGroups(findingId: string): Promise<FindingDedupeGroup[]> {
    const result = await this.run("list-dedupe-groups", { findingId });
    return result.groups;
  }

  private async run<K extends keyof FindingStoreCommands>(
    command: K,
    payload: FindingStoreCommands[K]["input"],
  ): Promise<FindingStoreCommands[K]["output"]> {
    const input = JSON.stringify(
      payload,
      command === "store-findings"
        ? (_key, value: unknown) => {
            if (isNumberObject(value)) value = +value;
            if (typeof value === "number" && !Number.isFinite(value))
              throw new TypeError(
                "Stored finding JSON cannot contain non-finite numbers.",
              );
            return value;
          }
        : undefined,
    );
    const options = await (this.options ??= this.resolveOptions().catch(
      (error: unknown) => {
        this.options = undefined;
        throw error;
      },
    ));
    const result = await runWorkbench(options, [command], input);
    const messages = {
      finding_conflict:
        command === "store-findings"
          ? "A finding identity conflicts with stored data."
          : "Every dedupe group member must already exist in the findings database.",
      finding_not_indexed:
        "The finding has no current embedding in the requested scope. Prepare its local embeddings or insert it with the matching repositoryId before requesting potential duplicates.",
      embedding_failed:
        "A stored embedding cannot be compared. Reimport the finding.",
    };
    const error = result["error"];
    if (
      error === "finding_conflict" ||
      error === "finding_not_indexed" ||
      error === "embedding_failed"
    )
      throw new FindingsError(error, messages[error]);
    if (error !== undefined)
      throw new FindingsError(
        "internal_error",
        typeof result["message"] === "string"
          ? result["message"]
          : "Unexpected findings database error.",
      );
    return result as FindingStoreCommands[K]["output"];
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
