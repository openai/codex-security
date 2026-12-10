import type { DatabaseSync } from "node:sqlite";
import queries from "../../../shared/workbench-local-reviews.json";
import {
  parseJson,
  requireFiniteNumbers,
  stringifyJson,
} from "../helpers/json";
import { requireSqliteText } from "./database";

export type ReviewRequest = { id: string; key: string } & (
  | { action: "get-review" }
  | {
      action: "save-review";
      replace?: boolean;
      result: unknown;
      binding: {
        version: number;
        codexVersion: string;
        source: {
          repository: string;
          revision: string;
          refsDigest: string;
          content: string;
        };
        scope: { repositoryId?: string; allRepositories?: boolean };
        stage?: string;
        model: string;
        effort: string;
        settingsDigest?: string;
        promptDigest: string;
        contractDigest: string;
      };
    }
);

export function workflowReview(database: DatabaseSync, request: ReviewRequest) {
  const { id, key } = request;
  if (typeof id !== "string" || !/[^\p{White_Space}\u001c-\u001f]/u.test(id))
    throw new Error("workflowId must be a nonempty string.");
  requireSqliteText([id, key]);
  if (request.action === "get-review") {
    const row = database.prepare(queries.get).get(id, key);
    const review = row ? parseJson(String(row.result_json)) : null;
    requireFiniteNumbers(review);
    return { review };
  }
  if (request.action !== "save-review")
    throw new Error("Unknown workflow action.");
  const { binding, result } = request;
  const { source, scope } = binding;
  requireFiniteNumbers(result);
  const values = [
    id,
    key,
    binding.version,
    binding.codexVersion,
    source.repository,
    source.revision,
    source.refsDigest,
    source.content,
    scope.repositoryId ?? null,
    scope.allRepositories == null ? null : Number(scope.allRepositories),
    binding.model,
    binding.effort,
    binding.settingsDigest ?? null,
    binding.promptDigest,
    binding.contractDigest,
    stringifyJson(result, 0),
    new Date().toISOString(),
    Number(request.replace === true),
    binding.stage ?? null,
  ];
  requireSqliteText(values.filter((value) => typeof value === "string"));
  database.prepare(queries.save.join("\n")).run(...values);
  return {};
}
