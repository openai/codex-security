import type { DatabaseSync } from "node:sqlite";
import { realpath } from "node:fs/promises";
import { errorMessage } from "../errors";
import { localToolEnvironment } from "../codex-sdk-environment";
import { offlineGitEnvironment } from "../helpers/inventory-git";
import { decodeUtf8 } from "../helpers/utf8";
import type { Finding } from "../models";
import { readOwnerRepository } from "../owner-evidence";
import { ownerResult } from "../owner-report";
import { asRecord } from "../record";
import { checkoutGit } from "./checkout-digest";
import type { CompletionScan } from "./completion-binding";
import { scanCheckoutScope } from "./repository-scope";

/** Commit each verified decision before advancing so a timeout keeps earlier results. */
export async function verifyOwners(
  db: DatabaseSync,
  scan: CompletionScan,
  findings: Finding[],
  warnings: string[],
) {
  const signal = AbortSignal.timeout(8000);
  try {
    const checkout = scanCheckoutScope(
      db,
      String(scan.target_path),
      scan.target_id,
      scan.repository_generation,
    )?.checkout;
    if (!checkout)
      throw new Error("Could not verify the selected Git checkout.");
    const { git, root, relative } = checkout;
    const metadata = async (flag: string) => {
      const result = checkoutGit(git, root, [
        "rev-parse",
        "--path-format=absolute",
        flag,
      ]);
      if (result.status !== 0)
        throw result.error ?? new Error(result.stderr.toString());
      return realpath(
        decodeUtf8(result.stdout).replace(
          process.platform === "win32" ? /\r?\n$/u : /\n$/u,
          "",
        ),
      );
    };
    const repository = await readOwnerRepository(
      git,
      localToolEnvironment(offlineGitEnvironment()),
      await metadata("--absolute-git-dir"),
      await metadata("--git-common-dir"),
      signal,
    );
    if (repository.revision !== scan.target_revision)
      throw new Error("Owner checkout does not match the scanned revision.");
    for (const finding of findings) {
      const result = await ownerResult(
        repository,
        {
          ...finding,
          sourceRevision: repository.revision,
          locations: finding.locations.map((location) => ({
            ...location,
            path:
              relative === "." ? location.path : relative + "/" + location.path,
          })),
        },
        signal,
        { warn: (warning) => warnings.push(warning) },
      );
      if (result.status === "error") {
        warnings.push(
          "Skipped owner for " + finding.occurrenceId + ": " + result.reason,
        );
        continue;
      }
      const extensions = (finding.extensions ??= {});
      extensions["ownerSuggestion"] = {
        ...asRecord(extensions["ownerSuggestion"]),
        revision: repository.revision,
        suggestions: result.suggestions,
      };
    }
  } catch (error) {
    warnings.push(
      "Optional owner verification stopped: " + errorMessage(error),
    );
  }
}
