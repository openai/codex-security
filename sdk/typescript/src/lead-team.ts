import { z } from "zod";
import { inlineToml } from "./config.js";
import type { DependencyResolution } from "./dependency-tools.js";
import { errorMessage } from "./errors.js";
import {
  startInvestigationTools,
  toolRegistry,
} from "./exploitability/investigation-session.js";
import { prepareLeadAppend } from "./lead-findings.js";
import { reviewLeads } from "./lead-review.js";
import { isRecord } from "./record.js";
import { disabledComparisonFeatures } from "./scan-comparison.js";
import { stageScanLeads, type ScanLeads } from "./scan-leads.js";

const teamSize = z.strictObject({ workers: z.int().nonnegative() });

type LeadTurn =
  | { kind: "inventory" }
  | { kind: "review" }
  | { kind: "compare"; schema: object };

interface LeadSession extends Omit<DependencyResolution, "run"> {
  context(): string;
  observedWorkers(): Promise<number>;
  warn(message: string): void;
  run(
    turn: LeadTurn,
    ...args: Parameters<DependencyResolution["run"]>
  ): Promise<string>;
}

/** Standard can send one count. Its tool never waits for or returns lead output. */
export async function startLeadTeam(
  leads: ScanLeads,
  reportDirectory: string,
  { run, context, observedWorkers, warn, ...resolution }: LeadSession,
) {
  const { signal } = resolution;
  const reports = await stageScanLeads(leads, reportDirectory, {
    ...resolution,
    warn: leads.preview.onLeadResolutionFailure === "warn" ? warn : undefined,
    run: (...args) => run({ kind: "inventory" }, ...args),
  });
  if (!reports) return;

  const cancel = new AbortController();
  const reviewSignal = AbortSignal.any([signal, cancel.signal]);
  let pending: ReturnType<typeof reviewLeads> | undefined;
  const review = async (announced?: number) => {
    const standardWorkers = announced ?? (await observedWorkers());
    reviewSignal.throwIfAborted();
    if (announced === undefined)
      warn(
        `Standard did not announce a team size. Using ${standardWorkers} observed workers for lead review.`,
      );
    return reviewLeads({
      reports,
      percentage: leads.recipe.leadWorkers,
      standardWorkers,
      context: context(),
      run: (...args) => run({ kind: "review" }, ...args),
      signal: reviewSignal,
    });
  };
  function launch(announced?: number) {
    pending ??= review(announced).catch((error: unknown) => {
      if (!reviewSignal.aborted)
        warn(`Lead review did not finish: ${errorMessage(error)}`);
      return [];
    });
    return pending;
  }
  const bridge = await startInvestigationTools(async () =>
    toolRegistry(
      [
        {
          name: "announce_review_team_size",
          description:
            "Scan coordinator only. As soon as you choose your initial Standard review team, call once with the number of workers, including the independent reviewer and excluding yourself. Continue immediately.",
          inputSchema: z.toJSONSchema(teamSize),
          async run(args) {
            void launch(teamSize.parse(args).workers);
            return { acknowledged: true };
          },
        },
      ],
      reviewSignal,
    ),
  );
  return {
    overrides: [
      `mcp_servers.scan_progress=${inlineToml({
        url: bridge.url,
        required: true,
        default_tools_approval_mode: "approve",
      })}`,
    ],
    onProgress(filesCompleted: number, item: unknown) {
      // Start on the coordinator's first reviewed file if it skipped the
      // announcement. Ignore the initial inventory and any shell output.
      if (
        filesCompleted > 0 &&
        isRecord(item) &&
        item["type"] === "agent_message"
      )
        void launch();
    },
    async finish(draft: Parameters<typeof prepareLeadAppend>[0]) {
      const proposals = await launch();
      signal.throwIfAborted();
      if (!proposals.length) return false;
      const original = await prepareLeadAppend({ ...draft, warn });
      if (!original) {
        warn(
          "Could not append lead findings to an incomplete or sealed Standard report.",
        );
        return false;
      }
      return original.append(proposals, (prompt, schema) =>
        run(
          { kind: "compare", schema },
          prompt,
          [
            'web_search="disabled"',
            "mcp_servers={}",
            ...Object.keys(disabledComparisonFeatures).map(
              (key) => `features.${key}=false`,
            ),
          ],
          signal,
        ),
      );
    },
    async close() {
      cancel.abort();
      await pending;
      await bridge.close();
    },
  };
}

export type LeadTeam = NonNullable<Awaited<ReturnType<typeof startLeadTeam>>>;
