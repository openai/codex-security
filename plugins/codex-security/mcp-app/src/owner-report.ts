import { z } from "zod";
import { CodexSecurityError, errorMessage } from "./errors.js";
import type { CodeownerIdentity } from "./codeowners.js";
import {
  collectOwnerEvidence,
  type OwnerRepository,
  type OwnerIdentity,
  type OwnerContext,
  type OwnerEvidence,
} from "./owner-evidence.js";

const text = z
  .string()
  .refine((value) => value.trim().length > 0, "Value must not be blank.");
const locationSchema = z
  .object({
    path: text,
    startLine: z.int().positive().optional(),
    endLine: z.int().positive().optional(),
  })
  .refine(
    ({ startLine, endLine }) =>
      endLine === undefined ||
      (startLine !== undefined && endLine >= startLine),
    {
      path: ["endLine"],
      error: "When endLine is set, supply a startLine at or before endLine.",
    },
  );
export const findingSchema = z.object({
  findingId: text,
  occurrenceId: text.optional(),
  title: text,
  summary: z.string(),
  remediation: z.string().optional(),
  sourceRevision: text.optional(),
  locations: z.array(locationSchema),
  extensions: z.record(z.string(), z.unknown()).optional(),
});

export type OwnerFinding = z.infer<typeof findingSchema>;
export interface OwnerCandidate {
  owner: OwnerIdentity | CodeownerIdentity;
  reason: string;
  evidence: Omit<
    OwnerEvidence,
    "identityIndex" | "content" | "blameCommit" | "commitTime"
  >[];
}

export interface OwnerSuggestion {
  findingId: string;
  occurrenceId: string | null;
  status: "identified" | "abstained" | "error";
  owner: OwnerCandidate["owner"] | null;
  reason: string;
  evidence: OwnerCandidate["evidence"];
  suggestions: OwnerCandidate[];
  limitations: string[];
}

export const decisionSchema = z.strictObject({
  suggestions: z.array(
    z.strictObject({
      identityIndex: z.int().nonnegative(),
      reason: text,
      evidenceIds: z.array(text),
    }),
  ),
  reason: text,
});

export async function ownerResult(
  repository: OwnerRepository,
  finding: OwnerFinding,
  signal?: AbortSignal,
  options: {
    decide?: (finding: OwnerFinding, context: OwnerContext) => Promise<unknown>;
    warn?: (warning: string) => void;
  } = {},
): Promise<OwnerSuggestion> {
  signal?.throwIfAborted();
  const { decide, warn } = options;
  const suggestions: OwnerCandidate[] = [];
  let limitations: string[] = [];
  let reason = "No source with observed contributors was available.";
  let status: OwnerSuggestion["status"] = "abstained";
  try {
    const { context, gitComplete } = await collectOwnerEvidence(
      finding,
      repository,
      !decide,
      warn,
    );
    signal?.throwIfAborted();
    limitations = context.limitations;
    for (const { owner, citation } of context.declaredOwners)
      addSuggestion(suggestions, {
        owner,
        reason: "Declared owner of an affected file in CODEOWNERS.",
        evidence: publicEvidence([citation]),
      });
    if (!decide) {
      if (gitComplete) appendGitAuthors(context, suggestions);
      else reason = "Git evidence was unavailable for an affected path.";
    } else if (
      !suggestions.length &&
      context.identities.length &&
      context.evidence.some(({ kind }) => kind === "source")
    ) {
      const decision = decisionSchema.parse(await decide(finding, context));
      signal?.throwIfAborted();
      const candidates = decision.suggestions.map(
        (suggestion): OwnerCandidate => {
          const owner = context.identities[suggestion.identityIndex];
          const cited = [...new Set(suggestion.evidenceIds)].map((id) =>
            context.evidence.find((item) => item.id === id),
          );
          if (
            !owner ||
            !cited.every((item) => item !== undefined) ||
            !cited.some(
              (item) => item.identityIndex === suggestion.identityIndex,
            )
          )
            throw new CodexSecurityError(
              "The recommendation contains an unknown owner or unsupported citation.",
            );
          return {
            owner,
            reason: suggestion.reason,
            evidence: publicEvidence(cited),
          };
        },
      );
      for (const candidate of candidates) addSuggestion(suggestions, candidate);
      reason = decision.reason;
    }
  } catch (error) {
    signal?.throwIfAborted();
    status = "error";
    reason = errorMessage(error);
  }
  const primary = suggestions[0];
  return {
    findingId: finding.findingId,
    occurrenceId: finding.occurrenceId ?? null,
    status: primary ? "identified" : status,
    suggestions,
    owner: primary?.owner ?? null,
    evidence: primary?.evidence ?? [],
    reason: primary?.reason ?? reason,
    limitations,
  };
}

function appendGitAuthors(
  context: OwnerContext,
  suggestions: OwnerCandidate[],
) {
  // One citation per author is enough to explain their place in the ranking.
  const latest = new Map<
    string,
    {
      owner: OwnerIdentity;
      evidence: OwnerEvidence;
      time: number;
    }
  >();

  for (const evidence of context.evidence) {
    if (evidence.identityIndex === null || evidence.commitTime === undefined)
      continue;
    const owner = context.identities[evidence.identityIndex]!;
    const email = owner.email.toLowerCase();
    const previous = latest.get(email);

    if (!previous || evidence.commitTime > previous.time)
      latest.set(email, { owner, evidence, time: evidence.commitTime });
  }
  const ranked = [...latest.entries()].sort(
    ([emailA, a], [emailB, b]) =>
      b.time - a.time || (emailA < emailB ? -1 : emailA > emailB ? 1 : 0),
  );
  for (const [, candidate] of ranked.slice(0, 3))
    addSuggestion(suggestions, {
      owner: candidate.owner,
      reason: "Recent author of the affected source in Git.",
      evidence: publicEvidence([candidate.evidence]),
    });
}

function publicEvidence(
  evidence: readonly OwnerEvidence[],
): OwnerCandidate["evidence"] {
  return evidence.map(
    ({
      content: _content,
      blameCommit: _blameCommit,
      commitTime: _commitTime,
      identityIndex: _index,
      ...citation
    }) => citation,
  );
}

function ownerKey(owner: OwnerCandidate["owner"]): string {
  return "email" in owner
    ? `email:${owner.email.toLowerCase()}`
    : `github:${owner.handle.toLowerCase()}`;
}

function addSuggestion(
  suggestions: OwnerCandidate[],
  candidate: OwnerCandidate,
): void {
  const existing = suggestions.find(
    ({ owner }) => ownerKey(owner) === ownerKey(candidate.owner),
  );
  if (existing) {
    for (const citation of candidate.evidence)
      if (!existing.evidence.some(({ id }) => id === citation.id))
        existing.evidence.push(citation);
  } else suggestions.push(candidate);
}
