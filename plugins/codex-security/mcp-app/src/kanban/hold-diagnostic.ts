import type { DatabaseSync } from "node:sqlite";
import { get } from "./store-sql.ts";

// Exact provider messages safe to show to read-only viewers. The broader
// refusal matchers used for retries can also match text inside private logs.
const flagged = "This content was flagged for possible cybersecurity risk.";
const rephrase = flagged + " If this seems wrong, try rephrasing your request.";
const cyberMessages = new Set([
  flagged,
  rephrase +
    " Otherwise, confirm that the access_programs.cyber parameter is set to the appropriate tier, and note that some cybersecurity requests are still limited, even when Daybreak is on.",
  rephrase +
    " To get authorized for security work, join the Trusted Access for Cyber program: https://chatgpt.com/cyber",
  "This request has been flagged for possible cybersecurity risk.",
  "This request has been flagged for potentially high-risk cyber activity.",
  "This content was flagged for potentially high-risk cyber activity.",
  "Request blocked by cyberPolicy.",
]);

export function holdDiagnostic(db: DatabaseSync, ticket: string) {
  // endClaim writes the revision change and reason at the same instant.
  // Workers can append activity of the same kind even after the claim ends.
  // If two events share that timestamp, leave the generic hold in place.
  const failure = get<{ body: string }>(
    db,
    `WITH latest AS (
      SELECT id,ticket,revision,state FROM claims WHERE ticket=? ORDER BY revision DESC LIMIT 1
    )
    SELECT min(a.body) AS body FROM latest c
    JOIN changes x ON x.ticket=c.ticket AND x.revision=c.revision+1 AND x.kind=c.state
    JOIN activity a ON a.ticket=c.ticket AND a.claim=c.id AND a.at=x.at AND a.kind=c.state
    WHERE c.state='failed-review' HAVING count(*)=1`,
    ticket,
  );
  if (failure && cyberMessages.has(failure.body))
    return {
      message: failure.body,
      remediation: "Please use a cyber model for this ticket",
    };
}
