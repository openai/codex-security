export const scannerFinding = {
  triage_item_id: "item-1",
  input_id: "sastbench-000001",
  source_type: "scanner_ticket",
  title: "Synthetic alert",
  normalized_input: {
    vulnerable_component: "example",
    claimed_source: "input",
    claimed_sink: "output",
    claimed_control: "validation",
    affected_version_or_path: "example.ts",
    preconditions: [],
    impact: "Unexpected output",
    references: [],
  },
  verdict: "confirmed",
  confidence: "high",
  affected_locations: [],
  reachable_path: [],
  boundary_assessment: {
    product_surface: "example",
    source_trust: "unknown",
    boundary_crossed: true,
    policy_basis: "Example policy",
  },
  exploitability_stack_rank: {
    rank_queue: "confirmed",
    rank: 1,
    rationale: "Single alert",
    drivers: [],
  },
  evidence: ['Inline ```code``` with "quotes" and \\ escapes'],
  counterevidence: [],
  proof_gaps: [],
  recommended_next_step: "Check the example",
  fix_finding_handoff: "Check input validation in example.ts",
};

export const answer = (...findings: unknown[]) =>
  JSON.stringify({
    schema_version: "triage-finding/v0",
    repository: { path: "." },
    findings,
  });
