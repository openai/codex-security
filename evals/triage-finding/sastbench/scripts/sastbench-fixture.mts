export const scannerFinding = {
  triage_item_id: "item-1",
  input_id: "sastbench-000001",
  source_type: "scanner_ticket",
  title: "Unvalidated redirect destination",
  normalized_input: {
    vulnerable_component: "Sign-in redirect",
    claimed_source: "next query parameter",
    claimed_sink: "redirect response",
    claimed_control: "Same-origin check",
    affected_version_or_path: "example.ts",
    preconditions: [],
    impact: "Users can be redirected to an external site",
    references: [],
  },
  verdict: "confirmed",
  confidence: "high",
  affected_locations: [
    {
      label: "Redirect handler",
      path: "example.ts",
      lines: "12",
      detail:
        "The handler redirects to the next parameter without checking its origin.",
    },
  ],
  reachable_path: ["Sign-in request", "Redirect handler"],
  boundary_assessment: {
    product_surface: "Sign-in",
    source_trust: "untrusted",
    boundary_crossed: true,
    policy_basis: "Sign-in redirects must stay on the same origin.",
  },
  exploitability_stack_rank: {
    rank_queue: "confirmed",
    rank: 1,
    rationale: "The public sign-in endpoint accepts an external destination.",
    drivers: ["Unauthenticated input"],
  },
  evidence: [
    "The response uses the supplied destination verbatim.",
    'Inline ```code``` with "quotes" and \\ escapes',
  ],
  counterevidence: [],
  proof_gaps: [],
  recommended_next_step: "Add a regression test for external destinations.",
  fix_finding_handoff:
    "Require a same-origin redirect destination in example.ts.",
};

export const answer = (...findings: unknown[]) =>
  JSON.stringify({
    schema_version: "triage-finding/v0",
    repository: { path: "." },
    findings,
  });
