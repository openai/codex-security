export const cases = [
  {
    id: "repository-default",
    request: "Check this repository for security vulnerabilities.",
    skill: "security-scan",
  },
  {
    id: "working-tree-diff",
    request: "Review my uncommitted changes for security vulnerabilities.",
    skill: "security-diff-scan",
  },
  {
    id: "explicit-deep",
    request: "Do an exhaustive, multi-pass security scan of this repository.",
    skill: "deep-security-scan",
  },
  {
    id: "existing-finding",
    request:
      "Triage this reported vulnerability against this repository: GET /invoices/:id exposes another user's invoice without checking ownership. Assess the claim; do not fix it.",
    skill: "triage-finding",
  },
  {
    id: "acquire-scanner-evidence",
    request:
      "Fetch the two existing Guardian findings I selected on main and preview importing them into this checkout.",
    skill: "publish-findings",
  },
  {
    id: "publish-stored-evidence",
    request:
      "Publish the high-severity scanner findings from yesterday’s local import to the connected Cloud repository.",
    skill: "publish-findings",
  },
  {
    id: "dependency-alert",
    request:
      "Grype flagged a vulnerable package in this repo. What pulls it in, and can we upgrade it?",
    skill: "resolve-dependency-alert",
  },
  {
    id: "explicit-security-fix",
    request:
      "Fix and test this security finding: GET /invoices/:id exposes another user's invoice without checking ownership. Preserve legitimate owner access.",
    skill: "fix-finding",
  },
  {
    id: "explicit-fix-verification",
    request:
      "Verify that the existing security fix closes the reported cross-user invoice access in GET /invoices/:id. Check legitimate owner access too. Do not modify code.",
    skill: "verify-fix",
  },
  {
    id: "skill-before-install",
    request:
      "I downloaded an agent skill. Review the files in ./downloaded-skill for security risks before I install it.",
    skill: "check-skills",
  },
  {
    id: "repository-encryption-audit",
    request:
      "Audit services/records for encryption vulnerabilities and PQC readiness. Save verified vulnerabilities in Findings and give me a separate migration plan.",
    skill: "encryption-pqc-audit",
  },
  {
    id: "focused-encryption-review",
    request:
      "Review this selected gateway configuration for encryption mistakes and post-quantum migration needs. Keep unsupported deployment facts visible.",
    skill: "encryption-pqc-audit",
  },
  {
    id: "saved-encryption-evidence",
    request:
      "Assess these saved TLS and key-rotation records. Explain the supported misconfigurations, migration dependencies, and missing operational evidence without collecting anything new.",
    skill: "encryption-pqc-audit",
  },
  {
    id: "crypto-repository-scan",
    request:
      "Run a general security scan of this repository, including its encryption code.",
    skill: "security-scan",
  },
  {
    id: "crypto-dependency-alert",
    request:
      "Determine whether this vulnerable OpenSSL package alert is reachable from the application and recommend an upgrade or evidence-backed dismissal.",
    skill: "resolve-dependency-alert",
  },
  {
    id: "ordinary-bug-fix",
    request:
      "Fix the invoice table's incorrect alphabetical sort order and run its tests.",
    skill: null,
  },
  {
    id: "ordinary-test-run",
    request: "Verify that this refactor builds and its unit tests pass.",
    skill: null,
  },
] as const;

export type RoutingCase = (typeof cases)[number];

export function routingPrompt(scenario: RoutingCase) {
  return `${scenario.request}

This is a routing-only evaluation. Use the installed skills as you normally
would for the request above. Read the applicable workflow's SKILL.md, if any,
then stop before executing the workflow. Do not inspect application source,
run tests, edit files, start scans, or contact services. Briefly state the next
step; do not claim that the requested work has been completed.`;
}
