import { join } from "node:path";

export function reviewGuidance(pluginRoot: string, method: unknown): string {
  if (method === "unavailable")
    return "Supplemental review guidance could not be selected from the scoped inventory. Continue the ordinary audit and select relevant installed review methods from their descriptions as you encounter source languages.";
  if (method !== "rust") return "";
  const skill = join(pluginRoot, "skills", "unsafe-rust-review", "SKILL.md");
  return `Read ${JSON.stringify(skill)} and its upstream method. Add Rust soundness checks to the full security audit, including application logic and trust boundaries. Give relevant reviewers this authorized methodology and available local dependency contracts. Keep source reviewers offline and source-only. The validation owner handles permitted reproductions. Preserve the existing scope, permissions and reporting workflow.`;
}
