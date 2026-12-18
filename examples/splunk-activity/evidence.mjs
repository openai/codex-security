import {
  correlate,
  validateInventory,
} from "../../plugins/codex-security/skills/check-for-activity/scripts/evidence.mjs";
import {
  plan,
  fixtureInputs,
} from "../../plugins/codex-security/skills/check-for-activity/scripts/sample.mjs";
export { correlate, validateInventory, plan, fixtureInputs };

export function investigate(options) {
  const { inventory, response } = fixtureInputs(options);
  return correlate(inventory, response);
}
