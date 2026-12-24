// The MCP typecheck includes this assertion when the SDK checkout is present.
// Both packages can still be built independently.
import type { ContractHelpers } from "../src/contract-helpers.js";
import type * as helpers from "../../../plugins/codex-security/mcp-app/helpers-main.js";
import type { PreflightHelpers } from "../src/preflight-helpers.js";
import type * as preflight from "../../../plugins/codex-security/mcp-app/src/deep-scan/permission-profile-preflight.js";

type CheckHelpers<T extends ContractHelpers> = T;
export type CheckedHelpers = CheckHelpers<typeof helpers>;

export type MissingLoader = CheckHelpers<
  // @ts-expect-error A missing SDK entry point must fail the plugin typecheck.
  Omit<typeof helpers, "loadSealedContract">
>;

type CheckPreflight<T extends PreflightHelpers> = T;
export type CheckedPreflight = CheckPreflight<typeof preflight>;
