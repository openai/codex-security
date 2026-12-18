// The MCP typecheck includes this assertion when the SDK checkout is present.
// Both packages can still be built independently.
import type { ContractHelpers } from "../src/contract-helpers.js";
import type * as helpers from "../../../plugins/codex-security/mcp-app/helpers-main.js";

type CheckHelpers<T extends ContractHelpers> = T;
type CheckedHelpers = CheckHelpers<typeof helpers>;
