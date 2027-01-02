import type { PreflightHelpers } from "../src/preflight-helpers.js";
import type * as preflight from "../src/deep-scan/permission-profile-preflight.js";

type CheckPreflight<T extends PreflightHelpers> = T;
export type CheckedPreflight = CheckPreflight<typeof preflight>;
