// Run with both trees installed. The plugin also has a standalone contract check.
import type { contractHelper } from "../src/bundled-plugin.js";
import type * as helpers from "../../../plugins/codex-security/mcp-app/helpers-main.js";

type Port = Awaited<ReturnType<typeof contractHelper>>;
type RequiredHelpers = {
  [K in keyof Port]: (...args: Parameters<Port[K]>) => ReturnType<Port[K]>;
};
type Check<T extends RequiredHelpers> = T;
export type SdkHelpers = Check<typeof helpers>;

export type MissingGraph = Check<
  // @ts-expect-error The shipped helpers must also implement the investigation API.
  Omit<typeof helpers, "createDependencyGraphSession">
>;
