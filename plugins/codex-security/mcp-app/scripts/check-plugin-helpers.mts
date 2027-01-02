// Check the SDK-facing contract even in a standalone plugin checkout.
import type { ContractHelpers } from "../src/contract-helpers.js";
import type * as helpers from "../helpers-main.js";

type CheckHelpers<T extends ContractHelpers> = T;
export type CheckedHelpers = CheckHelpers<typeof helpers>;

export type MissingLoader = CheckHelpers<
  // @ts-expect-error A missing SDK entry point must fail the plugin typecheck.
  Omit<typeof helpers, "loadSealedContract">
>;
