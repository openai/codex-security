import * as z from "zod/v4";

export const remediationAction = z.enum(["apply", "verify"]);
export const remediationState = z.enum([
  "generated",
  "applied",
  "verifying",
  "verified",
  "failed",
]);
