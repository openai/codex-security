import * as z from "zod/v4";

// Helpers may return additional setup and scan data for the workbench UI.
const workspaceSchema = z.looseObject({
  id: z.string().min(1),
  setup: z.looseObject({ submitted: z.boolean() }),
  results: z
    .looseObject({
      scanId: z.string().nullish(),
      scanDir: z.string().nullish(),
    })
    .nullish(),
});
export type WorkspaceState = z.infer<typeof workspaceSchema>;

export function workspaceReply(value: unknown): WorkspaceState {
  const parsed = workspaceSchema.safeParse(value);
  if (!parsed.success)
    throw new Error("Codex Security workbench returned a malformed workspace.");
  return parsed.data;
}

export const recoveryHandoffClaimTokenSchema = z
  .string()
  .regex(
    /^recovery_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  );
export const handoffClaimTokenSchema = z.union([
  z.uuid(),
  recoveryHandoffClaimTokenSchema,
]);
export const handoffClaimSchema = {
  claimToken: handoffClaimTokenSchema,
  scanId: z.uuid(),
};
