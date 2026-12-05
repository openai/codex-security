import type { OwnerResolver } from "#plugin-shared/owners/types";

export async function ownerPlugin(): Promise<OwnerResolver> {
  // SDK calls must share the caller's checkout module and its async campaign
  // scope. The standalone workbench bundle has its own copy of that module.
  return (await import("./shared/owners/owner-report.js")).ownerResolver;
}
