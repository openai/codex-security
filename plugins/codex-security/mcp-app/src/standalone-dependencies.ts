// Only SDK builds include the local inventory and OSV matcher.
export const prepareDependencyReview:
  | ((scan: Record<string, unknown>, signal: AbortSignal) => Promise<void>)
  | undefined = undefined;
