export const BULK_SCAN_MODES = ["standard", "deep"] as const;
export const SCAN_MODES = [...BULK_SCAN_MODES, "leads"] as const;
export type ScanMode = (typeof SCAN_MODES)[number];

export function isScanMode(mode: unknown): mode is ScanMode {
  return SCAN_MODES.some((value) => value === mode);
}
