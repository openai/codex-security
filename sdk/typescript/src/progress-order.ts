import type { ScanProgress } from "./worker-progress.js";

// A position identifies the saved event. Multiple progress markers can
// share that event, so its position alone does not order the markers.
export interface MarkerPosition {
  position: number;
  markerIndex: number;
}

export function compareMarkers(left: MarkerPosition, right: MarkerPosition) {
  return left.position - right.position || left.markerIndex - right.markerIndex;
}

export function hasPosition(
  marker: Partial<MarkerPosition>,
): marker is MarkerPosition {
  return marker.position !== undefined && marker.markerIndex !== undefined;
}

export interface SessionProgress extends MarkerPosition {
  update: ScanProgress;
  order?: number;
  // Only native completions retain duplicate markers, for parent ordering.
  kind: "message" | "receipt" | "completion" | "duplicate";
  // This saved occurrence already supplied scope before a delayed live copy.
  inventoryAdmitted?: true;
  scopeFilesTotal?: number;
  projection?: StreamedProgressItem;
}

export interface ProgressItem {
  kind: "message" | "command";
  outputDigest: string;
  persistedOutputDigest: string;
  commandDigest?: string;
}

export interface SessionCompletion {
  position: number;
  item: ProgressItem | null;
  // Keep the command slot after its output signature has been consumed.
  kind?: "command";
  lastCommandProgress?: SessionProgress;
  // An exact completion, or a complete projection bounded by an exact anchor.
  // The latter does not identify the live command's occurrence.
  projection?: StreamedProgressItem;
}

export interface ParentProgressMarker {
  progress: ScanProgress;
  index: number;
  order: number;
  accepted: boolean;
  scopeFilesTotal?: number;
  // Source coordinates of a complete saved projection, not a live occurrence.
  projection?: MarkerPosition;
}

export interface ProgressOrder extends Partial<MarkerPosition> {
  order: number;
  live?: StreamedProgressItem;
  source?: SessionProgress;
}

export interface OrderedProgress extends ProgressOrder {
  progress: ScanProgress;
}

export interface LiveInventory extends OrderedProgress {
  marker: ParentProgressMarker;
  live: StreamedProgressItem;
}

export type InventoryEvidence = OrderedProgress &
  MarkerPosition & {
    afterLive?: StreamedProgressItem;
  };

export function liveProgress(
  live: StreamedProgressItem,
  marker: ParentProgressMarker,
) {
  return {
    progress: marker.progress,
    order: marker.order,
    markerIndex: marker.index,
    position: live.position ?? undefined,
    live,
  };
}

export function savedProgress(source: SessionProgress) {
  return {
    progress: source.update,
    position: source.position,
    markerIndex: source.markerIndex,
    order: source.order ?? 0,
    source,
  };
}

/** Prefer greater coverage, then the later source at equal coverage. */
export function preferProgress(
  candidate: OrderedProgress,
  current: OrderedProgress | null | undefined,
  completed = current?.progress.filesCompleted,
): boolean {
  if (!current || completed === undefined) return true;
  return candidate.progress.filesCompleted === completed
    ? compareProgressOrder(candidate, current) > 0
    : candidate.progress.filesCompleted > completed;
}

// A live parent keeps authority over an unresolved saved prefix. Once an exact
// anchor bounds that prefix, source order also governs admission and display.
// Independent workers and legacy projections still use observation order.
export function compareProgressOrder(
  left: ProgressOrder,
  right: ProgressOrder,
): number {
  const source = compareSourceOrder(left, right);
  if (source !== undefined) return source;
  // A display preference is not source proof. Keep current live authority over
  // an unresolved prefix, while retaining that prefix for later reconciliation.
  if (left.live?.after !== undefined && right.position !== undefined) return 1;
  if (right.live?.after !== undefined && left.position !== undefined) return -1;
  const observedOrder = (candidate: ProgressOrder) => {
    const { source } = candidate;
    const marker = source?.projection?.markers[candidate.markerIndex ?? 0];
    // A complete source projection retains its originating live order even
    // when polling observes that copy after a newer unpositioned phase.
    return source !== undefined &&
      marker !== undefined &&
      progressKey(marker.progress) === progressKey(source.update)
      ? marker.order
      : candidate.order;
  };
  return observedOrder(left) - observedOrder(right);
}

export function compareSourceOrder(
  left: ProgressOrder,
  right: ProgressOrder,
): number | undefined {
  const leftPosition = left.position ?? left.live?.position;
  const rightPosition = right.position ?? right.live?.position;
  if (leftPosition != null && rightPosition != null)
    return (
      leftPosition - rightPosition ||
      (left.markerIndex ?? 0) - (right.markerIndex ?? 0)
    );
  if (leftPosition != null && right.live?.after !== undefined)
    return leftPosition >= right.live.after ? 1 : undefined;
  if (rightPosition != null && left.live?.after !== undefined)
    return rightPosition >= left.live.after ? -1 : undefined;
  return undefined;
}

export interface StreamedProgressItem {
  markers: ParentProgressMarker[];
  // Live review admission rejects later zero inventories in this same item,
  // even if recovered scope subsequently invalidates that review's cutoff.
  reviewMarker?: number;
  item: ProgressItem | null;
  position: number | null;
  // First saved position proved to follow an otherwise unpositioned live item.
  after?: number;
}

export function progressKey(progress: ScanProgress): string {
  return `${progress.phase}:${progress.filesCompleted}:${progress.filesTotal}`;
}
