interface HeadDriftMonitorOptions {
  expectedRevision: string;
  readRevision: (signal: AbortSignal) => Promise<string | null>;
  signal: AbortSignal;
  onDrift: () => void;
}

export function startHeadDriftMonitor(
  options: HeadDriftMonitorOptions,
): () => void {
  const controller = new AbortController();
  const signal = AbortSignal.any([options.signal, controller.signal]);
  let timer: NodeJS.Timeout | undefined;
  signal.addEventListener("abort", () => clearTimeout(timer), { once: true });

  async function check(): Promise<void> {
    try {
      const revision = await options.readRevision(signal);
      if (
        !signal.aborted &&
        revision !== null &&
        revision !== options.expectedRevision
      ) {
        controller.abort();
        options.onDrift();
      }
    } finally {
      if (!signal.aborted) timer = setTimeout(poll, 1_000).unref();
    }
  }

  function poll() {
    if (signal.aborted) return;
    void check().catch(() => {
      // Failed reads and warning observers must not interrupt the scan.
    });
  }

  poll();
  return () => controller.abort();
}
