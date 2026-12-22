export type SignalName = "SIGINT" | "SIGTERM";
export const DUPLICATE_SIGNAL_WINDOW_MS = 500;

interface SignalListeners {
  addSignalListener(signal: SignalName, listener: () => void): void;
  removeSignalListener(signal: SignalName, listener: () => void): void;
}

export function listenForSignals(
  dependencies: SignalListeners,
  receive: (signal: SignalName, remove: () => void) => void,
) {
  const interrupt = () => receive("SIGINT", remove);
  const terminate = () => receive("SIGTERM", remove);
  function remove() {
    dependencies.removeSignalListener("SIGINT", interrupt);
    dependencies.removeSignalListener("SIGTERM", terminate);
  }
  dependencies.addSignalListener("SIGINT", interrupt);
  dependencies.addSignalListener("SIGTERM", terminate);
  return { onInterrupt: interrupt, remove };
}

export function listenForAbort(
  dependencies: SignalListeners & { now(): number },
  controller: AbortController,
  onRepeatedSignal?: (signal: SignalName) => void,
): () => void {
  let firstSignalAt = 0;
  return listenForSignals(dependencies, (signal, remove) => {
    if (onRepeatedSignal !== undefined) {
      if (controller.signal.aborted) {
        // Ignore duplicate initial delivery; a later or different signal exits.
        if (
          controller.signal.reason === signal &&
          dependencies.now() - firstSignalAt < DUPLICATE_SIGNAL_WINDOW_MS
        )
          return;
        remove();
        onRepeatedSignal(signal);
        return;
      }
      firstSignalAt = dependencies.now();
    }
    controller.abort(signal);
  }).remove;
}
