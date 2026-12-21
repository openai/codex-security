/** Serialize each key in invocation order, even when a predecessor fails. */
export class AsyncLock<Key = void> {
  private readonly tails = new Map<Key, Promise<void>>();

  run<T>(operation: () => Promise<T>, key: Key): Promise<T> {
    const previous = this.tails.get(key) ?? Promise.resolve();
    const result = previous.then(operation);
    const release = () => {
      if (this.tails.get(key) === tail) this.tails.delete(key);
    };
    const tail = result.then(release, release);
    this.tails.set(key, tail);
    return result;
  }
}
