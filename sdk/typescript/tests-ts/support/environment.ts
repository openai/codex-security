export function preserveEnvironment(...names: string[]) {
  const previous = new Map(names.map((name) => [name, process.env[name]]));
  return {
    get: (name: string) => previous.get(name),
    [Symbol.dispose]() {
      for (const [name, value] of previous) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    },
  };
}
