export function restoreEnv(name: string, value: string | undefined) {
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}

export function saveEnv(...names: string[]) {
  const previous = names.map((name) => [name, process.env[name]] as const);
  return () => {
    for (const [name, value] of previous) restoreEnv(name, value);
  };
}
