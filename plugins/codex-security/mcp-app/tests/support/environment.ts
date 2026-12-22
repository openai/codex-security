export function restoreEnv(name: string, value: string | undefined) {
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}

export function saveEnvironment(names: readonly string[]) {
  const saved = names.map((name) => [name, process.env[name]] as const);
  return () => {
    for (const [name, value] of saved) restoreEnv(name, value);
  };
}

export function replaceEnvironment(update: NodeJS.ProcessEnv) {
  const restore = saveEnvironment(Object.keys(update));
  for (const [name, value] of Object.entries(update)) restoreEnv(name, value);
  return restore;
}
