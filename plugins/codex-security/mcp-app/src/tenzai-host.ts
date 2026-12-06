// At process startup, retain the credential only in the trusted validation
// resolver. Worker snapshots and local helpers inherit the remaining variables.
export function takeTenzaiToken(environment = process.env) {
  const name = "TENZAI_SERVICE_ACCOUNT_TOKEN";
  const token = environment[name];
  for (const key of Object.keys(environment)) {
    if (key.toUpperCase() === name) delete environment[key];
  }
  return token;
}
