# Daybreak CLI and TypeScript SDK

Use Daybreak to scan code, validate findings and verify fixes. This package
includes the Codex runtime and security plugin. It provides the same workflows
and SDK exports as the matching version of `@openai/codex-security`.

## Install

Use Node.js 22.x (22.22.2 or later), 24.x (24.15.0 or later), or 26.x.

```sh
npm install --global @openai/daybreak
daybreak login
daybreak scan .
```

For a one-off invocation, run `npx @openai/daybreak --help`. Some requests
require [Trusted Access for Cyber](https://chatgpt.com/cyber). The package
name does not change your model selection or access.

## TypeScript SDK

Install `@openai/daybreak` in your project and keep using the `CodexSecurity` API.

```ts
import { CodexSecurity } from "@openai/daybreak";

const security = new CodexSecurity();
try {
  const result = await security.run("/path/to/repository");
  console.log(result.reportPath);
} finally {
  await security.close();
}
```

## Using both packages

The CLI can coexist with `@openai/codex-security`, which still supplies
`cs` and `codex-security`. Each command updates its own package. Use the
same `CODEX_SECURITY_STATE_DIR` to share sign-in state and scan history.
Keep the existing installation if scripts, hooks or MCP registrations use it.

Within an application, use one SDK package name consistently. Classes and
errors from separate installations have different identities. For the
[CLI guide](https://github.com/openai/codex-security/blob/main/sdk/typescript/docs/cli.md)
and [SDK examples](https://github.com/openai/codex-security/blob/main/sdk/typescript/docs/sdk.md),
substitute `daybreak` for the command and `@openai/daybreak` for the package.
Leave configuration file names and environment variables unchanged.
