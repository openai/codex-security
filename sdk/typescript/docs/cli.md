# CLI and workflows

The global installation provides both `codex-security` and its short alias `cs`.
They accept the same arguments and options. The examples below use
`codex-security`; you can also use `cs` or, without a global installation,
`npx @openai/codex-security`. See the [installation guide](../README.md#install).

```bash
codex-security --help
codex-security scan --help
codex-security --version
codex-security info --json
```

`--help` lists commands by task; `<command> --help` lists its options.
`info --json` reports package, plugin, runtime, and model details. Record the
[package and plugin versions](sdk.md#package-and-plugin-versions) together when
comparing scans across installations.
`scans` and `findings` default to their `list` subcommands. Global output options
can appear around a subcommand, for example `cs scans --json show`. Use `--`
after the command to pass the remaining words as literal positional arguments,
including file names that begin with a dash.

## Find a workflow

- [Sign in or configure a provider](#authentication).
- [Scan a repository or selected paths](#scan-options-and-output),
  [configure a Deep Scan](#configure-deep-scans), or
  [save project settings](#project-files).
- [Review one system across repositories](#review-one-system-across-repositories)
  or [run independent bulk scans](#bulk-scans).
- [Choose an import command](#import-vendor-findings-locally) to save a scan,
  collect upstream alerts, or store vendor evidence locally or in Cloud.
- [Inspect saved scans and rerun them](#scan-history-and-reruns),
  [classify severity](#classify-finding-severity), or
  [suggest owners](#suggest-finding-owners).
- [Validate and patch findings](#validate-and-patch-findings) or
  [verify an existing fix](#verify-fixes).
- [Publish to Cloud](#publish-findings-to-cloud) or
  [Linear](#publish-completed-scans-to-linear), or [export results](#exports-and-ci).
- [Investigate a dependency vulnerability](dependency-exploitability.md).
- [Draft a security policy](#generate-a-security-policy).
- [Use a hosted executor](#hosted-standard-scan) or
  [run bulk scans in containers](#containerized-bulk-scans).

## Experimental dependency investigations

Use `cs exploitability check` to investigate whether a CVE or suspected vulnerability applies to a dependency used by your checkout. Enable the experimental command with `CODEX_SECURITY_ENABLE_DEPENDENCY_EXPLOITABILITY=1`.

```sh
export CODEX_SECURITY_ENABLE_DEPENDENCY_EXPLOITABILITY=1
cs exploitability check CVE-2019-10744 --format md --report-file review.md
```

To trace a particular path, add `--sources handle --sinks defaultsDeep`. Repeat either flag for more functions. Omit a flag to discover that end of the path.

If your platform already runs an agent, give it the Markdown from `cs exploitability run skill`. The agent can drive the investigation with `cs exploitability run` without starting another model.

The [dependency exploitability guide](dependency-exploitability.md) covers [source and sink selection](dependency-exploitability.md#trace-an-input-to-a-vulnerable-function), captured stacks, report verdicts and hosted agent integration.

## Updating the CLI

Run `cs update` to update an npm global installation managed by the running
Node distribution. It uses Node’s bundled npm, the public npm registry, and
disabled lifecycle scripts. If you use a custom registry or proxy, run your
package manager’s update command directly.

The legacy `cs --update` spelling also works. Invoke the updater or the stdio
server (`cs --mcp`) on its own.

For a project dependency, `cs update` prints the package-manager command for
you to run in the declaring project. For other global installations it prints
the corresponding package-manager command and installation location. For npx,
use `npx @openai/codex-security@latest` on the next run. For a standalone
release, download and extract the latest release.

Interactive update notices use the same installation detection. Set
`CODEX_SECURITY_NO_UPDATE_NOTICE=1` to disable these notices. Explicit updates
are available with notifications disabled.

## Authentication

Sign in with ChatGPT, or supply an API key for CI:

```bash
codex-security login
codex-security scan .

# Save an API key from the environment.
printenv OPENAI_API_KEY | codex-security login --with-api-key
```

`OPENAI_API_KEY` and `CODEX_API_KEY` also work without saving a login.
Status reports the configured spelling of the selected variable. Environment
keys apply to the current command. Only `login --with-api-key` saves them.
`login --with-access-token` accepts a Codex access token on stdin.
Choose one sign-in mode. Pipe the credential on stdin for either credential
option. Saved API keys must contain only visible ASCII characters. If a pasted
key fails this check, copy the original again. Access-token environment
variables are not scan API keys.

On remote or headless machines, use `login --device-auth` if your workspace
allows it. If device auth is disabled, use SSH forwarding below.

On Windows, set a key in PowerShell:

```powershell
$env:OPENAI_API_KEY = "<your-api-key>"
codex-security scan C:\code\repository
```

### Remote login with SSH forwarding

On your local machine, open a tunnel to the remote host:

```bash
ssh -L 1455:localhost:1455 user@remote-host
```

Run `codex-security login` in that SSH session and open its sign-in URL in
your local browser. Keep SSH connected until login finishes.

### OpenAI credentials

Interactive scans ask which credentials to use when both ChatGPT and an
environment API key are available. A dedicated sign-in takes precedence. After
`codex-security logout`, the prompt skips the ambient sign-in until you log in
again. Noninteractive commands prefer
`OPENAI_API_KEY`, then `CODEX_API_KEY`, then stored credentials. Choose explicitly
with `--auth`:

```bash
codex-security scan . --auth chatgpt
codex-security scan . --auth api-key
codex-security patch OCCURRENCE_ID --auth chatgpt
codex-security verify-fix OCCURRENCE_ID --auth api-key
```

With the OpenAI provider, `--auth chatgpt` ignores environment API keys.
`--auth api-key` requires a key.
The default is `auto`. Scans, validation, patching, and fix verification share
the stored login. Patch follow-up assessments and `scan --patch` retain the
chosen authentication. Environment keys do not replace the saved login.
The SDK uses `auth` on `run()`, `validate()`, and `preflight()`.

The `openrouter` and `fireworks` presets use their provider API key even
with `--auth chatgpt`. This also applies when you override the preset's
endpoint or `env_key`. Requests use the account associated with that key.
To use your ChatGPT sign-in, select the OpenAI provider instead.

For a scan using a custom native provider, `auto` and `api-key` use the
environment variable declared by `model_providers.<id>.env_key`, including
when a Codex file profile selects that provider. Set that variable before
starting the scan. To use `--auth chatgpt`, select a provider configured for
account authentication. A custom provider that requires its own key cannot
honor that combination.

If a custom provider sets `requires_openai_auth = false` and declares neither
an `env_key` nor an authentication command, `auto` uses the native provider
configuration. Model requests need no OpenAI key or saved sign-in. Codex
can still use the saved workspace login and its endpoint for workspace policy.
The SDK reports this as `authentication.method = "host"`.

Automatic component planning and finding comparison follow the same provider
selection. With `auto`, they use the selected provider's `env_key` or its native
authentication settings, including `env_http_headers` mappings.

Stored OpenAI credentials live in
`$CODEX_SECURITY_STATE_DIR/codex-home`, or
`$CODEX_HOME/state/plugins/codex-security/codex-home`. Keep the state and
output directories outside the target and every enclosing Git worktree,
including when scanning a nested repository. This private home also serves
providers with `requires_openai_auth = true`.

If you manually hard-linked the two homes’ `auth.json` files, keep both homes
accessible when running `codex-security logout`. When the CLI verifies the
two hard links, it removes the private link before invoking native logout.
If the ambient home is unavailable, the configured credential store handles
logout normally.

Codex carries credential-storage, forced-login, and workspace settings from the
ambient configuration into this home. Managed-device policies still apply;
workspace-managed policies may require ChatGPT credentials even with an API key.
Without an overriding environment API key, scans and status checks import
existing file-based Codex credentials when this home is empty. Import errors make
`login status` exit with code 2 and SDK `account()` reject its promise. Logout
disables imports until you log in again. Status imports and logout share the
credential-home lock so a concurrent status check cannot restore credentials
after logout completes.

For validation, patching, fix verification and dependency investigations, keep
`CODEX_HOME` and its `config.toml` outside the target and any enclosing Git
worktree. This also applies to linked homes and configuration files.

Scans and status checks expand a home-relative `CODEX_HOME` using the caller's
`HOME` or `USERPROFILE` environment setting.

On Windows, if your sandbox can write to your profile, provision a state
directory outside its writable tree and the scanned repository. Only you and
trusted administrators should be able to access its contents or replace it.
New entries should inherit those permissions. Protect any credentials and
reports left in the previous directory. Set the new path in each PowerShell
session before using the CLI or SDK.

```powershell
$env:CODEX_SECURITY_STATE_DIR = (Resolve-Path -LiteralPath 'D:\Private\MyAccount\codex-security' -ErrorAction Stop).ProviderPath
```

If you use file-based ChatGPT credentials with both Codex and Codex Security,
run `codex-security login` before your first scan or status check to give Codex
Security its own session. An imported sign-in shares a single-use refresh token.
When either client renews it, the other client's next refresh can fail even
while its login status reports that it is signed in.

If Codex Security reports that the refresh token was already used, run
`codex-security logout`, then `codex-security login`. If your Codex CLI or app
reports that error, sign out and sign back in there.

Use `codex-security login status --json` in automation. Its stdout reports `authenticated`, the effective authentication `method`, and the environment variable name when an API key takes precedence. When an API key takes precedence, stderr names the variable that configures it. This offline status check also labels the separate stored sign-in diagnostic. The command keeps the exit status of the human-readable status check.

`login status` checks the default credentials in the current CLI environment. To inspect the authentication method planned for a specific scan, run `codex-security scan --dry-run --json` with the same target, provider, authentication options, and project configuration.

For other refresh errors, check `codex-security login status`. Retry if the
sign-in recently changed. Otherwise run `codex-security logout`, then
`codex-security login`.
Some cybersecurity requests and protected findings require
[Trusted Access for Cyber](https://chatgpt.com/cyber).

### Daybreak opt-in

Use `--codex daybreak=true` for native Codex selection. This can choose Red
when a model offers Red without Blue. Leave the toggle unset for the
[scan default](#select-a-cyber-access-program), or set it to `false` for Standard.

```bash
codex-security scan . --codex daybreak=true
codex-security scan . --mode deep --codex daybreak=true
```

In the SDK, use `new CodexSecurity({ codexOverrides: { daybreak: true } })`.
In project files, set `daybreak: true` inside the `codex` mapping. Use `false`
to explicitly turn it off.
The setting carries through saved scan recipes, resumed scans, Deep Scan
discovery workers, and `scan --patch`. Standalone `validate`,
`patch`, and `verify-fix` accept the same `--codex daybreak=true` override.
Threads created by these commands retain the setting when resumed in Codex.
Scans use isolated configuration, so set it on the CLI, SDK client, or project
file even if it is enabled in your personal Codex configuration.

For the plugin inside Codex, use the desktop Daybreak toggle or `/daybreak` in
an interactive CLI session. For headless Codex, use `codex exec -c daybreak=true`
or set top-level `daybreak = true` in the configuration loaded by the runner.
Deep Scan inherits the active turn's effective access program from its saved
Codex session, including an explicit Standard selection. Discovery workers retain that selection when resumed. If the host does not supply a
persisted turn context, workers use their runner configuration; CLI and SDK scans
use the explicit scan settings above.

The Daybreak toggle requires the built-in OpenAI provider and compatible account or API
project access. Codex selects the available program; this setting does not
grant access. An explicit [Cyber access program](#select-a-cyber-access-program)
takes precedence over the toggle for that turn.

On Amazon Bedrock, set `AWS_REGION` and pass
`--provider amazon-bedrock --model <mantle-model-id>` for your provisioned model.
Bedrock selects Daybreak through the model ID. Scans reject
`--cyber-access-program` with Bedrock, even for `standard`.
See [Daybreak model IDs and Mantle regions](https://github.com/openai/codex-security/blob/main/docs/bedrock.md#daybreak-blue-and-red).

### Daybreak Blue with an API key

The [Responses API defaults](https://developers.openai.com/api/docs/guides/daybreak#understand-defaults-when-omitted)
can apply Daybreak Blue to compatible mainline models when the API organization
and project have access. An omitted `access_programs.cyber` field does not by
itself mean that Daybreak treatment is disabled.

To require Daybreak Blue, select a compatible model and request Blue
explicitly. If you use `--max-cost` or the SDK's `maxCostUsd`, choose a model
with built-in pricing so the scan can enforce the limit.

```bash
codex-security scan /path/to/repository \
  --auth api-key --model "<model>" --cyber-access-program daybreak_blue
```

In the SDK, select your model through `codexOverrides.model` and pass
`auth: "api-key"` and `cyberAccessProgram: "daybreak_blue"` in the scan options.
`access_programs.cyber` is a Responses API field. Use `--cyber-access-program`
instead of passing it as a `--codex` configuration key.

### Select a Cyber access program

With bundled Codex and the built-in OpenAI provider, scans check the selected
model's catalog entry for the scan credentials. They prefer Blue, then Standard.
If automatic selection finds only Red in the catalog, the scan stops before inference.
`init` and `scan --dry-run` stay offline.

When a scan uses a separate OpenAI API key, Codex reads workspace policy using
the saved workspace login and its `chatgpt_base_url`. The project's
`openai_base_url` routes model requests.

If metadata is missing, policy prevents discovery, or a saved login cannot use
a private catalog URL, the scan warns and requests Standard. This can override
an API default of Blue. Supply a local `model_catalog_json` or choose a program
explicitly to avoid that fallback.

For `scan` and `scan-components`, pass `--cyber-access-program` with `standard`,
`daybreak_blue`, or `daybreak_red`. An explicit CLI or SDK choice overrides
`scan.cyber_access_program` in the project file. For `bulk-scan`, set
`scan.cyber_access_program` in the project file. The bulk command does
not accept `--cyber-access-program`.
An explicit program overrides the native `daybreak` toggle. Custom launchers
keep their native defaults, which can include Red.

Automatic selection requests Standard when `features.cli_daybreak` is off.
Explicit API-key choices enable program forwarding unless
`features.api_key_cyber_access_programs` is disabled. With forwarding disabled,
automatic API-key scans stop before inference to avoid a server default of Red.

Workers, planning, matching, and follow-ups use the selected program.
Resuming a scan preserves its program. A fresh rerun repeats automatic
selection unless the original program was explicit.

### Native command authentication and other providers

SDK callers can select a native command provider through
`codexOverrides.model_providers.<id>.auth` and `model_provider`, including a
selected profile. Codex runs the credential helper and renews its token. Scans,
comparisons, and deduplication preserve that selection. Relative helper paths and
`auth.cwd` resolve from `CODEX_HOME` (default `~/.codex`). Comparisons and reviews
also honor the selected command provider in that home's `config.toml`.

For OrcaRouter, save this profile in `$CODEX_HOME/orcarouter.config.toml`
(default `~/.codex/orcarouter.config.toml`), then run
`codex-security scan . --codex 'profile="orcarouter"'`. Sign in to the 1Password CLI and
replace the secret reference below with the one for your router key.

```toml
model = "orcarouter/fusion"
model_provider = "orcarouter"

[model_providers.orcarouter]
name = "OrcaRouter"
base_url = "https://api.orcarouter.ai/v1"
wire_api = "responses"

[model_providers.orcarouter.auth]
command = "op"
args = ["read", "op://Private/OrcaRouter/credential"]
```

This profile was tested up to the outgoing Responses request using a local service.

For other providers, set their key and select a model the provider supports:

```bash
export OPENROUTER_API_KEY="<your-openrouter-api-key>"
codex-security scan . --provider openrouter --model anthropic/claude-sonnet-4.5

export FIREWORKS_API_KEY="<your-fireworks-api-key>"
codex-security scan . --provider fireworks --model accounts/fireworks/models/qwen3-235b-a22b
```

When CLI or project settings select an external provider, supply its model
with `--model` or native configuration. A provider selected only by a native
Codex profile file can use the default model. An explicit
`--provider openai` selects OpenAI. Omit `--provider` to retain the configured
provider.

For Opper, save this profile in `$CODEX_HOME/opper.config.toml`
(default `~/.codex/opper.config.toml`). Opper requires `web_search = "disabled"`.

```toml
model_provider = "opper"
model = "anthropic/claude-sonnet-4-6"
web_search = "disabled"

[model_providers.opper]
name = "Opper"
base_url = "https://api.opper.ai/v3/compat"
wire_api = "responses"
env_key = "OPPER_API_KEY"
```

Set `OPPER_API_KEY` in your environment and run
`codex-security scan . --codex 'profile="opper"'`. Choose a model that supports
tool calling and streaming. Verification covered profile loading and a request to
a local Responses endpoint.
See [Opper's Codex setup guide](https://docs.opper.ai/integrations/coding-agents/codex).

### xAI Responses API

For streaming requests to `https://api.x.ai/v1`, the SDK starts a temporary
adapter on `127.0.0.1`. It exposes the collaboration and Codex Security MCP
tools as functions and replays plaintext subagent messages with their sender
and recipient. The adapter sets `features.incremental_tools=false` so each
request includes the current tool catalog, including when a worker resumes.
Read-only comparisons also use this adapter when your Codex configuration
selects the direct xAI HTTP provider.
xAI's search tool fetches live content. The adapter omits it
when Codex requests cached-only access. [xAI Responses API](https://docs.x.ai/developers/rest-api-reference/inference/responses)

The adapter uses `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY` from the scan
environment. It cannot read OS proxy settings, so it stops before forwarding
requests when `features.respect_system_proxy` is enabled. If you rely on system
proxy settings, use a gateway that supports them.

Set `CODEX_API_KEY` to your xAI key in the scan's environment. Run the command
in a repository you can share with xAI. We verified a delegated Standard scan
against a synthetic HTTPS endpoint. [Direct xAI provider issue](https://github.com/openai/codex-security/issues/2412)

```bash
codex-security scan . --auth api-key --model grok-4.7 --effort low \
  --codex "model_provider='xai'" \
  --codex "model_providers.xai.name='xAI'" \
  --codex "model_providers.xai.base_url='https://api.x.ai/v1'" \
  --codex "model_providers.xai.wire_api='responses'" \
  --codex "model_providers.xai.env_key='CODEX_API_KEY'"
```

#### CLIProxyAPI gateway

Profiles with WebSockets enabled and other endpoints, including local gateways,
retain their native behavior. CLIProxyAPI provides its own namespace translation.

Install CLIProxyAPI v8.0.59 and save this gateway config outside the scanned
repository in a file readable only by the gateway user. Replace the placeholders
with a private client key of your choice and your xAI API key.
[CLIProxyAPI release](https://github.com/router-for-me/CLIProxyAPI/releases/tag/v8.0.59)

```yaml
config-version: 8
server:
  host: "127.0.0.1"
  port: 8317
access:
  api-keys: ["<gateway-client-key>"]
api-keys:
  xai:
    - name: scan
      base-url: "https://api.x.ai/v1"
      models:
        - name: "grok-4.7"
      keys:
        - api-key: "<xai-api-key>"
oauth:
  auth-dir: "~/.cli-proxy-api-xai"
```

Start the gateway in one shell.

```bash
cli-proxy-api -config /path/to/private/config.yaml -local-model
```

In a second shell on the same machine or in the same container, set
`CODEX_API_KEY` to the client key from `access.api-keys` and run the scan.

```bash
codex-security scan . --auth api-key --model grok-4.7 --effort low \
  --codex "model_provider='xai'" \
  --codex "model_providers.xai.name='xAI'" \
  --codex "model_providers.xai.base_url='http://127.0.0.1:8317/v1'" \
  --codex "model_providers.xai.wire_api='responses'" \
  --codex "model_providers.xai.env_key='CODEX_API_KEY'" \
  --codex 'features.multi_agent_v2.max_concurrent_threads_per_session=1'
```

The one-thread setting keeps Standard scans from spawning subagents. Without it,
the gateway can forward a subagent's `agent_message` on a later request, which
xAI rejects with HTTP 422. A contributor completed a live Standard scan with
this setting. Deep Scan workers have separate concurrency settings and remain
unverified with this gateway.

The SDK has no built-in price for `grok-4.7`, so it rejects `--max-cost` for this
model before starting a scan.

### Hugging Face compatibility

In compatibility testing, Codex 0.166.0 sent its scan-completion tool inside a
`namespace` and could request `web_search`. Hugging Face's published Responses
implementation accepts `function` and remote `mcp` tool declarations. A named
Hugging Face scan provider is deferred until the scanner and router can exchange
the tools a complete scan requires. [Hugging Face's implementation notes](https://huggingface.co/docs/inference-providers/en/guides/gpt-oss#responses-api)
and [request schema](https://github.com/huggingface/responses.js/blob/0e3e84c469a9f59ad16e2eb3a0d6f1c4de637a7b/src/schemas.ts#L219-L232).

### Amazon Bedrock

Use AWS credentials and a region with access to the exact Bedrock model ID:

```bash
export AWS_PROFILE="security-scan"
export AWS_REGION="us-east-2"
codex-security scan . --provider amazon-bedrock --model openai.gpt-5.6-luna
```

Run credential setup and the scan in the same shell or job. Bedrock scanning
uses AWS authentication, including in Deep Scan workers; it does not need an
OpenAI API key or separate CLI login. Publishing to Cloud requires separate
ChatGPT credentials. `info` and `--dry-run` do not verify AWS access.

See the [Bedrock guide](https://github.com/openai/codex-security/blob/main/docs/bedrock.md)
for credential alternatives, restricted-model access, cost estimates, and
reasoning-summary configuration.

### Google Cloud Vertex AI cost estimates

The SDK estimates Standard online inference costs for OpenAI models served by
Google Cloud's Model as a Service (MaaS). Rates are in USD per million tokens.
[Google Cloud partner model pricing](https://cloud.google.com/model-garden/partner-models/pricing)
and [OpenAI model locations](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/maas/openai).

| Managed model ID           | Location                | Input | Cached input | Output |
| -------------------------- | ----------------------- | ----: | -----------: | -----: |
| `openai/gpt-oss-120b-maas` | `global`                | $0.09 |        $0.09 |  $0.36 |
| `openai/gpt-oss-20b-maas`  | `us-central1` (retired) | $0.07 |       $0.007 |  $0.25 |

Google publishes a cache-hit discount only for 20B, so the estimator uses the
ordinary input rate for cached 120B tokens. Google retired the managed 20B
endpoint on October 21, 2026. The SDK retains its rates for historical usage.
[Google Cloud retirement schedule](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/deprecations/open-models).

To estimate recorded usage locally, pass the managed model ID and the GCP
provider to `estimateScanCost`.

```ts
import { estimateScanCost } from "@openai/codex-security";

const cost = estimateScanCost(
  "openai/gpt-oss-120b-maas",
  { input_tokens: 1_000_000, output_tokens: 500_000 },
  { provider: "gcp" },
);
// cost?.estimatedUsd is 0.27.
```

Google documents the managed GPT OSS IDs on its shared chat-completions API.
The bundled Codex `gcp` provider uses Google's Responses API with a separate
frontier model catalog. Google has published no Standard token rates for that
catalog, including GPT-6 Astra, GPT-6.1 Sol, GPT-6.1 Terra, and GPT-6 Luna.
Those scans record token usage and require a published price to use
`--max-cost`. Self-deployed Model Garden endpoints incur infrastructure charges.
[Google Cloud's preview announcement](https://cloud.google.com/blog/products/ai-machine-learning/google-cloud-brings-openai-models-to-customers).

## Generate a security policy

Use `policy` to draft or update `SECURITY.md` before a scan. The policy describes
the project's security boundaries and what should count as a finding. This step
is optional: you can scan with an existing policy or without one.

From the repository root, run:

```bash
codex-security policy .
```

The command saves a draft outside the repository and leaves existing files
unchanged. In a terminal, it asks about facts the source cannot establish and
shows the proposed diff.

1. Read the saved `SECURITY.md`, diff, and **Review notes**. Edit the draft as
   needed. Preserve reporting instructions and confirm exclusions, accepted
   risks, and severity decisions with the project owner.
2. If you choose to use the draft, copy only the reviewed `SECURITY.md` to the
   displayed **Policy target**. Keep the supporting documents outside the
   repository.
3. Run `codex-security scan .`. The scan reads the policy from the repository.

If you reject the draft, skip the copy and scan with your existing policy or
without one. If the command reports that `SECURITY.md` is already up to date, no
copy is needed; review any notes and continue to the scan.

You can leave answers blank during generation. Keep unresolved decisions
explicit in any policy you adopt, or scan without adopting the draft while you
resolve them. Regenerate if relevant source or neighboring policies changed
during generation.

### Existing policies and components

If your existing root or component `SECURITY.md` already describes the relevant
security boundaries, scan with it directly. To propose an update, use `policy .`
for the root policy or select a component:

```bash
codex-security policy . --path services/api
```

This drafts `services/api/SECURITY.md`, whether or not that file already exists.
The repository defaults to the current directory. A component inherits policies
from its Git root, with the closest policy taking precedence. Inherited policies
may refer to ancestor `SECURITY.md` files or the checkout's `.github/SECURITY.md`
and `docs/SECURITY.md`; they cannot widen the component's scope.

A `.github/SECURITY.md` or `docs/SECURITY.md` often describes how to report
vulnerabilities. Keep those instructions: these files do not automatically
provide repository-wide scan guidance. Use a root `SECURITY.md` for that guidance,
or a component `SECURITY.md` for guidance specific to that directory. Before
replacing the policy target, check whether either reporting file links to it;
the replacement can affect their guidance too.

### Generation options and saved files

Generation describes the system, builds a threat model, then drafts the policy.
Add context with `--knowledge-base`:

```bash
codex-security policy . --knowledge-base architecture.md
```

| Invocation                  | Result                                                   |
| --------------------------- | -------------------------------------------------------- |
| `policy . --json`           | Generate without prompts; return paths and review notes. |
| `policy . --format md`      | Generate and write the draft to stdout.                  |
| `policy . --dry-run --json` | Check local inputs without calling Codex.                |

`--headless` leaves unanswered questions in the review notes. By default, files
go in the Codex Security state directory. To choose a location, use an empty
directory outside every enclosing checkout and its Git metadata:

```bash
codex-security policy . --path services/api --headless \
  --output-dir /path/outside/repository/api-policy --json
```

| Artifact               | Contents                                        |
| ---------------------- | ----------------------------------------------- |
| `SECURITY.md`          | Policy draft.                                   |
| `threatmodel.md`       | Threat model with source references.            |
| `project-spec.md`      | System description and security boundaries.     |
| `previous-SECURITY.md` | Original policy used for the diff.              |
| `policy-draft.json`    | Target, hashes, stage status, and review notes. |

Keep supporting documents private until reviewed for disclosure. If a policy
used for guidance changes during generation, including a nested or reporting
policy, the documents remain for inspection but no completed-draft manifest
is written. A preview failure reports saved paths.

`--max-cost` applies to the whole generation. Progress goes to stderr;
`--json` includes status and estimated cost. `--full-output` reports failures
with `ok: false`. If a stage cannot inspect required evidence, generation stops
and keeps completed documents. If the final stage produces a partial draft,
check the `blocked` status and review notes in `policy-draft.json` for the
reason. Fix the problem and retry in a new directory.

### Source access and restrictions

The command uses scan authentication and read-only access to the selected source.
It denies Git metadata, the credential home, and private runtime configuration,
disables network, web, apps, and MCP, and uses only Codex's core shell environment.
On Unix, filesystem reads are limited to the selected source, runtime files, and
review artifacts. Windows' elevated sandbox requires broader local read access,
including sibling components, while keeping those explicit denials and read-only
permissions. Ambient Codex authentication and provider-profile files remain
excluded; Windows resolves file-pattern denials when each sandboxed command
starts. Knowledge-base text stays in private review artifacts during
generation and is removed afterward.

Targets and links stay within the checkout and outside Git metadata. Linked
worktrees and initialized submodules use their own roots. For a separate Git
directory, set `core.worktree` to the checkout's absolute path; use
`git worktree repair` for moved linked worktrees.

Generation currently fails on Unix directories with non-UTF-8 names. On macOS,
the bundled runtime does not fully enforce write restrictions under `/tmp`
(including `/private/tmp`); keep source and artifacts elsewhere when read-only
enforcement is required. See the
[upstream sandbox issue](https://github.com/openai/codex/issues/32395).

### Generate a policy from TypeScript

```ts
import { CodexSecurity } from "@openai/codex-security";

const security = new CodexSecurity();
try {
  const draft = await security.generatePolicy("/path/to/repository", {
    path: "services/api",
    knowledgeBasePaths: ["/path/to/architecture.md"],
    onStage: (stage) => console.error(stage),
  });
  console.log(await security.previewPolicy(draft));
  // Review the saved policy at draft.draftPath before installing it.
} finally {
  await security.close();
}
```

`preflightPolicy()` checks local inputs. `previewPolicy()` previews the supplied
in-memory draft and escapes terminal controls; editing its saved file does not
change that object. `securityPolicyDiff()` returns a raw diff for files and other
non-terminal uses. Both preview methods compute the diff in Node without
discovering or launching Python; `pythonPath` and `PYTHON` do not affect previews.

The optional second argument to `securityPolicyDiff(draft, python, signal)` is
deprecated. Interpreter paths, including paths returned by a resolver callback,
no longer select an executable or get validated. For compatibility, an explicitly
supplied resolver is still awaited when the draft changes, and any error it throws
propagates. Omit that argument for new code, or pass `undefined` when supplying a
cancellation signal. Source freshness is checked before and after computing the
diff.

`generatePolicy()` accepts `auth`, `path`, `knowledgeBasePaths`, `outputDir`,
`maxCostUsd`, `signal`, and progress/cost callbacks. `answerQuestions` receives
groups of up to three owner questions and a cancellation signal. Without the
callback, questions remain unresolved.

## Scan options and output

```bash
codex-security scan .
codex-security scan . --path src --path tests
codex-security scan . --exclude-path examples/
codex-security scan . --diff origin/main --json
codex-security scan . --working-tree
codex-security scan . --owner-suggestions
codex-security scan . --output-dir /path/outside/repository/results --dry-run
```

Standard mode runs discovery and validation for the selected scope. Once it
has a usable threat model, it can save a first draft before validating any
findings. Deep mode uses repeated discovery workers, then combines and
validates their findings. Deep scans support repository and path targets.

`--path` selects files or directories. A finding must have at least one location
in the selected scope. For a diff, include a location in a changed file, even
when the finding also covers unchanged supporting code.

Preflight rejects path targets the saved manifest cannot represent, including
a drive-like prefix, a literal backslash on POSIX or an ASCII control character.

Repeat `--exclude-path` to exclude literal
repository-relative files or directories, including all descendants of a directory.
Exclusions take precedence over `--path`, also apply to diff and Deep scans, and
default to none. For persistent exclusions, set `scan.exclude_paths` in a selected
project config. CLI exclusions replace that configured list. Excluded files remain
readable as context, but findings whose locations are all excluded are removed
from scan results.
The scan summary and saved scan details
show requested paths and exclusions. `coverage.deferred` records unfinished
requested work separately from optional `coverage.openQuestions` follow-up.
Human-readable output quotes ambiguous paths, while JSON retains their original strings.

A dry run reports `stateDirectory`, the root for saved scan state. It checks the
storage location without creating a scan directory. Deep dry runs report on
stderr that the [worker sandbox](https://github.com/openai/codex-security/blob/main/docs/project-configuration.md#deep-scan-sandbox-qualification)
is untested because no workers start.

With or without a project file, `scan --dry-run --json` shows the selected
`failOnSeverity`, `scanPromptFile`, `validationPromptFile`, and `postScanPromptFile`
when set. It reports `cyberAccessProgram` only for an explicit choice. Dry runs
do not check program availability or discover an automatic selection.

Pass boolean scan options as bare flags or use lowercase `=true` or `=false`.

When a cost limit is configured, `scan --dry-run` shows the resolved
`maxCostUsd` and a `costLimitNote` explaining how the scan measures usage
against the limit and why in-flight requests can exceed it.

Whole-codebase and path scans also accept ordinary directories, including SVN
working copies. Their source inventories exclude `.git` and `.svn` metadata.

`--path` scopes a scan to one or more repository-relative files or directories, `--diff REF`
scans committed changes from `REF` to `--head` (default: `HEAD`), and
`--working-tree` scans staged, unstaged, and untracked changes against `--base`
(default: `HEAD`). The two change selectors require Git. All three scope selectors
are mutually exclusive.

Working-tree scans read the files on disk. If you edit a file after staging
it, the scan reviews the latest contents and skips the earlier staged version.
A staged addition removed from disk has no content to review. Scans use the
base for deleted files, including the old name of a renamed regular file.
A regular file replaced by a symbolic link or gitlink is reviewed as a
removal. Scans skip link targets and binary content.

Working-tree snapshots and review inventories include untracked nested Git
repositories. Each nested repository contributes its tracked files and any
untracked files its ignore rules allow. Initialized submodules must be clean
and at the commit recorded by the parent.

Committed-diff scans require a clean, full checkout at the requested head
revision, including when using `--validate`. A different checkout revision or
local changes are rejected before scanning; check out the requested head and
commit or stash local changes before retrying. The check also verifies tracked
files marked `assume-unchanged` and preserves their Git index flags.

`--owner-suggestions` writes optional `owner-suggestions.json` after a completed
committed Git scan, using the same checkout, model, and reasoning effort. Owner
errors leave the base scan completed. The JSON result includes
`ownerSuggestionsPath` or `ownerSuggestionsError`; the sealed findings and
manifest stay unchanged. This option is unsupported for working-tree and
directory snapshots. It works with `--max-cost`: hints are recorded within the
existing scan execution and budget, and the report is finalized without another
model call. Missing hints abstain; invalid hints produce per-finding owner errors.
Use the separate `suggest-owners` command for explicit owner-only jobs.

Repeat `--knowledge-base PATH` for context: UTF-8 text files (including JSON and
SARIF), PDF, DOCX, or directories. Directory traversal skips other binary files;
explicit unsupported binary files are rejected. Supplying `--knowledge-base`
replaces the configured context list. CLI context, prompt, and output paths resolve
from the invocation directory. Bulk scans share this context with every repository.
Select external documents directly. Links in a checkout
must stay inside it. For bulk scans with bare or separate Git storage, use
canonical paths for shared documents and prompt files.

For DOCX files, put guidance in the main document body (`word/document.xml`).
Extraction reads that part and preserves ordinary and positional tabs between words.

Use `--output-dir DIR` to choose where a scan saves its results. The directory
must be empty and outside the scanned directory and enclosing Git worktree.
Existing directories keep their permissions. New output directories on Windows
inherit permissions from their parent. On Unix, new output directories are
private to you by default.

`--archive-existing` moves earlier output to a sibling directory with a unique
suffix, such as `results.previous-ab12cd34` for an output directory named
`results`. If adding the suffix exceeds the filesystem's filename limit on POSIX,
the archive uses a short sibling name starting with `.previous-` and a hash of the
original filename. Both the configured output directory and `--output-dir` support this option. Use `--dry-run` to preview the move. The summary shows the saved directory. Use `scans` to list saved runs and `findings` to list their findings.

Scans also attempt to write SARIF to `<scan-dir>/exports/results.sarif`. If that
optional export fails, the scan can still complete. Use the
[export command](#export-findings) to write or retry SARIF from the saved results.

`--post-scan-prompt-file FILE` sends the file contents as model instructions; it
does not execute a shell script. This best-effort follow-up skips early setup
failures, cancellation, budget exhaustion, and recognized policy refusals from
the primary local Standard turn. A bounded scan cannot run follow-up patching or validation.

Completed scans exit with `0` by default. Configure `--fail-on-severity high`
to return `1` for high or critical findings. Scope exclusions, skipped files, and follow-up notes
do not fail a scan or bypass the findings threshold. Execution, target-integrity,
and required-output failures exit with `2`.

New reports omit `coverage.completeness`. Use `manifest.scan.status` and the
command exit code to distinguish execution failures from findings-policy violations.
Legacy completeness values affect neither.
Bulk and component summaries report completed and failed scans without an
`incomplete` count. Component matching errors have status `failed`.

Usage coverage is separate from execution status. A recorded interruption or a
closed turn without a numeric usage receipt makes usage coverage `partial`, even
if a later turn succeeds. Recorded numeric zero is distinct from a missing
receipt. These checks describe available local records; they cannot reconstruct
requests whose usage was never persisted locally or prove an exhaustive billing
total.

New drafts use the current finding schema: `codeEvidence`, `rootCause`,
`attackPath.dataflow`, and `evidenceRefs`. Source snippets belong in
`codeEvidence`; `rootCause.evidenceRefs` links to them. Legacy aliases and
malformed optional fields are rejected before completion rather than repaired.
This applies to model-authored files, worker results, custom validation, and new
imports. Existing sealed reports remain readable and exportable without
rewriting their contents. Older unfinished drafts must be updated to the current
schema or completed with their original CLI/plugin version.

Completed scans print progress and summaries to stderr and leave stdout empty
unless explicit output options are selected. `--json` aliases `--format json`;
`--headless` uses plain progress and skips interactive questions. Select `--auth`
when a particular credential source is needed. `scan` argument and execution
failures, and `scans rerun` and `scans resume` execution failures with JSON or
JSONL output produce:

```json
{ "status": "failed", "code": "SCAN_FAILED", "message": "..." }
```

With `--full-output`, success appears under `data` in an `ok: true` envelope.
JSON and JSONL failures put the error under `error` in an `ok: false` envelope.
YAML and TOON use the same failed envelope when retained sealed scan results are
available (including TOON selected by default).

For `scan` and `scan import`, `--no-json`, `--no-full-output` and
`--no-token-count` cancel earlier uses of the corresponding output switches.
Repeating a positive switch enables it again. `--no-json` leaves `--format json`
and the `scan import --json FILE` input syntax unchanged.

JSON token windows return the excerpt as a JSON string. With `--full-output`, the
excerpt is in `data` and failure diagnostics remain in `error`.

Always check the exit code before using scan results in automation. If the
target changes during a scan, the command exits with code 2 because the results
no longer represent the current checkout. When sealed results are available,
plain JSON and JSONL return the scan result with `warnings`, even if its manifest
says `completed`. With `--full-output`, check `ok: false` and read the diagnostic
under `error`. The retained manifest, findings, review summary, scan directory
and report path appear under `data`. Unsealed or invalid artifacts are excluded.
This also applies to `scans rerun` and `scans resume`.
For `scans rerun` and `scans resume`, `--filter-output` applies to retained `data`;
selecting an unavailable field can return `null` or omit `data`.

Saved-scan setup failures use the same output shape with
`SCAN_REPLAY_UNAVAILABLE` for `scans rerun` (including when no completed scan is
available) or `SCAN_RESUME_UNAVAILABLE` for `scans resume`. Rerunning an imported
scan uses `SCAN_IMPORT_FAILED` if the import fails. YAML and TOON failures remain
on stderr without `--full-output`, or when retained results are unavailable.

Scan argument errors with JSON or JSONL include a failure code and message.
Argument and execution errors with `--full-output` and JSON or JSONL use an `ok: false`
envelope with `error.code` and `error.message`. Command schema validation errors
with JSON or JSONL retain their field details and name missing or invalid
options by their CLI flags. Diagnostics stay on stderr.
`scan --schema --format json` describes optional caller inputs before defaults
and the fields returned by preflight, completed scans, and execution failures,
including sealed results recovered after an interruption.
See [Exports and CI](#exports-and-ci) for exit codes and CI examples.

### Follow-up finding validation

Scans already validate findings against local source. Add `--validate` to run
the existing standalone validation workflow for each reported finding after
the scan, using the same selected Cyber access program. Validation sends each
finding to the configured model provider. Its review tools have read-only
filesystem access, with network access and web search disabled. Each assessment uses a
separate evidence directory; the combined report is saved as
`<scan-dir>/validation.md`, or a uniquely suffixed report
if that path already exists. Each completed assessment is saved immediately;
failed or interrupted runs retain the partial report. JSON scan output includes
the execution status, completed assessment count, and report path. Completion means the assessments finished,
not that every finding was confirmed. A scan with no findings needs no second
pass.

A workflow retry checks the saved scan against the checkout. Use a new
workflow ID if the source changed or the original scan recorded target drift.

With `--workflow-id`, retries reuse completed assessments for unchanged findings,
source, validation settings, and saved evidence. Missing or changed evidence
causes validation to run again, as do older assessments without recorded evidence
fingerprints. By default, regeneration uses a new evidence directory. An explicit
SDK validation `outputDir` reuses an assessment only when it points to the same
evidence directory. A different destination starts a new assessment. The requested
directory must be empty when regenerating; existing files are never overwritten.
When `--knowledge-base` is supplied, the scan and all follow-up assessments use
one captured copy of those documents. A workflow retry must use the same document
contents. Use a new workflow ID if they changed or if the workflow was created
before document snapshots were bound to follow-up validation.

The report is supplemental: its assessments are not applied to the saved
findings or the `--fail-on-severity` decision. Validation failures exit with
`2` while retaining the completed scan. The additional model calls are not
cost-tracked, so `--validate` cannot be combined with `--max-cost` (including a
configured scan cost limit), `--dry-run`, or `--mock`.

#### Host-side validation providers

`scan.validation.provider` selects an optional host-side provider for the
post-seal follow-up. Select the project file with `-c FILE` or
`CODEX_SECURITY_PROJECT_CONFIG`. A bare `--validate` uses that selection;
`--validate=NAME` overrides the name, retaining the project-file options.
Without a provider, the existing Codex validator is unchanged. This setting
does not change the inference provider selected with `--provider`.

```yaml
scan:
  validation:
    provider: continuum
    continuum:
      environment_id: example
      aws_region: us-east-1
      wait_minutes: 45
```

```sh
codex-security scan . --validate -c codex-security.yaml
```

To send findings from a completed scan, supply its scan ID and the selected
occurrence IDs. `--scan latest` selects the repository's latest completed scan
across linked worktrees. Omitting the IDs submits all open findings in that scan.

Continuum receives titles, summaries, identifiers, severities, CWEs and code
locations. Setting `scan.validation.continuum.include_local_validation` to
`true` also sends the full local `validation.method` and `validation.summary`,
including any secrets in those fields. This setting defaults to `false`.
For a local review before submission, run the CLI scan without `--validate`
and export the complete sealed findings. `scans show` may shorten these fields.

```sh
codex-security export --scan SCAN_ID --export-format json --output -
codex-security validate --scan SCAN_ID -c codex-security.yaml OCCURRENCE_ID --format json
```

The command writes results to stdout and saves accepted assessments in
private host state for patch and verify. It leaves the scan's original
`validation.md` and `validation.json` unchanged and exits with code 1 if
any assessment is unavailable. Check `status` and each item's `disposition` in JSON.
An inconclusive assessment can return `incomplete` with exit code 0. JSON
also includes the AWS finding ID and ARN after acceptance and the issue ID
and ARN when found.

To resume, use the original scan ID, pending occurrence IDs, configuration
and private host state. New uploads and retries without receipts require
the original checkout and scan snapshot. With a receipt, the host can poll
after local edits if the repository still matches the destination. Changing
the payload or environment, or losing the receipt, can create a new AWS
finding. Until a receipt is saved, the request remains in private host state.

In Codex CLI, explicitly select the same project file when requesting a plugin
scan. Standard, diff and Deep Scan completion runs the configured provider on
the MCP host after sealing, and includes its supplemental report and paths in
the existing completion result. No provider means no additional work.

AWS Continuum is the first built-in adapter. It submits reported code findings
before waiting in parallel under one deadline. Per-item rejections and timeouts
remain visible without failing the completed scan. The existing trusted AWS
launcher uses an optional `aws_profile` or the ordinary credential chain.

Provider reports add conclusions-only `validation.json` beside `validation.md`,
with matching suffixes on repeated runs and `validation.recordsPath` in CLI JSON.
The versioned document shows each verdict's scope, the issue URL, evidence
freshness and any issue severity. Only an explicit result for the submitted
finding is labeled as its verdict. Issue evidence cannot establish that a
specific finding or fix was validated. Codex severity stays unchanged.
Continuum reports `terminalStatus` separately from its exploitability verdict.
Failed or inconclusive runs and discarded findings omit
`freshness.validatedAt`. A discard can include a `statusMessage`.
When Continuum defers an assessment, `scan --validate --format json` reports
`validation.status` as `incomplete`. The sealed findings still determine
`--fail-on-severity`. Continuum verifies that its only code source matches
a Git remote of the scanned repository root. Evidence freshness describes its age and
leaves the deployed revision unverified.
See [validation providers](https://github.com/openai/codex-security/blob/main/docs/validation-providers.md)
for configuration, permissions and limits.

### Understand scan scope and follow-up work

A completed scan means the requested workflow finished. It does not mean every
file or possible vulnerability was examined. A scan can finish with intentional
exclusions, deferred review work, or unanswered questions. When the scan reports
a deferred review count, the completion summary shows it separately from
findings. A missing count means the number of deferred items is unknown.

To investigate a particular run, use its scan ID explicitly:

```bash
codex-security scans show SCAN_ID --json
codex-security scans logs SCAN_ID
```

Replace `SCAN_ID` with the ID from the completion or failure summary. A scan can
fail after registration but before writing its artifacts; investigate those
failures through its history record and any available logs. When artifacts were
retained, use the saved results directory returned by `scans show` to inspect
the saved files:

| File                 | What to check                                                                                                                                                                                            |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `scan-manifest.json` | `scan.status` and `scan.target` identify the outcome and snapshot. `scan.scope` lists requested inclusions and exclusions. `scan.review.excludedPaths` lists additional excluded paths in current scans. |
| `findings.json`      | Reported findings, source locations and supporting evidence.                                                                                                                                             |
| `report.md`          | A readable summary of the scope and findings.                                                                                                                                                            |

When a checkpoint is retained, `checkpoint-head.json` identifies the file in
`checkpoints/`. In a retained draft or checkpoint, `reviewState.deferred` lists
unfinished work and `reviewState.openQuestions` lists follow-up questions.
Older manifests with `scan.coverageRef` point to a separate `coverage.json`
with reviewed surfaces, explicit exclusions and deferred work. A saved source
inventory identifies inputs. Neither that inventory nor session logs establish
which files the scan reviewed in full.

The manifest records when the scan finished in `scan.completedAt`. A completed
bundle has a terminal outcome and an artifact index with verified file hashes.
Older manifests may also contain `sealedAt`. Readers ignore that obsolete field.

For a local plugin scan, ask Codex to open the saved scan and explain its scope,
exclusions, deferred work, and follow-up questions. CLI history can also locate
that scan when it uses the same Codex home and state directory on the machine
where the scan ran. A scan ID alone does not download another machine's or
Cloud's artifacts. Preserve the saved results directory with the ID.

Choose the next step from the recorded reason:

- **The run completed and its scope matches your intent:** analyze the findings.
  Record any remaining limitations; an exclusion or follow-up note alone is not
  an execution failure.
- **An important path or security question remains unreviewed:** run a focused
  scan with `--path`, adding relevant context with `--knowledge-base` or specific
  instructions with `--scan-prompt-file`. Address missing access or context first.
  Repeating the same scan does not guarantee that an omission will be resolved.
- **The run failed or was canceled:** inspect its logs and address the cause.
  Use `scans rerun SCAN_ID` when the scan has a saved launch recipe; otherwise,
  start a new scan with the intended scope, including for plugin scans without
  a recipe. Retained findings can still be reviewed, but absence of findings
  from a stopped run is inconclusive.
- **A Standard or Deep Scan was interrupted and is still recorded as `running`:** it may
  support [resume](#resuming-an-interrupted-scan) with the original checkout,
  artifacts, and session. Completed, failed, and canceled scans cannot resume.

For example, after identifying an omitted API directory:

```bash
codex-security scan . --path services/api --knowledge-base architecture.md
```

Replace the path and context file with those for your repository. A new scan
reviews the current checkout; it does not amend the original saved report.

Older reports may still contain `coverage.completeness: "partial"` or
`"unknown"`. Read their scope and follow-up details to understand the limitation.
Current reports omit that field, and current commands do not use legacy
completeness values to determine scan status or exit codes.

### Project files

```bash
codex-security init
codex-security info -c codex-security.yaml --json
codex-security scan . -c codex-security.yaml --dry-run --json
```

Select a YAML or JSON file with `-c`, or set `CODEX_SECURITY_PROJECT_CONFIG`.
Keep `-c` on both `info` and the scan preview to inspect the same target and
limits. Explicit `-c` wins. Without either, no file is discovered. `scan`, `bulk-scan`,
`scan-components`, and `info` accept project files. SDK calls and saved reruns
do not load them automatically.

JSON project files and component plans (`--components-file`) accept UTF-8 with
or without a leading byte-order mark.

Treat the selected file as trusted operator configuration: native settings can
start MCP processes and choose model-service destinations. Keep CI scanner
configuration outside the untrusted checkout being assessed.

See [Project configuration](https://github.com/openai/codex-security/blob/main/docs/project-configuration.md)
for settings, precedence, paths, schemas, and SDK loading. File paths resolve
from the config directory; scope paths resolve from the repository.

### Import findings as a saved scan

```bash
codex-security scan import /path/to/findings.csv
codex-security scan import /path/to/findings.json --json
codex-security scan import /path/to/report --input-format csv --dry-run
```

Supply exactly one input. CSV follows the
[findings template](https://github.com/openai/codex-security/blob/main/examples/findings.csv).
JSON accepts a complete `codex-security.findings` document or
`{ "findings": [...] }` matching the findings schema. The CLI infers the format from a `.csv` or `.json` suffix.
Use `--input-format csv|json` to override it. Put `--json` after the filename
to request JSON output. Existing scripts using `--csv FILE` or `--json FILE`
can continue to select the input that way. The input must be a
regular file with no symlinks or directory junctions in its path.

Input rows may share a finding ID. Each occurrence ID (`occurrence_id` in CSV,
`occurrenceId` in JSON) must be unique within the file.

Import creates a completed scan in local history and retains the file under
`artifacts/import/`. Each saved row gets its own finding and occurrence IDs.
The original IDs remain in `extensions.import`. Referenced writeup paths are
metadata only.

Import runs no security analysis and needs no model calls or authentication.
`--dry-run` validates without saving. `--output-dir` and `--archive-existing`
control output. `scans rerun` reimports the retained input.

For vendor exports, use [local vendor import](#import-vendor-findings-locally)
instead. That flow retains unassessed source evidence without creating a scan.

### Generate mock scan results

```bash
codex-security scan /path/to/repository --mock
```

The SDK equivalent is `security.run(repository, { mock: true })`. Mock scans
save synthetic results through the normal reporting and history flow without
model calls or authentication. Each contains 12 findings: eight stable across
runs, four with new identities, and two duplicate pairs for testing deduplication.
Paths and snippets are fictional; repository files remain unchanged.

Use a separate `CODEX_SECURITY_STATE_DIR` for disposable data. Output, exports,
archiving, and severity thresholds work normally. Use `scans show` to inspect a
mock scan. Mock scans have no Codex session logs. Reruns preserve mock mode.
Separate matching or deduplication commands still make their usual model calls.

Mock mode supports Standard repository, path, and diff scans. The synthetic
findings retain their fictional `mock/*.ts` locations across targets. Exclusions
matching these locations still apply. Mock mode cannot combine
with `--dry-run`, `--patch`, Deep mode, custom validation, or post-scan prompts.
Scan prompts and knowledge bases do not change the fixtures.

### Attribute scans to end users

Pass a stable hashed ID when scanning on behalf of users:

```bash
codex-security scan . --auth api-key --safety-identifier hashed-user-id
```

```ts
await security.run("/path/to/repository", {
  auth: "api-key",
  safetyIdentifier: hashedUserId,
});
```

Use 1–64 characters, with no NUL or personal data such as email addresses.
The ID applies to workers and follow-ups. Resume and rerun reuse the saved ID.
Start a new scan with the appropriate ID when attribution changes.

The bundled runtime does not yet support native `--safety-identifier`; select a
compatible build with `CODEX_CLI_PATH` and a plugin that forwards it to workers.
The SDK checks the format, not runtime/plugin compatibility. Older versions may
omit the ID.

### Scan project components

`scan --path` runs one scan over selected paths. `scan-components` runs a separate
scan for each component:

```bash
codex-security scan-components /path/to/project \
  --component apps/api --component apps/web --component packages/shared \
  --workers 4 --output-dir /path/outside/project/results
```

In the component table, `—/3 files` means three files are in scope and the
scan has yet to report a completed file review. The table shows `1/3 files`
when the scan reports one reviewed file.

Use `-c FILE` to share scan settings, including Deep mode, context, cost limits,
and severity policy. Component plans override the file's scope. Use `--auto` to
propose a split, then review the saved plan:

```bash
codex-security scan-components . --auto --plan-only \
  --output-dir /path/outside/project/plan
codex-security scan-components . \
  --components-file /path/outside/project/plan/components.json \
  --output-dir /path/outside/project/results
```

Automatic planning and finding matching use the scan's provider and proxy
settings. With an OpenAI API key, they check the dedicated Codex Security
home for workspace policy, including on the first run.

`--plan-only` with `--component` or `--components-file` validates local paths
without signing in. The CLI prints a command to scan the saved plan into a fresh
`results` directory inside the plan directory. Running that command starts scans.
Run it from the original working directory to reuse relative paths. The command
includes the selected project configuration and scan flags. Reapply any inline
`--codex` overrides yourself, since these can contain credentials.

Plans use literal repository-relative paths, so `~/src` selects a directory
named `~` inside the repository rather than expanding the home directory.
Existing absolute paths inside the repository are also accepted.

```json
{
  "components": [
    { "name": "API", "paths": ["apps/api", "packages/auth"] },
    { "name": "Web", "paths": ["apps/web"] }
  ]
}
```

Automatic planning respects Git ignore rules and includes omitted inventory
files in `Other files` components. Large inventories require multiple planning
calls and may produce more components. Planning leaves source unchanged.

Each component saves artifacts under `component-N/`. Combined `findings.json`
groups high-confidence root-cause matches, keeping original IDs and the highest
severity. Uncertain matches stay separate. `summary.json` records component execution and
matching status. For each completed component, `summary.json` and `report.md`
show the deferred review count (`deferredCount`) when available. A missing count
means the number is unknown. Export or publish each individual scan folder.

Failures do not stop other components. Failed scans or
failed matching return `2`; severity-policy violations return `1`. Retry with
`--components-file retry-components.json` and a new empty output directory.
The retry report covers only those components. Each registered component keeps its
scan ID in the summary, including when the scan fails.

If the budget runs out or you cancel while components are queued, the report
shows which components never started. The retry plan includes them. In JSON,
`failed` still counts all unfinished components. The optional `notStarted`
count is the subset never dispatched, marked `notStarted: true` in
`summary.json`. A retry splits its total budget across the new plan.

`--max-cost` applies per component, excluding planning and matching.
Use `--max-total-cost USD` with explicit components to split one estimated
budget among them. The smaller of each component's share and its per-scan
limit applies. Findings stay separate because model-based matching is skipped.
The total limit also skips owner suggestions, including when enabled in project configuration.
Automatic planning and post-scan prompts must run separately.

`--model` and `--effort` also apply to matching. `--auth` applies throughout.
Planning and matching reject ambient command providers that conflict with explicit ChatGPT
or API-key auth. SDK-selected command providers retain their authentication.

In `summary.json` and `findings.json`, `deduplication.confirmedGroups` counts distinct groups
with multiple source occurrences. If three components report the same issue,
two matching decisions can produce one confirmed group. For individual
decisions, see `deduplication.matches` in `findings.json`.

From TypeScript, use `runComponentScans({ repository, outputDir, components })`.
Use `auto: true`, `planOnly: true`, and `scanOptions.auth` for the corresponding
planning and authentication choices. Custom `createSecurity` clients receive
absolute targets; saved plans and component receipts retain relative paths.

#### Resume skipped component matching

When `summary.json` reports `deduplication.status` as `skipped`, the group
count can include the same vulnerability in several components. To combine
matches without scanning again, pass the combined `findings.json` to the SDK.
This makes separate model calls **outside the original budget**. Supply the
original checkout and reapply any authentication or model settings.

```ts
import { readFile } from "node:fs/promises";
import { resumeComponentMatching } from "@openai/codex-security";

const saved = JSON.parse(await readFile("results/findings.json", "utf8"));
const result = await resumeComponentMatching(saved, { repository: "./repo" });
console.log(
  result.findings.length,
  "groups",
  result.uncertain.length,
  "uncertain pairs",
);
```

Each group retains its sources in input order. The first finding with the
highest severity represents the group, even when later comparisons join
earlier groups. The SDK rejects missing finding IDs and unknown severity
levels before requesting comparisons. Uncertain pairs stay separate. The SDK
returns results in memory and leaves the original files unchanged. If matching
fails, retry with the original document.
A retry repeats matching calls and can incur additional charges.

### Choose a severity rubric

Standalone Standard and Deep scans grade findings with the bundled rubric by
default. Set `CODEX_SECURITY_ENABLE_REMOTE_SEVERITY_RUBRIC=1` to fetch the
current default from Statsig once when starting a scan. If that lookup fails,
the scan uses the bundled rubric.

```bash
CODEX_SECURITY_ENABLE_REMOTE_SEVERITY_RUBRIC=1 codex-security scan .
codex-security scan . --mode deep --rubric ./severity.md
```

An explicit Markdown file takes precedence and skips the lookup, even when
opted in. The SDK accepts `rubricPath` or a `severityRubric` snapshot with
`markdown`, a positive integer `revision`, and the SHA-256 of the exact UTF-8
Markdown. A supplied snapshot takes precedence over a file.

A dry run reads and validates an explicit rubric before reporting a successful preflight.
The scan saves the rubric text in its local launch recipe. Retrying a Standard
scan with the same `--workflow-id`, resuming a Deep scan, or rerunning a scan
with a saved rubric reuses that copy even if the remote default or file changes.
Older scans without a saved rubric continue to resume using their existing workflow.

### Set investigation time

```bash
codex-security scan . --max-time 15
codex-security scan . --diff origin/main --max-time 15
codex-security scan . --mode deep --max-time 90
```

For scans with a time budget, including Deep scans with the default limit,
`scan --dry-run` shows `maxTimeMinutes` and explains its scope in `timeLimitNote`.

`--max-time` accepts positive fractional **minutes**. Standard scans have no
time allowance by default. When selected, it is advisory: spend the available
time on useful investigation and validation, finish early if no worthwhile work
remains, and stop starting investigations at the deadline. Reporting can run
longer. This is not a hard timeout or a minimum runtime. The allowance covers
repository, path, diff, and working-tree scans; standalone custom validation and
post-scan instructions are outside it. Existing `--max-cost` and cancellation
behavior are unchanged.

The SDK setting is `maxTimeMinutes`; project files use `scan.max_time_minutes`.
Each launched scan or rerun gets its own allowance after setup, and reconnects
do not reset it. [Resumed Standard scans](#resuming-an-interrupted-scan) keep the original deadline. For batch and
component scans, the project setting applies separately to each scan attempt,
not to planning, result matching, or the total campaign.

### Configure deep scans

```bash
codex-security scan . --mode deep --workers 2 --subagents 0 \
  --stop-after-no-new 3 --max-discovery-runs 10 --max-time 90
```

Deep Scan repeats Standard scans in batches of up to `--workers`, with
`--subagents` per scan. Workers can share what they are investigating, ask each
other to check a source location, and reply while their audits are running. Each
worker verifies the evidence it reports. Deep Scan merges each completed batch in launch order.
It uses source locations, cited code and weakness descriptions to match repeated
findings. Each group keeps its first description, all reported locations, and
the original observations. Later batches receive the titles and primary
locations of retained findings so workers can investigate other reachable paths.
`--stop-after-no-new` counts consecutive
completed scans that added no findings. `--max-discovery-runs` includes failed
runs. On resume, a scan capped at three can start a fourth run to replace
one interrupted by coordinator shutdown.
`--max-time` stops discovery and returns the findings from completed scans.

For TypeScript, see the [SDK Deep Scan example](sdk.md#configure-deep-scans).

Use project-file `scan.deep` settings or legacy
`$CODEX_HOME/codex-security/config.toml` defaults. Counts must be positive except
that `subagents` can be zero. Discovery time accepts positive fractional minutes;
its default and maximum are 5760 minutes (96 hours). Unlike Standard's
advisory allowance, the Deep discovery limit is enforced. Resuming a
Deep scan keeps its original deadline; rerunning starts a new scan.
If the deadline expires before any source review completes, the saved report
and scan manifest record that limitation.
`--max-time-hours`, SDK `maxTimeHours`, project `scan.deep.max_time_hours`, and
legacy TOML `deep_scan.max_time_hours` remain deprecated Deep-only aliases in
hours. Explicit settings override lower-priority configuration across units.
At the winning source, conflicting minute/hour durations are errors; equivalent
durations are accepted.
`stopAfterConsecutiveErrors` is an SDK/project-file setting, with no CLI flag.
`--codex` does not configure deep-scan settings.
`--stop-after-no-new` counts consecutive runs without new issues. See
[Deep settings and limits](https://github.com/openai/codex-security/blob/main/docs/project-configuration.md#deep-settings-and-limits).

`bulk-scan --workers` controls concurrent repositories; `scan --workers` controls
workers within one Deep Scan. New recipes save all resolved deep settings so
resume and rerun do not depend on later changes to legacy defaults.

### Runtime configuration and worker limits

Scans use an isolated Codex configuration. The default model and effort are
`gpt-5.6-sol` and `xhigh`. The [patch step](#choose-a-patch-model) can use a
different model. Multi-agent v2 allows nine concurrent threads: the
parent and up to eight delegated workers. That limit is separate from Deep Scan
and bulk worker counts.

```bash
codex-security scan . --model gpt-6.1-sol --effort high \
  --codex features.multi_agent_v2.max_concurrent_threads_per_session=4
```

Model IDs and `--effort` values pass through to Codex unchanged, including values
such as `minimal`, `none`, and `high`. Supported combinations depend on the model,
provider, Codex version, and credentials. Codex and provider errors are reported
without substituting another model or effort.
The flags also work with bulk/component scans, policy, validation, patching,
verification, owner suggestions, severity classification, and scan matching.
Matching and severity classification default to Codex's configured model and
`medium` effort. `dedupe` has separate default screening and review models;
the host's Codex model and effort settings override those defaults for both
stages.

The built-in CLI and SDK helpers for component planning, finding matching,
severity classification, and owner suggestions work from text. They disable
`view_image` for those turns. Fresh and resumed Deep Scan discovery workers
keep the scan's own tool settings.

`codex-security dedupe --scan SCAN_ID --json` prepares embeddings and deduplicates
directly in local SQLite. An optional `--findings-url URL` selects an existing
findings service instead. Local mode uses an [embedding provider](findings-service.md#choose-an-embedding-provider)
for missing or stale vectors and a separate Codex provider for fresh reviews.
It does not publish to Cloud. See [deduplication](findings-service.md#deduplicate-a-scan) for scope,
credentials, and workflow resume behavior.

For `dedupe --scan latest`, matching across worktrees or clones requires a Git
executable outside all saved scan targets. If a historical target includes the
available Git installation, use `codex-security dedupe --scan SCAN_ID` with an
explicit saved scan ID. Exact-path `latest` lookup works without Git for non-Git
scan targets; recorded Git generations require a trusted Git executable to verify
that the checkout still owns its saved history.

Repeat `--codex KEY=VALUE` for supported native settings. For example,
`--codex "model_reasoning_effort='high'"` passes the TOML string `high` in Bash,
Command Prompt, and PowerShell. Repeated or conflicting keys are rejected,
including a `--model` or `--effort` flag plus its native equivalent.

To select a Codex file profile, put its settings in
`$CODEX_HOME/review.config.toml` (or `~/.codex/review.config.toml` when
`CODEX_HOME` is unset), then run:

```bash
npx @openai/codex-security scan . --codex "profile='review'"
```

In the SDK, set `codexOverrides: { profile: "review" }`. In a project config,
set `codex.profile: review`. The profile file uses top-level Codex TOML keys.
Its settings override scanner defaults. Explicit scan settings take precedence.
Relative file paths, including `model_instructions_file`, resolve from the
profile directory. Saved launches retain the profile name and reload its settings.
Include custom provider definitions in the file so the scan
can use them from its isolated Codex home. An absent file contributes no
settings. Existing inline `profiles` tables still work.

For API Route, set `API_ROUTE_API_KEY` in the scan environment and put the
following settings in `review.config.toml`. Replace `<model-id>` with a model
available to your key. Its route must support streaming Responses and
namespaced tools, plus web search if enabled. See the
[API Route specification](https://www.api-route.com/openapi.json).

```toml
model = "<model-id>"
model_provider = "api-route"

[model_providers.api-route]
name = "API Route"
base_url = "https://global.api-route.com/v1"
wire_api = "responses"
env_key = "API_ROUTE_API_KEY"
```

Verification covered a request to a local Responses endpoint. Scan completion
through the hosted gateway remains unverified.

Choose plugins with `--plugin-path`; native plugin and marketplace overrides are
rejected. New and resumed Deep Scans require the current plugin's direct engine,
worker provider snapshot, and isolated worker configuration capabilities. Update
older custom plugins or omit `--plugin-path` to use the bundled plugin. The SDK
no longer adapts direct `node ./mcp/server.mjs` entrypoints; use the current shell
or Windows MCP launcher. Saved reports remain readable.
Multi-agent v2 must remain enabled; `agents.max_threads` is unsupported.

`validate`, `patch`, and `verify-fix` limit native overrides to `model`,
`model_reasoning_effort`, `model_provider`, `model_providers`, `daybreak`, and
`analytics.enabled`. For a custom provider:

```bash
codex-security patch "Security issue" --model gateway-model \
  --codex "model_provider='gateway'" \
  --codex "model_providers.gateway.name='Gateway'" \
  --codex "model_providers.gateway.base_url='https://gateway.example.test/v1'" \
  --codex "model_providers.gateway.wire_api='responses'" \
  --codex "model_providers.gateway.env_key='GATEWAY_API_KEY'"
```

Set the provider's key environment variable before running. Standalone
validation, patching, and verification use the provider selected in Codex
configuration unless you override it for the command. Standalone validation
loads the selected provider without enabling checkout-specific configuration.
Codex Security manages its private credential home. Store custom provider
settings in your regular Codex home. For command authentication, install the
helper outside the checkout and any enclosing Git worktree. Validation
resolves the helper using a search path that excludes those directories.

With `auto` or `api-key`, the provider's `env_key` takes precedence over OpenAI
account authentication. For custom providers other than the `openrouter` and
`fireworks` presets, explicit `--auth chatgpt` selects stored account auth,
omits the provider key, and clears any configured experimental bearer token for
that command. Model, effort, and provider choices carry into patch-risk assessment.

Model requests include Codex Security attribution in `responses_api_metadata`:
`codex_security_surface` (`cli` or `sdk`), `codex_security_command`,
`codex_security_package_version`, and `codex_security_plugin_version` when the
selected plugin declares a version. The shared context adds
`codex_security_provider` for the configured provider family when the wrapper
selects a provider, and
`codex_security_scan_mode` for scans. Custom provider names use `custom`.
Provider attribution reflects the wrapper's selected profile or default;
native managed configuration may select a different provider before inference.
The GitHub Action supplies `codex_security_integration=github_action`;
Deep Scan workers retain the context and add `codex_security_worker_role`.
Caller metadata, including literal dotted keys, is preserved. Connected-app
publication uses the same request attribution; embedding requests identify
the package and version in their `User-Agent`.

These fields provide request attribution for supported inference providers, including
Bedrock. They do not create a separate telemetry collector or make another
provider's traffic visible to OpenAI. Local operation receipts separately record
starts, outcomes, duration, and usage coverage; see
[telemetry and measurement](telemetry.md).

Disable Codex usage analytics and built-in metrics with
`--codex analytics.enabled=false`. The setting carries into `scan --patch`,
patch-risk assessment, and Deep Scan discovery workers, including
resumed workers. Selected-profile settings take precedence over root settings.
Explicit OpenTelemetry settings also carry into scan patches and Deep Scan
workers, including exporter choices and prompt-logging controls.
Model-request attribution metadata remains attached when analytics are disabled.
The setting does not control configured OpenTelemetry exporters, integrations,
authentication, or CLI update checks. Validation uses isolated configuration;
patching and verification preserve ambient project trust.

For scan outcomes, the workbench saves a separate, local `lifecycle` record
with the scan ID, launch surface, available release versions, mode, timestamps,
and committed status. A completed scan indicates whether it produced reportable
findings. Use `codex-security scans list --json` for the current repository.
To find an offline import, use `codex-security scans list --scan-root <DIR> --json`
with its output directory. Imported scans have lifecycle mode `import`. The SDK
exposes `onLifecycle`, and the CLI includes observations in verbose diagnostics.
Canceling a newly registered SDK scan through its abort signal, closing the
client during the scan, or receiving a canceled hosted execution records
`canceled`. A scan that has already completed keeps its committed outcome.
Applications can choose how to collect and export these observations.

For filesystem and approval behavior, see the
[local security model](sdk.md#local-security-model).

### Environment variables

| Variable                                                                    | Effect                                                                                                               |
| --------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `OPENAI_API_KEY`, `CODEX_API_KEY`                                           | Scan credentials; the first takes precedence.                                                                        |
| `CODEX_SECURITY_STATE_DIR`                                                  | Private history, database, and default artifacts.                                                                    |
| `CODEX_SECURITY_PROJECT_CONFIG`                                             | Selected project file; `-c` overrides it.                                                                            |
| `CODEX_HOME`                                                                | Ambient Codex home; default `~/.codex`.                                                                              |
| `CODEX_CLI_PATH`                                                            | Codex executable for login, setup, scans, and workers.                                                               |
| `CODEX_MCP_NODE_PATH`                                                       | Node executable for the MCP plugin launcher. See [helper Node runtime](#helper-node-runtime).                        |
| `PYTHON`                                                                    | Python interpreter unless an explicit option overrides it.                                                           |
| `CODEX_SECURITY_LOG_LEVEL`                                                  | CLI diagnostics; `debug` enables verbose output.                                                                     |
| `LOG_LEVEL`                                                                 | Fallback if `CODEX_SECURITY_LOG_LEVEL` is unset or blank.                                                            |
| `CODEX_SECURITY_LINEAR_TEAM`, `CODEX_SECURITY_LINEAR_PROJECT`               | Default publication destination.                                                                                     |
| `CODEX_SECURITY_LINEAR_API_KEY`                                             | Linear personal API key.                                                                                             |
| `CODEX_SECURITY_CLOUD_BASE_URL`                                             | Cloud API root for discovery, imports, and scan publication. Defaults to `https://chatgpt.com/backend-api/aardvark`. |
| `CODEX_SECURITY_CLOUD_WEB_URL`                                              | Cloud app URL for repository links when an alternate deployment serves its UI separately.                            |
| `CODEX_SECURITY_EMBEDDINGS_URL`                                             | Final embeddings URL. Required for models other than `text-embedding-3-small` and `text-embedding-3-large`.          |
| `CODEX_SECURITY_EMBEDDINGS_API_KEY`                                         | Dedicated bearer token. A custom URL with a model override never inherits OpenAI or Codex keys.                      |
| `CODEX_SECURITY_EMBEDDINGS_MODEL`, `CODEX_SECURITY_EMBEDDINGS_DIMENSIONS`   | Custom local dedupe embedding model and its vector length. Set both together.                                        |
| `GH_HOST`                                                                   | GitHub Enterprise host for bulk discovery.                                                                           |
| `CODEX_SECURITY_NO_UPDATE_NOTICE`, `NO_UPDATE_NOTIFIER`                     | Disable interactive update notices.                                                                                  |
| `CODEX_SECURITY_NPM_REGISTRY`, `npm_config_registry`, `NPM_CONFIG_REGISTRY` | Update registry, in precedence order.                                                                                |
| `CI`                                                                        | Disable interactive update notices.                                                                                  |
| `NO_COLOR`, `TERM`                                                          | Disable colored history when `NO_COLOR` is defined or `TERM=dumb`.                                                   |

Custom Codex executables need thread source attribution for `exec` and
`app-server` (Codex 0.149.1+). On Windows, use a native `.exe` or `.com`;
command shims such as `codex.cmd` fall back to the bundled executable.

Python lookup: `--python` on commands that expose interpreter selection or SDK
`pythonPath`, then
`PYTHON`, the managed runtime, and `python3` or `python` on `PATH` (`py` also
works on Windows). `CODEX_SECURITY_STATE_DIR` overrides `CODEX_HOME` for storage.
On POSIX, `CODEX_CLI_PATH` and `PYTHON` preserve trailing whitespace in an
explicit path that selects an executable. Use an absolute path or a `./`
prefix for filenames beginning or ending in whitespace. Bare command names
are trimmed before lookup.

#### Helper Node runtime

If macOS reports `different Team IDs` when loading `unix.node`, update the
CLI or plugin that launched the helper. The npm CLI removed the addon in
[0.12.0](https://github.com/openai/codex-security/releases/tag/npm-v0.12.0).

For a pinned build, install `node@24` with Homebrew and select its executable.

```sh
node_prefix=$(brew --prefix --installed node@24) &&
  test -x "$node_prefix/bin/node" &&
  export CODEX_MCP_NODE_PATH="$node_prefix/bin/node"
```

Restart the CLI or plugin host from that terminal. To restore automatic
selection, run `unset CODEX_MCP_NODE_PATH` and restart.

### Troubleshooting

Use `--verbose` or `CODEX_SECURITY_LOG_LEVEL=debug` for lifecycle, configuration,
retry, and worker diagnostics on stderr. Direct Deep Scans include coordinator events
such as worker retries and duplicate-comparison failures. Diagnostic text is preserved in output,
saved failures, receipts, and patch-risk summaries. Review it for sensitive
information before sharing; upstream Codex output may already be redacted.

A Deep Scan `finding_comparison_failed` event can precede a successful retry.
If a batch exceeds the model's context window or input length limit, Deep Scan
retries smaller comparisons for findings that cite the same file. This can take
many more requests. Pairs that still exceed the limit stay separate. See
`scan.scope.limitations` in the manifest for details.

Keep state and reports when recovering authentication or locking problems.
Finish older-version operations before upgrading. Never remove
`.codex-security-scan.sqlite3` during an operation. Stop all operations using the
credential home before manually removing an old `.codex-security-scan.lock`.

If a scan reports that its state directory overlaps a protected root, choose a
private directory in a separate tree, such as a sibling of the protected root.
Set `CODEX_SECURITY_STATE_DIR` for local scans or `stateDirectory` on a hosted
scan request. SDK callers handling `OutputInsideProtectedRootError.pathKind`
can match `"state"` for this case.

If credential-home preparation fails, the error includes the underlying
filesystem diagnostic. For permission or read-only filesystem errors, check
the reported path or set `CODEX_SECURITY_STATE_DIR` to a private, writable
directory outside the repository. A new state directory has separate history
and does not migrate existing credentials or reports.

Sandbox startup errors include the native diagnostic followed by a command to
reproduce it. Linux namespace and AppArmor guidance appears only on Linux.

On Windows, the CLI creates `codex-home` inside its state directory using
normal filesystem permissions. Staged plugin files inherit permissions from
their containing directory.

Check who can access credential files or replace the state directory and its
ancestors. For each path, inspect explicit and inherited permissions with
`(Get-Acl -LiteralPath $path).Sddl` in PowerShell. In an allow entry applying
to a directory, `DC` (`0x2`, `FILE_ADD_FILE`) grants file creation and
`DT` (`0x40`, `FILE_DELETE_CHILD`) grants deletion even of protected children.
Entries flagged `IO` (inherit only) apply to descendants. Restrict deletion
rights on credential paths to trusted accounts.

### Progress and cost

Interactive scans show full-screen progress. The dashboard title uses the resolved
directory name, so `scan .` shows the current directory's name. CI, redirected output,
`--headless`, and `--verbose` use plain status lines. Explicitly formatted results go to stdout; progress,
summaries, and diagnostics go to stderr. Press `d` in the dashboard for details, then `a` for
all sources, `m` for the main scan, or `1`–`9` for a worker.

In plain progress output, `scan-components` marks token and cost subtotals
as `(partial)` when some usage is missing. If there is no reading or estimate,
the corresponding line says `unavailable`. Cost lines still require
`--show-cost` or a cost limit.

Token totals include input plus output; cache reads and writes are subsets of
input. Missing cache-write usage makes the uncached/cache-write breakdown
unavailable. The CLI cannot recover missing information already recorded as zero
by the runtime.

Completed scan history also saves rollout observations under `usage`, alongside
any `cost` estimate. `byRole` separates parent tokens from combined worker tokens.
`window` bounds the counted events, `observedAt` records collection time, and
`tokensUpdatedAt` records the newest token receipt. When a later coverage check
retains an earlier token subtotal, `tokensObservedAt` records when the collector
observed that subtotal. Partial coverage means some
work could not be measured, including in-flight turns or missing earlier attempts.
The parent can continue after report completion, so final CLI tokens can exceed
the saved measurement window. When a workflow reuses a completed scan, its
JSON result reports `cost: null` if the saved usage is partial or the estimate
covers only an earlier reading. Scan history retains the observed subtotal.

During a scan, progress shows when Codex reported the displayed token and cost
totals, in UTC. If the report has no timestamp, progress says so.
In-flight requests may add tokens and cost after that time. When Codex supplies
account allowance, progress shows the percentage used in each reported window
and the time of that reading. On a short terminal, resize the window or press
`d` to scroll through the full readings in Details. With ChatGPT authentication,
progress also says when Codex has yet to report allowance.

`usage.accountRateLimits` saves the latest observed account-wide readings with
their own timestamps, window durations, and reset times. These are historical
observations, not a live allowance check or scan-only consumption. Empty readings
mean allowance was unavailable. There is no token-to-allowance conversion here.

Cost displays use Standard token rates for the model. OpenAI models use
[OpenAI API pricing](https://developers.openai.com/api/docs/pricing). OpenAI
models on Bedrock use [AWS pricing for the model, inference route, and region](https://github.com/openai/codex-security/blob/main/docs/bedrock.md#scan-cost-estimates).
For managed OpenAI models on Vertex AI, see [Google Cloud Vertex AI cost estimates](#google-cloud-vertex-ai-cost-estimates).
The short/long-context range estimates usage at published rates. Other service
tiers, account discounts, and ChatGPT subscription allowance are outside that
estimate. Models without known prices have no estimate.
The component dashboard marks the subtotal as partial if any component lacks
a price or complete usage. If no component has an estimate, it shows
`unavailable` once a measurement arrives or a component finishes.
After a budget stop, bulk and component receipts keep the final `measurement`
but omit the top-level `cost` if that reading is partial or lower than the
estimate that triggered the stop.

JSON, history, and bulk receipts include `cost.estimatedUsdRange` (`min`, `max`,
and `context: "unknown"`). A null maximum means no upper estimate is available.
`cost.pricing` records source, verification date, tier, and rates. Older results
keep their legacy estimates. When a component total combines legacy estimates
and ranges, it shows the sum of the baselines and marks the upper estimate
unavailable. `cost.estimatedUsd` is the short-context baseline
used for spending limits; use the range for reporting. Missing cache-write usage
is recorded by `cacheWriteInputTokensReported: false`.

`--max-cost USD` stops the scan and workers after estimated cost exceeds the
limit; in-flight requests can finish above it. Bulk limits apply per repository
attempt. No cost limit is set unless selected by flag or configuration.

If a provider omits usage for one response, `--max-cost` may see only the
reported subtotal. Use a provider-side cap for a hard spending limit.

Post-scan prompts run after cost tracking. Run follow-up patching or validation
separately when a scan has a budget.
Automatic history matching gets at most one extra call with a limit; if more
work is needed, the scan is preserved and you can run `scans match --all`.

The SDK normally needs complete token usage for the scan, worker, and
custom validation sessions to verify a cost limit. Missing or unreadable
usage fails verification, with one exception for Deep Scan.
The workbench reads compressed `.jsonl.zst` sessions with `compression.zstd`
(Python 3.14+) or `backports.zstd` when available. Otherwise it uses the
Node.js decoder bundled with the plugin.
Without a limit, usage reporting remains best effort.

If Deep Scan completes discovery and the measured cost already exceeds the
limit, it can return a sealed report even with missing worker usage. When
usage is incomplete, the SDK returns `cost: null` and warns that the estimate
is partial.

A report sealed at the cost limit retains unvalidated candidates as
follow-up work. The saved report and the manifest's `scan.scope.limitations`
record that validation was deferred.
Reaching a configured limit with a valid finalized report returns `0` by default,
or `1` if findings meet a configured failure threshold.

When a worker turn fails with a known policy refusal or an
exhausted usage limit, Deep Scan stops retries and replacements, cancels active
siblings, and retains completed worker artifacts. A capability check can succeed
before a later request is refused. Use `scans show SCAN_ID` to inspect the failed
scan and its retained results. To run it again from a saved recipe, use
`scans rerun SCAN_ID`, which starts fresh discovery.

At 80% of a single interactive scan's limit, the dashboard offers a higher total
budget. Enter a larger total, or leave it blank/press Escape to keep the limit.
Work continues while you decide; the old limit remains active until saved.
CI, JSON/JSONL, headless, and verbose scans do not offer increases.

SDK callers can use `onBudgetApproaching({ maxCostUsd, cost, signal })`, returning
a larger total or `undefined`. It runs once per limit without blocking the scan.
Late responses after cancellation/completion are ignored; invalid increases or
save failures keep the existing limit. `onCost(cost, maxCostUsd)` reports changes.

## Review one system across repositories

Use a single directory/path scan when an application spans repositories and you
want Codex to follow relationships between their source files. Put the checkouts
under one parent directory; that parent does not need to be a Git repository.
Select the relevant paths beneath it and supply the shared architecture and
reporting instructions explicitly:

```text
workspace/
├── application/
│   ├── api/       # Git checkout
│   ├── web/       # Git checkout
│   └── shared/    # Git checkout
├── context/
│   ├── architecture.md
│   └── scan-instructions.md
└── results/
```

From `workspace/`, run:

```bash
codex-security scan ./application \
  --mode deep \
  --path api/src --path web/src --path shared/src \
  --knowledge-base ./context/architecture.md \
  --scan-prompt-file ./context/scan-instructions.md \
  --output-dir ./results/system-review
```

Scope paths are relative to `application/`. Context and output paths in this
example are relative to the working directory. Keep results outside the scanned
directory and any enclosing Git worktree. You do not need to add `AGENTS.md` or
`SECURITY.md` to each checkout to pass these documents.

Include both sides of a boundary you want reviewed, such as an API caller and
its authorization implementation. Architecture documents can explain deployment
facts and trust boundaries, but cannot replace missing source evidence. Identify
excluded or unavailable services in the context so their dependencies remain
explicit coverage limitations. Distinguish source that supports an investigation
from locations where you want findings reported.

Record each checkout's commit and local changes before scanning, and keep the
checkouts unchanged while a scan or resume is active. A non-Git parent is recorded
as one directory snapshot, rather than one pinned revision per child repository.
Use the saved scan ID when inspecting results and logs:

```bash
codex-security scans show SCAN_ID
codex-security scans logs SCAN_ID
```

See [scan history and reruns](#scan-history-and-reruns) for the distinction between
continuing an interrupted scan and starting a new run. Neither approach proves
that every possible cross-service path was reviewed; inspect the reported
coverage and unresolved questions alongside findings.

## Bulk scans

Bulk scans run independent repository reviews in one resumable campaign. Shared
knowledge-base documents give each review application context; they do not make
the campaign a joint source review across repositories. For that workflow, use
[one system scan](#review-one-system-across-repositories).

Run `gh auth login`, then `codex-security bulk-scan` for interactive GitHub
selection. It lists repositories pushed in the last 90 days, excluding forks
and archives, asks where to save results, and saves the selection as `repositories.csv`.
Pass `--output-dir DIR` to set the initial answer in the wizard.
Private checkouts use your GitHub CLI login.

For CI, provide CSV with `id`, `repository`, and a full commit `revision`.
Optional `scope`, `mode`, and `prompt` customize each row:

```csv
id,repository,revision,scope,mode,prompt
service,https://github.com/example/service.git,0123456789abcdef0123456789abcdef01234567,src,standard,Review authentication and authorization.
```

```bash
codex-security bulk-scan repositories.csv \
  --output-dir /path/outside/repositories/results --workers 4
```

`--max-cost USD` applies per repository attempt. `--max-total-cost USD` divides an
estimated limit among the pending repositories and their possible attempts for
this invocation, including recovery. For example, a $12 limit with three pending
repositories and `--max-attempts 2` reserves up to $2 per attempt. An earlier
overrun reduces the remaining budget for queued attempts. In-flight work can
exceed a limit. The total limit skips model-based matching and owner suggestions,
including during recovery. The CLI shows this notice when the first attempt
starts. Reusing completed results leaves saved matches intact.

Each fresh bulk attempt creates an independent checkout. Two such scans
cannot be matched later with `scans compare`, even if the source and revision
are identical. That command requires two completed scans of the same repository
target. Recreating a checkout at the same path does not restore its identity.

Run post-scan prompts separately. A resumed scan also respects its saved limit
and includes prior recorded usage in its cost estimate.

Bulk scans use clean shallow checkouts and support repository/path scopes.
Bulk checkout, scan, and recovery processes select host tools outside every local
source and campaign checkout. Inventory uses an external ripgrep executable or
the copy shipped with the selected Codex installation.

On POSIX, campaign processes and script-based inventory tools search readable
tool directories. Launchers must be readable so their shebang interpreters can
be checked. Use an absolute interpreter path for campaign scripts, including
`#!/usr/bin/env sh`, because workers run in different directories. If a directory
contains an ineligible executable, its other tools remain available through a
temporary PATH. Scripts using the system `/bin/sh` or `/usr/bin/env` run from
their installed location when the packaged dispatcher can start. Keep other
prefix-sensitive tools, including Python virtual environments, in directories
where every entry can be used. On Windows, the campaign omits a tool directory
from the child PATH if its Git, ripgrep, or Node executable link passes through a
selected source.

CSV scopes are literal paths relative to each checkout, including names such
as `~/src`.
Configured diff or working-tree scopes are rejected unless every affected row
overrides them with a path scope. `--output-dir` requires CSV input.

Use `-c FILE` for shared settings; CSV mode/scope override file values.
`--scan-prompt-file` adds shared instructions before each row's prompt.
`--post-scan-prompt-file` runs a follow-up after ordinary failures. Cancellation,
a cost stop, or a recognized policy refusal from the primary local Standard
turn skips the follow-up.

By default, `bulk-scan` runs up to four repositories concurrently and tries each
unfinished CSV row once per run. With `--max-attempts 2`, a row that fails
attempts 1 and 2 gets up to two more attempts (3 and 4) on the next run.
An occupied attempt directory stops that row and prompts for `--recover`.
If an ordinary attempt finds its checkout path already occupied, it stops before
fetching. Use `--recover` to scan in a fresh checkout, or inspect and move the
existing checkout before an ordinary retry.
If checkout cleanup previously failed, the next invocation removes it only when
its marker still identifies the same directory and scan attempt. Older or
replacement checkouts without a matching marker are preserved.
Completed results are skipped only when their saved contract and seal are valid
and the manifest records a completed scan. Damaged or unsuccessful results get a
new attempt, including with `--recover`, while the old artifacts remain available.
When reusing an older completed result, the CLI shows its saved coverage warning
alongside any other run warnings. The result still counts as completed.
Missing or invalid plugin schemas stop resume without starting another scan.
Changes to project configuration, extracted knowledge-base text, staged document
filenames, direct Codex overrides, or explicit `--plugin-path`/`--python` selections
require a new output directory. Version 1 manifests also require a new directory
because their original knowledge inputs and direct overrides cannot be verified.
Worker and retry counts can change when resuming.

On POSIX, local repository paths retain `..` components in the campaign manifest
so distinct symlink traversals remain distinct sources. Older campaigns may have
recorded a normalized absolute path instead. Use that recorded path to resume the
previously selected source; it can differ from the physical target selected by
the original traversal. Use a new output directory to scan the corrected target.

### Recovering failed or interrupted bulk scans

Use the original CSV, output directory, and options:

```bash
codex-security bulk-scan repositories.csv \
  --output-dir /path/outside/repositories/results --recover
```

Run one supervisor per campaign. After a crash, the CLI can still report
that a supervisor is running for up to 30 seconds after its last heartbeat.
Confirm the previous supervisor has stopped, then wait 30 seconds before
retrying the same command.

With `--max-total-cost`, the command shows the pending repository count and the
budget per attempt, including retries. Each invocation divides its own budget.
For example, recovering two failed rows with `--max-total-cost 12 --max-attempts 2`
allocates up to $3 per attempt. Per-repository limits and overruns can reduce it.

If the budget runs out before a row starts in this invocation, the summary
counts it as `deferred`. A previous failure still qualifies for `--recover`.
The command exits with code 2 and writes no receipt for the denied
attempt. A failed attempt still counts as `failed` if its retry cannot start.
Recovery reports never-started rows as `unstarted` within `skipped`. Run again
without `--recover` to include them.

Recovery uses the campaign’s `--python` and `--plugin-path` selections when
looking up saved scans and retrieving Deep Scan sessions. The selected plugin
also validates sealed scans whose receipts have yet to be recorded.

Recovery requires a matching campaign manifest. It skips completed results
(including saved results with legacy coverage notes) and repositories never started. For each latest
failed or interrupted attempt:

- A sealed scan is recorded in `results.jsonl` without scanning again.
- An eligible running Deep Scan resumes its original session, keeping its ID,
  workers, artifacts, settings, and accumulated cost. The start message shows
  the effective limit after applying both the saved limit and the new budget share.
- An unavailable, failed, or canceled scan starts a new attempt at the pinned
  revision, preserving old artifacts and checkouts.

When a scan reports deferred review work, its `results.jsonl` receipt includes
`deferredCount`, the number of review items left unfinished. A completed scan
can have a positive count. Zero means no items were deferred. Progress on
stderr shows positive counts. When reusing a completed scan, the CLI uses
the count from the validated report and falls back to the receipt if the
report omits it. The receipt stays unchanged. If neither records a count,
the number is unknown.

Keep `manifest.json` and `results.jsonl` together. If only the results remain,
restore the original manifest before rerunning, or choose a new `--output-dir`.
Both files must be regular files. Keep the results free of other hard links
so appends and interrupted-line repairs stay local to the campaign.

Each nonempty committed line in `results.jsonl` must be valid JSON with a string
task ID from the manifest and a positive safe integer attempt number. Recovery
ignores an older attempt-zero budget denial after a pre-scan failure. The CLI
checks a saved report's revision, coverage mode and paths against the campaign
and reapplies the severity threshold to its findings before skipping a completed
row. New receipts also record the scan ID and resolved path targets. A mismatch
preserves the existing output and starts a fresh attempt. For an invalid line,
the command reports its line number and preserves the ledger. Restore a complete
ledger backup that includes every committed attempt, or start a separate campaign
in a new `--output-dir`. If a repository exhausts its attempt numbers, starting
a fresh attempt requires a new campaign.

New attempts use `recovery-checkouts/<id>/attempt-<n>`. Recovery defaults to four
workers and one recovery/new attempt per repository. A resume connection failure
stops only that repository for this invocation. Failed recovery checkouts remain;
fresh completed checkouts are removed after recording their result.

Warnings from resumed scans appear in progress output and in each attempt's
`results.jsonl` entry. The final summary includes warnings from completed
attempts only.

Same-scan resume needs the original checkout, session logs, and state directory.
Recovery cannot reconstruct deleted checkpoints or fix execution failures.
New attempts incur new costs. Remaining execution failures return `2`;
completed severity-policy violations return `1` without retrying the scan.

## Custom validation

Replace the final validation step of a Standard or diff scan with a prompt:

```bash
codex-security scan . --validation-prompt-file validation.md
```

```ts
const result = await security.run(repository, {
  validationPrompt:
    "Run scripts/validate.sh, test each candidate through the local API, and stop the test environment when finished.",
});
```

Source review still runs; discovery workers do not receive this prompt. Include
setup, authorized targets, required evidence, and cleanup. Use environment
variables for credentials. Deep scans reject custom validation; scans with no
candidates skip it. The SDK also accepts `validationPromptFile`.

The model must return a `CustomValidationResult` with one entry per candidate:

```json
{
  "status": "complete",
  "reason": null,
  "validations": [
    {
      "candidateId": "candidate-1",
      "validation": {
        "disposition": "reportable",
        "method": "integration test",
        "confidence": "high",
        "confidence_rationale": "The test reproduced the reported behavior.",
        "rubric": "Check the protected operation.",
        "evidence": ["The unauthorized request succeeded."],
        "counterevidence_or_proof_gap": "",
        "remaining_uncertainty": "",
        "artifact_paths": []
      },
      "severity": null,
      "impact": null
    }
  ]
}
```

Dispositions are `reportable`, `suppressed`, `not_applicable`, or `deferred`.
Set severity/impact to `{ "level": "medium", "rationale": "..." }` to revise
them, or null to retain them. Identity and source locations stay unchanged.

Candidates and results remain under `artifacts/custom-validation/`. Setup
failure or incomplete/invalid output fails the scan. Deferred candidates remain
follow-up notes and do not fail the scan. An incompatible plugin stops the scan.
Supply the validation prompt again when rerunning.

## Import vendor findings locally

Choose the command by what you want to keep. [Scanner guides](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/README.md) list the accepted vendor formats.

| Input and goal                                               | Command                                                                                            | Service contacted                 | Where to find the result                                                                                       |
| ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------- | --------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| Save vendor evidence for a checkout                          | `publish findings FILE --to local`                                                                 | None                              | `findings imported PATH` lists unassessed local findings.                                                      |
| Publish a supported vendor report                            | [`publish findings FILE --to cloud`](#publish-findings-to-cloud)                                   | Codex Security Cloud              | The receipt identifies the private inbox job or repository records.                                            |
| Collect upstream records to a file                           | `import continuum`, `import github`, `import github-advisories`, `import semgrep` or `import snyk` | Selected vendor                   | Redirect the complete `--format json` output to a private file, then preview it with `publish findings`.       |
| Collect live Sonar issues                                    | [`import sonar --dry-run`](#import-sonarqube-cloud-issues)                                         | SonarQube Cloud during collection | The `capture` field gives a private file path. Replay it to save locally or save locally and publish to Cloud. |
| Save Codex Security findings CSV or JSON as a completed scan | [`scan import`](#import-findings-as-a-saved-scan)                                                  | None                              | `scans list --scan-root DIR --json` shows imports under the artifact root.                                     |

For `publish findings`, `--to` is required. With `--to local`, `--repository`
takes a checkout path. Select the reader with `--provider` and give the source a stable `--source-key`.
The reader detects the file format. `--format json` selects the output format. A local preview checks the file offline without
saving findings or calling a model. For example, preview a complete Endor
Finding export from the matching checkout, replacing the namespace, project
and branch in the source key.

```sh
codex-security publish findings /private/path/endor-findings.json --provider endor \
  --to local --repository . --source-key NAMESPACE/PROJECT/main --dry-run --format json
```

After reviewing the findings and exclusions, rerun the command without
`--dry-run` and confirm. [Save or publish and verify](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/README.md#save-or-publish-and-verify).

When you pass `--source-repository-url` to `publish findings`, the command warns
on stderr to verify that every finding belongs to the repository you specify.

For Tenable One Code Repository findings, use `--provider tenable --to local` and set `--source-repository-url` to the checkout’s verified HTTPS remote. [Tenable export and import guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/tenable.md)

For Tenzai Test findings, export all pages with `tenzai --output json finding list --test-id UUID --paginate`, then use `--provider tenzai --to local` and `--source-repository-url` for the verified source repository. The URL must match a Git fetch remote of the selected checkout. Native code references and runtime evidence are retained without guessing checkout locations. [Tenzai export and import guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/tenzai.md)

For CrowdStrike FCS CLI 4.x IaC reports, use `--provider crowdstrike --to local` and select the directory where FCS ran with `--repository`. It does not need to be a Git checkout, but each scanned file must be unchanged since the scan. Add `--source-repository-url` to record the repository; it must match a fetch remote when the directory is a Git checkout. A `git::https://` report names its repository, and a different `--source-repository-url` stops the import. [CrowdStrike import guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/crowdstrike.md)

For Endor and Snyk file imports, an explicit `--source-repository-url` must
agree with the selected Cloud repository or the checkout’s comparable Git
remotes even when the file omits its own repository URL.

Local readback uses `findings imported [PATH]`. The path defaults to the current
directory. Each imported record starts as `not_assessed`. Unknown revisions and
locations stay unknown. Repository-scoped sources are checked against comparable
configured Git remotes as described in the provider guide. Reimporting the same
source key and finding ID reports created, updated, or unchanged records.
Records omitted from the new selection stay stored. Local imports can retain
evidence that exceeds Cloud's per-finding limits.

If a report contains both ready and excluded records, the local dry run exits
with status 0. After confirmation, the import stores the ready records and
exits with status 1. If all records are excluded, both commands exit with
status 2. A clean empty report exits with status 0 in either mode and stores
no findings.

Preview the same file and source key again for the intended destination before
publishing. Semgrep Guardian selections, Web API SAST selections and full
project collections support both destinations. Choose the [Semgrep import method](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/semgrep.md) that matches your source.

## Import Trivy dependency findings

Use `--provider trivy` for language-package vulnerabilities in schema-v2
repository or filesystem JSON. The [Trivy guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/trivy.md) explains how
to set the scan root and check manifest paths.

## Import Endor Labs findings

Use `--provider endor` for one Endor project and context. The
[Endor Labs guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/endor.md) covers native Finding JSON,
SARIF compatibility, and the local preview.

## Collect AWS Continuum issues

`import continuum ENVIRONMENT_ID --format json` writes one report to standard
output after collecting every issue page and fetching each issue's linked
findings, prevalidation signals (`EVIDENCE`), and validation results
(`VALIDATION_EVIDENCE`). Install AWS CLI v2.38.5 or later outside the checkout.
The command requires exactly one configured Git repository and records it in the
report. It collects patches when Git is the only source.
S3 sources are allowed alongside that repository.
Collection covers the whole environment. Pass the short
Continuum environment ID. Optional
`--aws-profile PROFILE` and `--aws-region REGION` override the AWS CLI's
credential and Region selection. Preview and import the report separately
with `publish findings FILE --provider continuum`. Pass
`--source-repository-url URL` when the report has no saved repository URL.

For one finding, its matching validation evidence, and its generated patches, add `--finding-id FINDING_ID` and
`--source-root CHECKOUT` with the absolute checkout path. The CLI uses
`GetEnvironment` to verify that the environment has exactly one Git repository
and no S3 sources before including unnamed patches. Pass
`--repository-name AWS_SOURCE_NAME` for other environments to keep patches
with that exact AWS source name. Validation is matched by AWS finding ID. When a
validation artifact has no per-finding breakdown, the CLI uses `GetCodeIssue` to
check that the issue covers just the selected finding. This mode accepts the same AWS profile and
Region overrides and writes the finding-based JSON format for `publish findings`.
[Continuum import guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/continuum.md)

## Import SonarQube Cloud issues

`import sonar --dry-run` writes a private evidence copy for both live and saved inputs and returns its path. Preview
that capture for the intended destination before confirming. A Cloud confirmation
saves the issues locally and publishes them. Use `--full-output` with
`--format json` or `--format jsonl` for a structured result.
[Collect and replay a Sonar capture](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/sonar.md#import-and-verify).

## Import GitHub findings locally or to Cloud

Use `--provider github` with separate source keys for
[code scanning alerts](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/github-code-scanning.md),
[Dependabot alerts](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/github-dependabot.md) and
[security advisories](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/github-security-advisories.md).
Sign in with `gh` for the CLI collectors. `GH_HOST` defaults to `github.com`.

### Import GHSA advisories separately

Use `import github-advisories OWNER/REPO` for published repository advisories
or add `--github-advisory-source global` and one or more `--github-advisory`
IDs to collect global advisories. Check the installed dependency against each
affected range. [Advisory selection and SDK examples](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/github-security-advisories.md).

## Import alerts from the CLI

Collect open code-scanning alerts on the default branch and save the complete
array outside the checkout. Use a private temporary directory and run
validation from the matching checkout. Validation sends the evidence to your
configured model provider.

```sh
out=$(mktemp -d) &&
  codex-security import github OWNER/REPO --format json > "$out/alerts.json" &&
  codex-security validate "$out/alerts.json"
```

The collector reads alerts, including third-party SARIF uploads. It does not
start a scan. For filters, ref selection and SDK validation, see the
[code scanning guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/github-code-scanning.md).

## Publish findings to Cloud

Use `publish findings FILE` for a [saved scanner report](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/README.md).
If you're collecting live issues with `import sonar`, [publish from the Sonar preview's saved capture](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/sonar.md#import-and-verify).

### Preview and publish

Set `--to cloud`. For `--repository`, use the connected GitHub or GitHub
Enterprise repository URL or its Cloud ID. Either works for retries. If
several connectors share the URL, use the ID. You can import before the
repository's first native scan.

Cloud requires a file-backed ChatGPT login. Codex Security signs in with the
`cli_auth_credentials_store` set in your Codex `config.toml`
(`~/.codex/config.toml`, or `$CODEX_HOME/config.toml`). Without it, the login
can be saved in the system keyring. To publish, set
`cli_auth_credentials_store = "file"` there, then run `codex-security login`
with the ChatGPT account you want to use. `codex-security login status`
checks the current sign-in without changing credential storage.

### Review the Cloud destination

Run the command with `--dry-run --format json`. Check `accountId`,
`cloudApiUrl`, `destination` and `source.source_key`. Compare `findings` and
`excluded` with the records you meant to import.

- **Private findings inbox.** If the preview includes `privateImport`, the
  report goes to your inbox. The repository and connector identify the
  suggested assessment target. Check `format`, `bytes` and `sha256` in
  `privateImport` to identify the upload. The CLI and SDK encode the reviewed
  occurrences as `security.findings.v1` when it fits. For Wiz and Endor, an
  inbox that requires native records or has a smaller upload limit can receive
  native records that reproduce the reviewed evidence.
- **Repository publisher.** Check `repository.environment_id` in each entry
  of `requests`. The publisher checks the current source versions. Existing
  records keep their environment. New records use the repository's authorized
  default.

To import, run the same command without `--dry-run` and confirm. The terminal
shows the file, exclusions, severities and up to five finding IDs and titles.
The prompt defaults to No. For a noninteractive import, add `--yes` after
reviewing the full JSON preview. For new Continuum inbox jobs with a
`privateImport.sourceCheckpoint`, `--yes` checks the upload, destination and
source revision against a digest saved by the latest dry run for the same
file path and state directory. Use separate paths for independent reviews.
If the revision changes, compare the current inbox evidence with a fresh
preview before approving an update.

### Configure an alternate Cloud deployment

Set `CODEX_SECURITY_CLOUD_BASE_URL` to the deployment's API root, such as
`https://cloud.example.test/backend-api/aardvark`. Use a login issued by that
deployment. Remote API roots require HTTPS. Loopback development also accepts
HTTP on `localhost`, `127.0.0.0/8`, or `::1`. An empty or invalid setting
stops preparation before authentication or network requests. Leaving it unset
selects production. For testing, use an isolated `CODEX_SECURITY_STATE_DIR`.

For `publish scan --to cloud`, the legacy `CODEX_SECURITY_CLOUD_PUBLISH_URL`
overrides the API root with a complete endpoint under the same HTTPS and loopback
rules. Only the override accepts a routing query. Both settings reject embedded
credentials and fragments before authentication.

For a separately hosted Cloud UI, set `CODEX_SECURITY_CLOUD_WEB_URL` to the
full app URL. The preview and result can then supply a repository-specific
`cloudUrl`. With a custom API and no web URL, the CLI prints navigation
instructions.

### Resume interrupted imports

If the result includes `savedSubmission`, keep that checkpoint. Rerun the
original command with `--dry-run --format json` using the same build, input, account,
destination, API endpoint and state directory. Check `cloudApiUrl`. If
`resumed` is true, confirm to continue the saved submission. If it's false,
review the new submission before confirming. Finish older-format pending submissions with the client that created them. If a response was lost, check the inbox job or repository records before starting a fresh upload.

- **Private inbox.** The CLI checks the report digest and reuses its saved
  request IDs. It can read an accepted job even if the deployment has since
  disabled uploads. After an inbox reset, check the new report format, size
  and digest before confirming.
- **Repository publisher.** The CLI saves each request privately before
  sending up to 100 findings. Retries use the same publisher, request IDs and
  bodies. If the repository has been reset, preview and confirm a fresh
  submission.

[Retry a Cloud submission](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/schema-guide.md#retry-a-cloud-submission)

### Results and exit codes

| Status        | Exit code | Meaning                                                                                |
| ------------- | --------- | -------------------------------------------------------------------------------------- |
| `empty`       | 0         | No records were available to upload.                                                   |
| `complete`    | 0         | The inbox job processed every record successfully, or the publisher verified each one. |
| `partial`     | 1         | The import had exclusions or record errors, or the inbox job failed or was cancelled.  |
| `interrupted` | 2         | The CLI stopped while uploading, checking the result or saving a receipt.              |
| `failed`      | 2         | Preparation failed before upload.                                                      |

A clean empty report needs no confirmation. Self-contained file imports can
finish before Cloud sign-in; Semgrep Platform and Snyk REST captures use the
Cloud catalog to verify their repository. Local imports still validate the
checkout and create no workbench database. Explicit scanner errors
and selections containing only excluded records fail; JSON output retains their
diagnostics and exclusion reasons. Existing findings stay open.

For automation, check the scanner's exit status as well as the import's. SARIF
can contain no runs or omit results in a rules-only export. `empty` describes
the selected report, not whether a scan completed successfully.

For a partial or interrupted import, check `excluded` and any `error` before
retrying. Some records may already have reached Cloud.

- **Private inbox.** In `privateJob`, check the job `status`, `counts.error`
  and `counts.unprocessed`. The receipt also identifies the job (`id`) and the
  uploaded file (`input.file_id`). The CLI reads the job receipt, so a
  successful import can show `verified: 0`. To share a finding, open it in
  your inbox, assess it against a pinned repository revision and publish the
  reportable assessment.
- **Repository publisher.** `verified` counts records whose identity the CLI
  confirmed by reading them back. If the version matches the receipt, the CLI
  also checks the evidence. A newer version can have different evidence and
  still count as verified. `unacknowledged` counts records awaiting a receipt,
  including records Cloud accepted if the response was lost. Use `client_id`
  to match a receipt item to its request and `source_finding_id` in `failures`
  to find a failed vendor record. Counts include earlier batches with receipts.
  When present, `cloudUrl` opens the repository. Assessment and sharing are
  separate steps.

With `--format json` or `--format jsonl`, add `--full-output` for an envelope.
Failed and interrupted imports set `ok` to `false` and `error.code` to
`IMPORT_FAILED`. Available results, receipts, and counts remain under `data`.
Other formats reject `--full-output` before reading the file or contacting
Cloud. Ctrl-C and SIGTERM retain exit codes 130 and 143.

Progress goes to stderr and JSON results to stdout. The repository publisher
uploads sequentially and uses up to four concurrent requests for lookups and
readback.

### Import Snyk findings

Use `--provider snyk` for native Open Source JSON, plugin exports, SARIF or
monitored Open Source and Code issues. The [Snyk guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/snyk.md)
covers saved files, distinct source keys for each format, and collection with
`import snyk`.

### Import Wiz findings

<a id="select-findings-and-a-destination"></a>
<a id="package-vulnerability-inputs"></a>
<a id="sast-repository-secrets-and-iac-inputs"></a>
<a id="preserved-evidence"></a>
<a id="convert-csv-reports"></a>

Use `--provider wiz` for a [saved Wiz report](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/wiz.md#quick-start).
The provider guide describes [package JSON and CSV](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/wiz.md#package-vulnerability-inputs),
[named SAST, secret and IaC collections](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/wiz.md#sast-repository-secrets-and-iac-inputs),
[retained evidence](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/wiz.md#preserved-evidence) and
[conversion to normalized JSONL](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/wiz.md#convert-csv-reports).

### Publish completed scans

The public `publish scan --help` menu describes Linear and custom publication
from saved scans. The CSV input below belongs to Cloud publication.
The following workflow is available to installations with Cloud publication access.
Preview selected completed scans locally before uploading them.

```bash
codex-security publish scan --to cloud --dry-run --json
codex-security publish scan --scan SCAN_ID_A --scan SCAN_ID_B \
  --to cloud --dry-run --json
```

The interactive picker starts with nothing selected; press Space to select and
Enter to submit. Find IDs with `scans list --json`. Select by full ID, unique
prefix of at least eight characters, or `latest` for the current repository.
Local sealed artifacts are required. If two saved IDs point to the same
directory, the CLI checks each ID against the sealed scan and reports any
mismatch in the batch failures. Dry runs need no login or network access.

Uploads require ChatGPT credentials saved to a file. Set
`cli_auth_credentials_store = "file"` in Codex `config.toml`, then run
`codex-security login` again. Login, scans and other commands use that setting
for the Codex Security sign-in.
A dedicated login using automatic storage can publish if Codex Security
recorded the native file fallback. An unverified file can belong to another
account, so Cloud publication requires an explicit file store for an ambient login.

Use `publish scan DIR --to cloud` for one directory outside history. For
multiple directories, repeat `--scan-dir PATH`. Each must contain one completed sealed scan, not a bulk-run
directory or `results.jsonl`. Do not mix directories with `--scan`.
If separate directories produce identical uploads, the CLI sends the first
once and lists later copies in `failed`, even if the first receipt was lost.
Check the first attempt before retrying. Dry runs still preview each copy.
Cloud also accepts exported CSV:

```bash
codex-security publish scan --to cloud --csv /path/outside/repository/findings.csv
```

CSV cannot combine with scan selectors. Use the
[CSV template](https://github.com/openai/codex-security/blob/main/examples/findings.csv)
or `export --export-format csv` output.

One scan returns a receipt directly. Multiple scans return `results`, `failed`,
and `notAttempted` arrays. Uploads run sequentially and continue after individual
failures, returning `2` if any fail. Cancellation returns results so far with
`130` (Ctrl-C) or `143` (SIGTERM), unless every upload was already confirmed.

Save receipts: Cloud does not store them in local history. IDs are Cloud finding
IDs in request order. Uploads are not retried automatically. A missing receipt
can still mean the upload succeeded; check Cloud before retrying and do not
resend a confirmed upload. If a single upload from history fails after the
request starts, the CLI prints the selected scan ID on stderr. Once you confirm
the upload was rejected, run `codex-security publish scan --scan SCAN_ID --to cloud`
with that full ID. Reusing `latest` could select a newer scan.

## Publish completed scans to Linear

```bash
codex-security publish scan --scan SCAN_ID --to linear --linear-team TEAM_ID
```

Select one completed scan by ID, prefix, `latest`, or directory; omit the selector
for the picker. Live publication and `--skip-existing` require local history.
A directory-only dry run does not.

`--linear-project PROJECT_ID` selects a project. Existing scripts using the deprecated
`--project PROJECT_ID` spelling continue to work. Flags override
`CODEX_SECURITY_LINEAR_TEAM` and `CODEX_SECURITY_LINEAR_PROJECT`. `--dry-run`
previews titles offline; `--json` returns structured output.

Sign in to Codex and connect Linear, or set `CODEX_SECURITY_LINEAR_API_KEY` to
use its API directly. Direct API publication leaves issues unassigned unless
`--linear-assignee` gives a user ID or email. Prefer the environment variable
over `--linear-api-key`, which exposes the key in shell history/process listings.
Keys are omitted from saved results; diagnostic messages remain unchanged.

```bash
codex-security publish check /path/to/completed-scan \
  --linear-team TEAM_ID --json
```

`publish check` verifies scan artifacts and recorded Linear publications. With an API key,
it also checks authentication and destination access. It does not test issue
creation; connected-app access is reported as `not-checked`.

Each finding becomes an issue with severity, source, evidence, and remediation.
Choose a destination authorized to receive that content. Local history records
successful issue IDs separately from sealed artifacts. The CLI and the plugin's
finding-tracking workflow share these records when using the same Codex Security
state directory. Accepted writes remain recorded even if a later issue read fails.

When the connected app provides an issue key only through the publication
handoff, the CLI warns you to verify the key in Linear. The publisher keeps
these keys in local history so a retry with `--skip-existing` can avoid
creating duplicate issues. The warning also appears in partial receipts
and when the CLI skips one of those keys on a later attempt. Older history
does not distinguish handoff-only keys.

By default, publishing the same scan again creates new issues. With
`--skip-existing`, the CLI skips occurrences with a recorded success for the
same team and project. This includes issues the plugin created or reused.
The CLI checks local history only. After an interrupted or concurrent run,
check Linear for an existing issue before retrying. If the publisher reports
a replaced or missing handoff, review the recovery file at the path in the
diagnostic alongside the connector events. Verified issues may already be
recorded even when publication returns an indeterminate outcome.

If the CLI and plugin share a database from an older installation, upgrade
both together. The shared history preserves existing Linear receipts, but
publishers that require the old table can no longer record new ones.

```ts
import { publishScan } from "@openai/codex-security";

const publication = await publishScan("/path/to/completed-scan", {
  destination: "linear",
  teamId: "TEAM_ID",
  skipExisting: true,
});
console.log(publication.scanId, publication.created.length);
```

Options also include `projectId`, `linearApiKey`, and `assigneeId` (ID or email).
`checkScanPublication()` takes the same destination options for a read-only check.

## Classify finding severity

Apply a rubric to completed findings without repeating discovery:

```bash
codex-security classify-severity --scan latest --rubric /path/to/policy.md --json
codex-security classify-severity --scan-dir /path/to/completed-scan --json
```

For repository-free canonical records, use `classify-severity --records` (optionally with `--runs N`).
A records host can opt in to the CLI’s structured diagnostic records on its existing JSON-RPC connection. See the [records diagnostic protocol](classify-severity-records.md#cli-diagnostic-records).
The [records protocol](classify-severity-records.md) accepts immutable Markdown and
report snapshots and delegates model execution to the host.

For saved findings, use exactly one of `--scan` (ID, prefix, or `latest`) and `--scan-dir`.
By default, saved findings are classified with the [built-in severity rubric](https://github.com/openai/codex-security/blob/main/plugins/codex-security/references/default-severity-rubric.md).
It evaluates attacker access, boundary crossing, additional harm, and evidence for
Critical, High, Medium, Low, and Informational findings. Confidence remains separate
from severity; missing proof alone does not justify a downgrade.

Set `CODEX_SECURITY_ENABLE_REMOTE_SEVERITY_RUBRIC=1` to fetch the current default
from Statsig once per reclassification. Only the exact value `1` enables the
request. It sends the config name without findings or account identifiers.
If the request fails, times out, or returns an invalid rubric, the built-in
rubric is used. An explicit `--rubric` (SDK `rubricPath`) skips the lookup and
uses your policy for every review. Rubrics and repeatable `--knowledge-base`
context accept text, PDF, DOCX, and directories. Select external documents directly.
Links in the artifact directory or a saved checkout must stay inside their source.
When `--scan` cannot verify the saved checkout, use the document's canonical path.

Each finding is classified three times by default. `--runs N` accepts
an integer from 1 through 10; SDK options use `classificationRuns` with the same
default and bounds. Each review runs in an independent read-only turn using the
same report, rubric, and supplied context, without tools or source inspection.
The most common normalized severity wins; the highest among tied top counts wins
(`critical` > `high` > `medium` > `low` > `informational`). Exclusion is a separate
vote: exclusions can win by count, but lose ties to assessed severities. The first answer matching the winner supplies its label, rationale,
confidence, and review trigger. All requested reviews must succeed; failures or invalid
answers fail that finding without saving a partial vote. This uses the requested number of model
calls per uncached finding (three by default), including when no custom rubric is supplied, and
requires the same Codex authentication and model access as custom classification.
Codex retains usage for each independent turn. There is no fallback to scanner
severity if classification fails.
`--model` and `--effort` override Codex's configured model and the default medium effort.

Assessments contain `decision` (`assessed` or `excluded`), normalized `level`,
the original `rubricLabel`, rationale, confidence, and a `reviewTrigger` for
missing facts that could change the result. Exclusions have a null level.
Finding/occurrence IDs and input hashes bind each assessment to its evidence.

For a single rubric document, the classification result reports the SHA-256 of
the exact UTF-8 text supplied to the reviewer in `rubricSha256`. For multiple
documents it reports the digest of the ordered text collection. A bundled or
remote default also records its `rubricRevision`. Older saved results retain
their original digest and may omit the revision.

Successful assessments checkpoint immediately in local SQLite. Retries reuse
matching evidence, rubric, context hashes, and classification run count; failed/canceled runs keep completed
work. Default-rubric assessments use `source: "rubric"` and a content hash; former
no-rubric inherited assessments have no rubric hash and are automatically
reclassified on the next classification run. Changes to the bundled policy or
switching between default and custom policies also invalidate matching checkpoints.
The result and checkpoint record `classificationRuns`; changing the count, or
reusing an older checkpoint with no recorded count, triggers fresh classification.
Older results remain readable; publication does not silently run a model.
Use `--reprocess` to replace assessments, including when changing only model
or effort. If classifications overlap for the same scan, the last one to begin
checkpointing owns the selection. An earlier review cannot save further votes or
replace the JSON export and returns an error if it tries. A successful run
writes `severity-classification.json`. Publication reads completed reviews from
the database. If a review is interrupted, repeat the same command without
`--reprocess` to reuse the findings already assessed in that review.
Original findings and sealed artifacts remain unchanged.

Repeat `--finding-id ID` for a subset from the selected scan. Dedupe returns
`scanRepresentativeFindingIds` for this selection, in the same order as its
corpus-wide `uniqueFindingIds`.
Linear publication defaults to saved classification selection, omits exclusions,
and uses assessed severity for title and priority. Descriptions retain original
severity and add the classification rationale. Publication rejects incomplete or
stale assessments. It never reclassifies or rereads the rubric at publication time.

```bash
# List the IDs you can pass to --finding-id.
codex-security dedupe --scan SCAN_ID --json | jq -r '.scanRepresentativeFindingIds[]'
codex-security classify-severity --scan SCAN_ID --rubric /path/to/policy.md \
  --finding-id FINDING_ID
codex-security publish scan --scan SCAN_ID --to linear --linear-team TEAM_ID --dry-run
```

Linear publication also accepts `--finding-id`. If a classification exists, every
selected finding needs an assessment. Existing tickets are not changed;
`--skip-existing` preserves recorded tickets and human priority edits.

```ts
import {
  classifySeverity,
  classifyScanSeverity,
  classifyScanDirectorySeverity,
  deduplicateScanDirectory,
  publishScan,
} from "@openai/codex-security";

// Assess supplied reports in memory.
await classifySeverity(findings, {
  rubricPath: "/path/to/policy.md",
  knowledgeBasePaths: ["/path/to/context.md"],
});

// Save assessments for a scan ID or sealed directory.
await classifyScanSeverity("SCAN_ID", { rubricPath: "/path/to/policy.md" });
const dedupeResult = await deduplicateScanDirectory(scanDirectory, {
  repository: "/path/to/repository",
});
const classification = await classifyScanDirectorySeverity(scanDirectory, {
  rubricPath: "/path/to/policy.md",
  findingIds: dedupeResult.scanRepresentativeFindingIds,
});

// Preview Linear publication for those same findings using their assessments.
await publishScan(scanDirectory, {
  destination: "linear",
  teamId: "TEAM_ID",
  classification,
  findingIds: dedupeResult.scanRepresentativeFindingIds,
  dryRun: true,
});
```

`classifySeverity()` accepts `findingId`, `title`, `summary`, and available
evidence/metadata. Imported reports may lack severity or occurrence IDs; omitting
`rubricPath` uses the selected default policy even when a scanner severity is present.
Scan wrappers persist checkpoints (including for
external directories), accept `reprocess: true`, and treat `findingIds: []` as an
empty selection. Use the same `CODEX_SECURITY_STATE_DIR` for classification and
publication. Older JSON-only assessments need reclassification once. All
classification methods accept `signal`; keep human overrides in your workflow.

## Suggest finding owners

```bash
codex-security suggest-owners findings.json --source-root /path/to/repo --json > owners.json
```

Input is a findings document or `{ "findings": [...] }`. The source root
defaults to the current directory. The command reads committed `HEAD`, relevant
source, CODEOWNERS, blame, and history; it does not read uncommitted source or assign tickets.
Finding location paths are relative to the Git worktree root, including when
`--source-root` points to a subdirectory. A location for `src/handler.ts` keeps
that prefix; a location of `handler.ts` refers to the root file. Rebase imported
subdirectory-relative locations to repository-relative paths before suggesting
owners.

Linked worktrees and bound separate Git directories are supported; borrowed
external object stores such as `git clone --shared` are rejected.

CODEOWNERS declarations take priority over Git history, following
[GitHub's CODEOWNERS rules](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners).
The last matching rule wins, and the command returns its first declared owner.
Git history is the fallback when no declared owner applies.

Results preserve IDs and report `identified`, `abstained`, or `error`. Identified
owners include a declared GitHub user, team, or email, or an observed Git
name/email, with a reason and checked citations.
Git identities do not establish current employment or tracker accounts; match
accounts before assigning. Use a checkout matching the findings.

An owner can be a Git name/email identity, a GitHub user or team handle,
an email-only identity, or `null`. Example JSON excerpt:

```json
{
  "schemaVersion": 2,
  "results": [
    {
      "owner": {
        "kind": "group",
        "provider": "github",
        "handle": "example/maintainers"
      }
    }
  ]
}
```

The command uses scan-default model/effort; override with `--model` and `--effort`.
The model receives collected evidence with tools/network disabled. Exit `0`
includes abstentions; `2` means invalid input or a failed recommendation, while
retaining other results. Cancellation uses `130` or `143`.

```ts
import { suggestOwners } from "@openai/codex-security";

const owners = await suggestOwners("/path/to/repo", result.findings.findings, {
  reasoningEffort: "high",
});
for (const { owner } of owners.results) {
  if (owner === null) continue;
  console.log("handle" in owner ? owner.handle : owner.email);
}
```

SDK inputs can include `sourceRevision`. If it differs from `HEAD`, the collector
ignores stale line ranges and reports the mismatch. Reports remain separate from
scan artifacts and record the analyzed revision and limitations.

## Feedback

```bash
codex-security feedback --reason "The scan stopped before it finished"
codex-security feedback SCAN_ID --reason "The scan stopped before it finished" --include-logs
```

Share the returned ID with support. Without a selector, `feedback` uses the most
recently started scan in the current repository, including failed/active scans,
or sends a general report if none exist. Reports include your description,
versions, and selected scan/session IDs. `--json` returns structured output.

Logs are off by default. `--include-logs` sends Codex diagnostics and saved scan/
worker activity, potentially including source, prompts, findings, and tool output.
Include only logs you can share with OpenAI. Use `--no-include-logs` or
`--include-logs=false` to cancel an earlier request for logs.
`feedback.enabled = false` in the same Codex home used for sign-in disables
the service. The setting must be a TOML boolean.

For Desktop-plugin scans, run on the machine where the scan ran with the same
Codex home and state directory. The command searches active/archived sessions and
recorded worker descendants. Standard scans in an existing Codex conversation
attach only their owner's session. Unrecorded earlier retry sessions may be absent.

## Scan history and reruns

Commands default to the current repository. IDs accept unique prefixes of at
least eight characters. Reading empty history leaves the workbench database uninitialized.

Linked Git worktrees share scans, findings, and reviewer decisions when their
scans record the same repository generation in the selected state database.
Older scans without this evidence remain target-local. Removed worktrees retain
their recorded history; a reused checkout path does not inherit its previous
owner's history. Separately verified clones can still be compared explicitly,
but their finding histories remain separate.

Finding confirmation and automatic post-scan matching follow completion order
in the workbench, without changing sealed report timestamps.

| Command                                               | Purpose                                                                          |
| ----------------------------------------------------- | -------------------------------------------------------------------------------- |
| `scans list [REPOSITORY]`                             | List scans; `--scan-root DIR` filters artifact roots.                            |
| `scans show [SCAN_ID]`                                | Show a scan; defaults to latest completed.                                       |
| `scans logs [SCAN_ID]`                                | Show session events; defaults to latest, including active.                       |
| `scans resume SCAN_ID`                                | Continue an interrupted Standard or Deep Scan.                                   |
| `scans rerun [SCAN_ID]`                               | Rerun a saved recipe in its checkout.                                            |
| `scans match --all`                                   | Match completed scans in this repository generation, including linked worktrees. |
| `scans compare [BEFORE] [AFTER]`                      | Compare scans; defaults to latest two completed.                                 |
| `findings list [REPOSITORY]`                          | List open findings.                                                              |
| `findings imported [REPOSITORY]`                      | Read locally imported, unassessed vendor evidence.                               |
| `findings false-positive OCCURRENCE_ID --reason TEXT` | Dismiss a finding while the reason applies.                                      |

In the terminal, `findings list` shows the occurrence ID for each open finding.
Copy that ID into `findings false-positive` with your reason. Subsequent scans can
use the explanation while it applies. In `scans show SCAN_ID --json`, each
displayed occurrence has its saved rationale in `triage.note` after dismissal.
For scans larger than the preview, use `scans show SCAN_ID --json --full-output`
to retrieve all occurrences in `data.findings`. The list identifies
a repository with no saved scan history separately from one with zero open findings.
From an unregistered Git subdirectory with no scan history of its own, it uses the worktree root.

With an omitted ID or the literal `latest`, `scans show` selects the latest completed scan, while `scans logs`
selects the most recently started scan of any status. Both prefer a scan in the current
worktree when one qualifies. After a successful scan followed by a
failed or active scan, these defaults refer to different runs. Human output
identifies the selected run, its recorded start and finish times, and any
distinct last update. Use the full scan ID for both commands.

```bash
codex-security scans show SCAN_ID
codex-security scans logs SCAN_ID
```

For a completed local scan, `scans show` labels the source file inventory as
`SOURCE FILES` and the closed worklist items as `SOURCE REVIEW TASKS` when those
counts were saved. The file count is labeled `(estimated)` unless scan completion
recorded it from the scoped inventory. `DEFERRED REVIEW` lists paths and reasons
from verified finalized review evidence. If only the sealed count is available,
it shows how many items were deferred. If neither is available, the command
still shows the scan status and saved findings.

Completion summaries include that ID and the saved results directory. Failure
summaries include the same navigation when the current run was registered, plus
the last observed phase when available. A failure before registration has no
scan ID. The handoff uses that run's registration receipt without querying scan
history. Inspect its saved status before choosing resume or rerun, and supply
the original custom prompt files for reruns. Structured history and log output
and command selection defaults are unchanged.

Run `codex-security scans rerun` with no ID to select the latest completed scan
in the current worktree. Omit the word `latest` for this command.
If only a related checkout has a completed scan, rerun shows its ID, path, and
revision. Pass that ID to run the saved recipe using the files currently at its
saved checkout and context paths. Reruns do not reload project files.
The readable scan recipe records your authentication choice. A separate private
replay profile stores explicit `openai_base_url`, `chatgpt_base_url`, and custom
`model_providers` settings, including any credentials written directly in
`http_headers`. If you use `env_key` or `env_http_headers`, the profile stores
the variable names. Set those variables when you rerun or resume. Settings
inherited from a named file profile are reloaded from that file. If an older
scan omitted your endpoint, start a new scan with the original `--codex` override.

When routing through environment variables, set them for each launch, including
rerun and resume. Deep workers inherit `CODEX_OSS_BASE_URL` and `CODEX_OSS_PORT`
for Ollama and LM Studio, and `GOOGLE_CLOUD_PROJECT`, `GOOGLE_CLOUD_LOCATION`,
and `GOOGLE_APPLICATION_CREDENTIALS` for Vertex AI.

Supply replacement scan and custom-validation prompts when the original used them:

```bash
codex-security scans rerun SCAN_ID --scan-prompt-file instructions.md
```

Saved path scopes remain relative to the repository. Names such as `~` and
`~/source.ts` are replayed literally; they do not select the home directory.

A rerun creates a new scan. When the original has saved input identities, the
rerun reports changes to the scan instructions or knowledge base. `scans show`
includes the saved scope, runtime and Deep Scan settings, instruction digest,
and knowledge snapshot/document digests. JSON includes these identities under
`recipe.scanInputs`. The instruction digest covers the exact UTF-8 prompt text;
document digests cover the extracted text workers receive. These identities
describe supplied inputs, not proof that a model read or followed every passage.

History lives in `$CODEX_SECURITY_STATE_DIR/workbench.sqlite3`, or
`$CODEX_HOME/state/plugins/codex-security/workbench.sqlite3`. Keep it private,
writable, and outside the target repository. Session logs may contain sensitive
data even though scan recipes do not store credentials.

Keep the same state directory across linked worktrees. Changing it selects
separate history, artifacts, and a dedicated Codex sign-in. `--scan-root`
filters recorded artifact paths; it does not import another directory's scans.

The workbench records the outer checkout directory when it registers a target.
A later nested checkout cannot make tools from that directory eligible for
automatic discovery. When an older saved target lacks a recorded checkout
directory, set `CODEX_SECURITY_GIT` to the absolute path of a trusted Git
executable outside the checkouts. If you use a system Python instead of the
Codex managed runtime, set `PYTHON` to the absolute path of your interpreter.

Running scans omit turns that ended before registration. After completion,
saved logs keep the full launching and finishing turns, including the final
response, and omit later turns. Older completed scans without a recorded log
boundary retain the full history of their attributed sessions. The same
boundaries apply to logs attached with `feedback --include-logs`.

Codex may compress saved session logs to `.jsonl.zst`. Plain and compressed logs
work on all supported Node.js versions, including logs, feedback attachments,
usage accounting, and saved-session discovery for resume. A bundled decoder
reads concatenated frames and reports truncated streams as collection errors.

### Resuming an interrupted scan

```bash
codex-security scans list --scan-root /path/to/security-scans
codex-security scans resume SCAN_ID
```

The terminal list shows the full scan ID and labels the last activity of a
`running` scan after 24 hours without an update. For a Standard or Deep Scan with a saved
launch recipe and its original session, it also shows the resume command to use after interruption.

The scan must still be `running`, with its original checkout, output directory,
and Codex session in the same state directory. Checkout identity, revision, and
contents must match. Completed, failed, and canceled scans need a rerun instead.

On Windows, keep the protected `.codex-security-resume` directory in the scan
output. It lets the workbench verify the original output even before the first
checkpoint. If an older scan stopped with an empty output, start a new scan with
`codex-security scans rerun SCAN_ID`.

New Windows Standard and Deep Scans also record the checkout's native volume and file ID
when the filesystem supplies them. Validation and remediation verify the same
checkout identity. An older scan can resume across Python
versions when its saved checkout identity can be verified. If the workbench
cannot verify it, resume with the Python runtime that started the scan or use
`codex-security scans rerun SCAN_ID` to start a new scan.

Resume keeps the scan ID, saved settings and instructions, completed workers, artifacts,
and accumulated cost. A Standard scan continues in its original Codex session with
the same `--max-cost` limit and `--max-time` deadline. Only one CLI or SDK call
can run it at a time. If the connection fails after the session is saved, the CLI
prints the resume command. Work since the last checkpoint may need to be repeated.
Use `scans rerun` for canceled or failed scans, including authentication failures.
For custom validation, rerun with the original validation instructions.

Knowledge-bearing scans save their extracted documents in
the private `.scan-knowledge.json` continuation file beside the scan artifacts.
Resume verifies and uses that snapshot even if the original files changed or were
deleted. Preserve it with the scan directory; canonical reports do not embed its
document text. Old individual scans without a saved knowledge snapshot require a
new scan when they used a knowledge base. Old scans without a knowledge base and
bulk campaigns with an already-bound snapshot retain their existing resume path.
New records save the authentication mode, explicit safety
identifier, and post-scan prompt; older records cannot reconstruct missing values.
A failed connection leaves the scan available for another resume attempt.
Compatible scans can resume after plugin updates; sealed results keep their
original producer version. Unsupported artifacts are rejected without rewriting them.

For bulk scans, use [bulk recovery](#recovering-failed-or-interrupted-bulk-scans)
to update campaign receipts. Individual resume does not update `results.jsonl`.

### Matching saved scans

Use `scans compare BEFORE AFTER` to compare a pair. A cache miss can use the model
and save its matching decisions. Pass `--force` to recompute saved matches.
If another process changes the saved comparison while matching runs, the save stops with an error unless you use `--force`.
Use the same scan order as the successful command to read its saved matches.
Reversing that order recomputes the comparison and can replace the saved matches.
The older `scans match BEFORE AFTER` spelling is also supported.
Use `scans match --all` to match completed scans in this repository generation, including linked worktrees.
The SDK accepts matching plans with inline findings and asks compatible workbenches to send each scan’s findings once.
If another process saves a pair while `scans match --all` runs without `--force`,
the current batch stops without overwriting it. Rerun the command to match the remaining pairs.
Comparisons classify findings as new, persisting, reopened, not observed, resolved,
or unknown. An absent finding in the later scope is not observed; absence alone
does not verify remediation. A finding is resolved only after it was explicitly
closed as already fixed. Excluded paths and uncertain matches remain unknown.
One comparison ID is compared with the latest completed scan.

```bash
codex-security scans match --all --force --model gpt-6.1-sol --effort high
```

Standard and Deep scans can identify matching candidates in a single target or
corresponding paths in linked worktrees with the same saved repository
generation. When the revision and snapshot digest agree, matching flags findings
with different anchors that share a unique rule, first displayed source range,
and optional instance. Matching preserves the case of saved paths. Codex can
request the saved evidence to distinguish separate causes at that site. Automatic matching
under a cost limit keeps its single comparison call.

Only high-confidence root-cause matches are grouped. Uncertain and related
findings remain separate. Rebuilding retains stable identities, triage, and
sealed artifacts; interruption preserves completed comparisons. Model/effort
changes alone do not invalidate cached decisions.

```ts
import { readFile } from "node:fs/promises";
import {
  matchScanFindings,
  type FindingsDocument,
} from "@openai/codex-security";

const before = JSON.parse(
  await readFile("/path/to/earlier-scan/findings.json", "utf8"),
) as FindingsDocument;
const after = JSON.parse(
  await readFile("/path/to/later-scan/findings.json", "utf8"),
) as FindingsDocument;

const comparison = await matchScanFindings(
  { before: before.findings, after: after.findings },
  { workingDirectory: "/path/to/repository" },
);
console.log(comparison.matches, comparison.uncertain, comparison.related ?? []);
```

This SDK method does not save a workbench comparison. `knownFindingGroups` can
reuse confirmed stable `findingId` groups; results identify original occurrence
IDs. Options include model, reasoning effort, `signal`, and `onProgress`.
Progress callback failures do not stop matching.

## Exports and CI

Export saved findings and threat models without rerunning a scan or signing in.

### Export findings

To save a completed scan's findings as SARIF, run:

```bash
codex-security export /path/to/scan-results --output results.sarif
```

Replace `/path/to/scan-results` with the results directory printed by `scan`.
The command writes `results.sarif` in the current directory. The output directory
must already exist.

SARIF is the default format, and `./results.sarif` is the default output path.
Use `--export-format json` or `--export-format csv` to choose another format.
An existing default output file is preserved. Pass `--output FILE` to choose
a filename or explicitly replace it. Use `--output -` to pipe the complete
artifact. Response filters, token controls, and `--full-output` require a
command that returns a formatted response.
To select a saved scan by its ID and export JSON, run:

```bash
codex-security export --scan SCAN_ID --export-format json --output findings.json
```

Replace `SCAN_ID` with the ID printed by `scan`. If you omit both the results
directory and `--scan`, `export` uses the current repository's latest completed
scan.

When a scan records deferred review items, JSON, CSV, and ServiceNow AVIT
exports print the count to stderr. The exported data stays unchanged.
SARIF includes deferred review warnings in the report.
For older results, select the saved scan by ID so the exporter can use the
review stored in local history. A copied results directory may lack the count.

JSON preserves the saved findings. CSV marks them open, omits local triage state,
and retains distinct occurrence IDs. It escapes spreadsheet-formula prefixes and
leading apostrophes; import removes the escape. Use JSON to recover ambiguous
apostrophes from older CSV exports.

For SARIF, `--source-root` adds source-line fingerprints that help tools match
findings across scans. Before changing the scanned files or applying patches,
run the export from the scanned repository's root:

```bash
codex-security export /path/to/scan-results --source-root . --output results.sarif
```

The `.` selects the current directory as the source root. Its source files must
be unchanged since the scan. `--source-root` is supported only for SARIF.

In SARIF, read the scan ID from `runs[].properties.codexSecurityScanId`.
For older, unmodified exports, fall back to `runs[].automationDetails.id`.
New exports leave `automationDetails` unset so GitHub's `upload-sarif` step
can apply your workflow's `category`.

If export fails, it exits with `2`. Fix the reported error and rerun the export;
the saved scan remains available, so you don't need to run another scan.

### Export findings for ServiceNow

Use `servicenow-avit` to prepare a CSV for ServiceNow Application Vulnerability
Response. In ServiceNow, open **All > Manual AVIT Ingestion > Upload File UI**
and download the CSV template. Keep the headers and a single row per template
file. Fill in the exact ServiceNow application name, requester, assignee, and
assignment group. Supply the application team, purpose, sensitive data types,
compliance programs, technology stack, and URLs to test. Leave the finding
columns blank and reuse this file for future exports of the same application. See the
[example template](https://github.com/openai/codex-security/blob/main/examples/servicenow-avit-template.csv).

```bash
codex-security export --scan latest --export-format servicenow-avit \
  --avit-template invoice-desk.csv --output findings-avit.csv
```

The command writes one row per saved finding. It fills the risk rating and uses
the first CWE when available, otherwise the Codex finding ID. Technical details
include that ID, the primary file and line, the summary, and remediation. For
**Steps to reproduce**, review any recorded attack-path steps and complete blank
cells before uploading. Both text fields have a 1,000-character limit. An ellipsis
marks shortened text. Other template columns keep their original values.

The output defaults to `servicenow-avit.csv`. Upload the completed file in the
same ServiceNow screen. Each upload creates a new penetration-test form for the
application. If the submission result is unclear, check its status and log notes
on the Vulnerability Integration Push Queues page before uploading again. See [ServiceNow's upload instructions](https://www.servicenow.com/docs/r/security-management/application-vulnerability-response/ingest-vulnerabilities-manually-avr.html).

### Export a threat model

To save a scan's threat model as Markdown, run:

```bash
codex-security export --scan SCAN_ID --artifact threat-model --output threatmodel.md
```

Threat-model exports default to `./threatmodel.md`. Standard, Deep, Diff, and
policy workflows retain models when available; component/bulk runs save one per
child. With an explicit results directory, you can export a saved threat model
even if the workflow has not completed or later failed. Missing models return
an error rather than generating or substituting one. Historical models in sealed
scans need a matching manifest digest.

To print a policy workflow's saved threat model, pass its results directory and
`--output -`:

```bash
codex-security export /path/to/policy-results --artifact threat-model --output -
```

`--output -` emits only artifact content, with diagnostics on stderr. Markdown
and CSV stdout cannot combine with JSON command output. Exporting into a checkout
does not make the model scan input; pass it with `--knowledge-base`.

### Export with the SDK

Use `exportArtifact()` to export saved results from TypeScript:

```ts
import { exportArtifact } from "@openai/codex-security";

const exported = await exportArtifact({
  source: { directory: "/path/to/scan-results" }, // Or { scanId: "SCAN_ID" }.
  artifact: "threat-model",
  output: "/path/to/threatmodel.md",
});
console.log(exported.path, exported.provenance);
```

Use `artifact: "findings"` with `format: "csv" | "json" | "sarif"` for findings.
For ServiceNow, use `format: "servicenow-avit"` and set `avitTemplate` to the
path of the application's populated CSV template.
`output: "-"` streams stdout and returns null path/provenance. `pythonPath`
selects an interpreter; `signal` cancels.

`ScanResult.threatModel` and `threatModelPath` expose the retained model and
document, or null. Export still works if the document could not be written.

### Use exports in CI

For CI, set `OPENAI_API_KEY` or `CODEX_API_KEY`, keep committed-diff checkouts
clean, place output outside the checkout, and set a severity threshold:

```bash
SCAN_ROOT="$(mktemp -d)"
codex-security scan . --diff origin/main \
  --auth api-key --output-dir "$SCAN_ROOT/results" --json --fail-on-severity high \
  > "$SCAN_ROOT/scan-result.json"
```

| Exit code     | Meaning                                                                  |
| ------------- | ------------------------------------------------------------------------ |
| `0`           | Complete report-only scan or passing severity policy.                    |
| `1`           | Severity policy violation or blocked patch.                              |
| `2`           | Invalid input, runtime error, target change, or required-output failure. |
| `130` / `143` | Interrupt / termination.                                                 |

The redirected JSON is a scan summary. Use the canonical findings document in the results directory for imports.

If the scan exits with `2`, `130`, or `143`, skip export and upload. After a scan
exits with `0` or `1`, use these steps:

1. Export from that run's results directory. Using the explicit directory keeps
   concurrent scans from changing which results are selected:

   ```bash
   codex-security export "$SCAN_ROOT/results" --source-root . \
     --output "$SCAN_ROOT/results.sarif"
   ```

2. If export succeeds, upload the SARIF file.
3. If the scan exited with `1`, keep the CI job failed so the severity threshold
   remains enforced.

JSON scans have no interactive controls. `validate`, `login`, and `logout` reject
`--json`. Use `validate --output-schema FILE` for a schema-checked JSON assessment.
For GitHub Actions setup, see the
[Action guide](https://github.com/openai/codex-security/blob/main/github-action/README.md)
or the [Bedrock workflow](https://github.com/openai/codex-security/blob/main/examples/github-actions/README.md).

### Local pre-commit checks

The generated hook runs a `--working-tree` scan and blocks the commit on scan
failure or findings at or above its threshold (`high` by default). Before the
scan, the hook checks for unstaged changes to a staged path, including a missing
file or an untracked replacement for a staged deletion. If Git reports such a
change, stage or stash the remaining edits to that path and retry. Unstaged
changes to other paths can still be scanned.

The hook uses the checkout's normal index, so it can include changes outside
a partial commit and miss content staged only in a separate index.
Use required CI for enforcement because local hooks are optional.

Install the CLI outside the target repository and run that copy directly. `npx`
can select a repository-local package. Before installation, inspect:

```bash
git -C /path/to/repository rev-parse --git-path hooks/pre-commit
```

Resolve relative output against the repository. Leave custom, linked, shared, or
unverified hooks/directories alone; contact their owner or use CI. If the directory
belongs only to this repository and no hook exists, run from outside the checkout:

```bash
codex-security install-hook /path/to/repository
```

To migrate an existing generated hook, verify it is a regular file used only by
this repository and contains only the generated commands. Rerun `install-hook`
with the desired `--fail-on-severity` level to enable the staged-path check
or change the threshold. The installer
recognizes the legacy `npx` hook and earlier generated templates with matching
absolute Node and CLI paths. It refuses to replace a hand-edited hook.
On POSIX, reinstalling a recognized hook restores its owner execute bit if Git
could not execute it. The installer checks that the resulting hook is executable.
The installer uses host Git for the selected repository and respects
`core.hooksPath`.

## Validate and patch findings

Hosts that manage their own model execution can use `codex-security validate --records`.
This mode exchanges a review over JSON-RPC and checks the returned answer against a caller-provided schema.
See [host-provided standalone validation](validate-records.md) for the protocol and execution requirements.

`validate` sends the finding to your configured model provider. Its review
tools can read the checkout, with network access and web search disabled.
The assessment uses source evidence and skips builds, tests, PoCs and application
execution. Both `validate` and `patch` accept files or literal text in the
current directory. Patching by saved finding or occurrence ID selects the
original repository.

For standalone validation, `--token-count`, `--token-limit`, `--token-offset`,
`--full-output` and `--filter-output` apply to a result with the model text
in `report`. If validation stops after producing a partial report, full
output retains that text and reports `ok: false`. Token counts and excerpts
use the escaped text in the requested format.

Basic patching also works in ordinary directories and Git worktrees before their
first commit. Directory change tracking excludes `.git` and `.svn` metadata.

```bash
codex-security validate "Possible SQL injection" --effort high
codex-security validate findings.json --knowledge-base ./context --context "Check the tenant boundary."
codex-security validate findings.json --context-file context.md --output-schema result.schema.json > assessment.json
codex-security patch OCCURRENCE_ID
codex-security patch --scan SCAN_ID --severity high --json
codex-security patch --scan SCAN_ID --assess-patch-risk --create-pr
```

If recovery updates a failed scan while `patch` or `verify-fix` reads its
finding pages, the command stops before acting on a mixed set of findings.
Retry the command after recovery finishes.

For `validate`, `patch`, and `verify-fix`, an explicit local file URL such as
`file:///home/reviewer/finding.md` (Windows: `file:///C:/reviews/finding.md`)
requires the file to exist. A missing file stops the command before the model
runs. Use `pathToFileURL(absolutePath).href` in Node to encode spaces and
special characters correctly. Absolute paths and paths starting with `~/`, `./`, or `../`
also require an existing file. Use `text:/path is exposed` to pass path-shaped
prose verbatim, or `text:text:example` for a finding that starts with `text:`.

Context inputs are optional and can be combined:

- `--context TEXT` adds inline security context or reviewer feedback.
- `--context-file PATH` reads a single UTF-8 file.
- Repeat `--knowledge-base PATH` to add files or directories. It uses the scan
  document loader: UTF-8 text (including JSON and YAML), PDF, and DOCX. Directories
  are searched recursively; binary files, symlinks, and Git metadata are skipped.
  When validating from a Git checkout, select external documents directly.

Inline and file context are included in the prompt. Knowledge-base documents are
prepared in a temporary directory for Codex to read during the assessment, then
removed. Context is separate from findings and checked against source evidence;
feedback alone does not dismiss a finding.

By default, `validate` prints a readable assessment without JSON-schema checking.
`--output-schema PATH` supplies the schema to Codex **before generation** using
native structured output. The CLI also checks the completed JSON before writing
stdout; it does not convert a prose assessment into JSON afterward. Invalid JSON
or a schema mismatch fails with exit code 2 and no assessment on stdout.

Save the output schema as UTF-8 without a byte-order mark so both the CLI and
Codex can read it.

Use a self-contained schema in the subset supported by the selected Codex model
and provider. The local checker uses JSON Schema 2020-12, but accepting a schema
locally does not guarantee provider support. Keep the schema small and use it only
when the caller needs structured results. It checks the result's shape, not whether
the security conclusion is correct. Relative paths resolve from the current directory.

Save the assessment by redirecting stdout:
`codex-security validate findings.json > assessment.md`. For runtime proof, run a
separate reproduction step. Missing facts are reported as proof gaps; a finding
supported by source evidence does not require runtime reproduction.

### Structured validation example

Save two synthetic candidates as `findings.json`:

```json
[
  {
    "id": "candidate-1",
    "title": "Missing tenant filter",
    "location": "src/invoices.ts:24"
  },
  {
    "id": "candidate-2",
    "title": "Anonymous access",
    "location": "src/routes.ts:18"
  }
]
```

Save this minimal schema as `result.schema.json`. Each `report` contains the
assessment's source evidence, counterevidence, confidence, context used, and proof
gaps; callers can instead define separate fields for those details.

```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["assessments"],
  "properties": {
    "assessments": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["id", "disposition", "report"],
        "properties": {
          "id": { "type": "string" },
          "disposition": {
            "type": "string",
            "enum": ["reportable", "suppressed", "not_applicable", "deferred"]
          },
          "report": { "type": "string" }
        }
      }
    }
  }
}
```

Run from the repository directory:

```bash
codex-security validate findings.json --output-schema result.schema.json > assessment.json
```

An illustrative result is below. Actual decisions depend on the repository;
this example assumes a tenant filter exists but deployment routing is unavailable.
Before updating finding records, [check that each input ID appears exactly
once](validate-records.md#check-the-returned-ids), including unresolved
candidates.

```json
{
  "assessments": [
    {
      "id": "candidate-1",
      "disposition": "suppressed",
      "report": "Missing tenant filter: src/invoices.ts:24 filters by the authenticated tenant, defeating the claimed cross-tenant read. Static confidence: high. No material proof gap for this claim. No additional context supplied; no runtime checks performed."
    },
    {
      "id": "candidate-2",
      "disposition": "deferred",
      "report": "Anonymous access: src/routes.ts:18 has no local authentication guard. An upstream gateway may provide one, but its routing configuration was not supplied. Proof gap: whether unauthenticated traffic can reach this route. Static confidence: low. No additional context supplied; no runtime checks performed."
    }
  ]
}
```

### Patch existing findings

`patch --scan latest` and `verify-fix --scan latest` use the repository's latest
completed scan across linked worktrees. `scans show latest` prefers the current
worktree. To patch the scan you inspected, pass its ID with `--scan SCAN_ID`.

Patching supports JSON for saved findings, literal text, and files. Each finding
gets a saved Codex desktop task. See [Choose a patch model](#choose-a-patch-model)
for defaults and overrides.
Saved-scan patching and fix verification use the complete sealed finding evidence
and exclude findings that are currently closed in triage.

`--validation-prompt-file PATH` supplies setup, authorized targets, expected
results, and cleanup for dynamic validation. It works with saved findings,
text/files, and Linear inputs. Paths resolve from the invocation directory, even
when the finding belongs to another repository. The file must be nonempty and
regular, is read before patching, and cannot combine with `--resume-pr`.

Use `--verification-mode static` to request an assessment from source and diff
evidence. It instructs Codex not to install dependencies or run builds, tests,
reproducers, or the application; validation instructions become questions for
that source review. This mode does not change execution permissions or enforce
source-only behavior. Use an independently enforced execution restriction if
commands must be prohibited.
The default is `standard`, which retains the existing verification checks.
Static results identify the evidence and state that runtime checks were not
performed; material proof gaps can still block verification.
`--assess-patch-risk` may run focused local tests after static verification.

```bash
codex-security patch finding.md --verification-mode static
codex-security verify-fix finding.md --verification-mode static
```

`--assess-patch-risk` runs an advisory assessment after patching. Human-readable
output prints its report and saved-finding JSON includes `patchRisk.report`.
For saved findings the assessment covers verified patch files. The report
notes how many other changed files need separate review.
With `--create-pr`, the draft description includes the concise Markdown summary.
The CLI checks the returned JSON against the plugin's assessment schema and
recommendation rules. It compares the repository, source type, base, head,
changed files and diff digest with the patch before displaying the report or
creating a draft. A strong regression-protection rating requires passing
validation at the assessed head. If the assessment is missing or invalid,
the command exits with code 2 and leaves local edits available for review.
The assessment does not change the patch or merge state.

Saved-scan patch flows stop automatic assessment or publication if the selected
path is no longer a directory or points to a different location after patching.
Supplied-issue flows can continue from the captured repository root when a patch
removes the caller's subdirectory. Both flows preserve the selected Git context
and leave local edits available for review.

If a saved finding reports no change after editing files, or reports a verified
patch without naming any files, the command exits with code 2 before assessment
or publication. For local patches, every file listed in a verified result must
have changed during that finding's patch turn. A mismatch also exits with code 2
and leaves the finding unresolved. Inspect the local edits before retrying.

Git snapshots, including snapshots of initialized submodules, run configured Git
filters with the workspace permissions from your Codex configuration. Configure
additional writable roots and network access in your user configuration.
Snapshot Git uses the external Git settings selected by the operator. The patch
model’s filesystem profile denies access to those files. On Windows, managed
Git commands and their descendants receive those settings through temporary
named pipes served by the configured Python interpreter in isolated mode.
Each configuration file has 32 listeners. If concurrent connections
use every listener for a file, the CLI reports an error before accepting the
Git result because Git can skip a busy configuration source. Git evaluates
conditional includes within each checkout and reports the pipe names in
`--show-origin`. When Git selects both XDG and home configuration files,
`git config --global` inside the sandbox sees their combined settings.
The CLI omits recognized inline credentials from the streams, which can
affect conditions that match a remote URL containing credentials.
When a snapshot filter or publication hook can run, keep inline Git credentials
out of external configuration files, including conditional includes. A patch
stops before running a delegate with an authorization header, credential-bearing
URL or proxy, or inline secret available in those files. The check covers
`imap.pass`, `sendemail.smtpPass`, `gitcvs.dbPass`, and `receive.certNonceSeed`,
including SMTP passwords for individual identities and CVS passwords for
specific access methods. The CLI also removes these secrets from the command
configuration that Git delegates inherit.

When looking up Git and hosting clients on `PATH`, publication skips
directories granted to patch turns for writing. Install those tools outside
the patch's writable roots.

Automatic publication checks the host's user home and configuration directories
before launching the Git selected on `PATH`, including on resume. If local
metadata can redirect the worktree, the CLI first uses native Git from a
standard installation directory to identify the checkout. If discovery fails
with a custom installation or repository format, set `GIT_WORK_TREE` to the
absolute checkout path. The CLI checks the paths again before contacting the
remote. Keep these directories, C shell startup files such as `.cshrc` and
`.tcshrc`, and Fish user configuration and snippets outside the checkout and
the patch's writable roots. The check
follows symlinks. A relative home must also be safe from the volume root,
where pinned Git helpers run. The check includes `fish_function_path`. Host
commands clear inherited `fish_user_paths`.

Patch commands clear interpreter startup overrides such as `PYTHONPATH`,
`PYTHONHOME`, `NODE_OPTIONS`, and `BASH_ENV` before launching Git, hosting
clients, and the sandbox runner on the host. They set `PYTHONNOUSERSITE=1`
to disable Python’s default user site-packages directory. If your wrapper uses
`python -E` to ignore environment settings, add `-s` to skip that directory.
Ruby wrappers start with `GEM_HOME` and `GEM_VENDOR` cleared and `GEM_PATH`
pointing to the null device. RubyGems searches the interpreter's gem home
and skips the user and distribution vendor gem directories. The `gem` CLI
skips the user’s `.gemrc` and its gem path overrides. Install wrapper
dependencies in that interpreter's gem home. The CLI also clears inherited
`BUNDLE_*` and `BUNDLER_*` settings and points `BUNDLE_USER_HOME` at the null
device to skip `~/.bundle/config` and user plugins. Configure Bundler in the
trusted wrapper or alongside its Gemfile,
and set `BUNDLE_GEMFILE` to its absolute Gemfile path before loading
`bundler/setup`. Bundler otherwise searches the working directory and its
parents for a Gemfile, and hosting clients run in the checkout.
They point `ZDOTDIR` at the system null device so Zsh wrappers skip user startup
files such as `~/.zshenv` and clear `FPATH` to avoid user-selected autoload
functions. Put required settings in the trusted wrapper.
For Erlang wrappers, the CLI clears `ERL_LIBS`, `ERL_AFLAGS`, `ERL_FLAGS`,
`ERL_ZFLAGS`, versioned flags such as `ERL_OTP27_FLAGS`, and `ESCRIPT_EMULATOR`.
Set required module paths and VM arguments in the trusted wrapper.
R wrappers start with `RHOME` and inherited `R_*` settings cleared. The CLI
points `R_ENVIRON_USER` and `R_PROFILE_USER` at the null device so R skips
`.Renviron` and `.Rprofile` in the checkout and home directory.
For GNU awk, the CLI clears `AWKLIBPATH` and `GAWK_PERSIST_FILE` and
sets `AWKPATH` to the null device to suppress source lookup in the working
directory. Use absolute paths for scripts and `@include` files in host wrappers.
Kerberos and GSS use the installed configuration. The CLI clears
`KRB5_CONFIG` and `GSS_MECH_CONFIG` before launching host commands.
On all platforms they clear `OPENSSL_CONF`, `OPENSSL_CONF_INCLUDE`,
`OPENSSL_MODULES`, and `OPENSSL_ENGINES` so host tools use their default
OpenSSL configuration and module directories. Configure required cryptographic
policies in those defaults.
For Tcl and Tk, they clear `TCL_LIBRARY`, `TK_LIBRARY`, `TCLLIBPATH` and
versioned module paths such as `TCL8_6_TM_PATH` and `TCL8.6_TM_PATH`.
On Unix, Git target discovery and patch commands clear native loader overrides
(`LD_*` and `DYLD_*`). The `scan` and `patch` commands preserve verified
[library search directories](#create-or-resume-a-draft-pull-request).
On Linux they also clear `GCONV_PATH` so glibc uses its default conversion modules.
Install host wrapper dependencies alongside the trusted launcher or in its
interpreter environment.

During automatic PR creation and resumed publication, sandboxed Git filters
and hooks use your Codex user configuration, with project configuration
disabled. They inherit Codex's core shell environment by default. To supply
a build setting, put it in `shell_environment_policy.set` in your user
configuration. To inherit specific host values, use `inherit = "all"` with
literal names in `include_only` or `filters`. Include platform settings such
as `PATH` that your programs need. An inclusion pattern containing `*` or
`?` limits inheritance to core values. `inherit = "none"` disables inheritance.
Codex applies your exclusions and explicit values. Before launching the
sandboxed runtime, the CLI masks recognized credentials and Node.js, OpenSSL
and native loader startup overrides. It then restores the Git settings for
the selected checkout. Use a trusted Codex launcher and keep shell settings
that select programs or configuration files under your control.

HTTPS publication runs named Git credential helpers and executable wrappers
outside the checkout. Operator settings can also select `!gh auth git-credential`
or an interpreter with an absolute external script. Put shell logic in an
external executable wrapper. Git applies the original URL scopes and empty
helper resets when choosing which helper to invoke.

Git's built-in `store` helper can authenticate the host publication transport.
The patch model, snapshot filters, and publication hooks have filesystem deny
rules for Git's standard credential stores and for operator-selected
`store --file` commands with a literal absolute file path. Use forward slashes
and a drive letter for an explicit store on Windows. The same rules cover
`.netrc` and `_netrc` in the host user's effective home directory, the file
selected by libcurl's `NETRC` environment variable, and files selected by Git's
`http.cookieFile`, `http.sslKey`, and `http.proxySSLKey` settings, including
URL-specific values. SSH protection covers identities selected by `-i` and
`-o IdentityFile=...` in `GIT_SSH_COMMAND` or your Git `core.sshCommand`.
The CLI also reads static `IdentityFile` entries in standard user and system
SSH configuration, an explicit `-F` file, and their `Include` files outside
the checkout. Includes support literal paths and one `*` in the filename.
Use absolute paths for identities outside `.ssh` so the CLI can identify
the files before running the model or a Git filter. The trusted transport
retains its SSH command. The rules also protect the account's `.ssh` directory,
file-based SSH signing keys selected by `user.signingKey`, and the default
GnuPG homes (`~/.gnupg` and Roaming AppData on Windows). Set `GNUPGHOME`
to identify a custom GnuPG home. Its directory is protected and the selector
is removed from delegate environments.
They also cover GitHub CLI’s `hosts.yml` and `config.yml`, `.docker/config.json`,
`.kube/config`, `.npmrc`, and `.pypirc`. The rules cover home-directory defaults
and files selected by `GH_CONFIG_DIR`, `DOCKER_CONFIG`, `KUBECONFIG`,
`NPM_CONFIG_USERCONFIG`, and `NPM_CONFIG_GLOBALCONFIG`. For pip, they cover
`PIP_CONFIG_FILE`, `PIP_CLIENT_CERT`, and pip configuration in standard user and
system locations, `VIRTUAL_ENV`, or `CONDA_PREFIX`. Git delegates also strip
`SSHPASS`, `ANSIBLE_BECOME_PASS`, `MYSQL_PWD`, `PGPASSWORD`, `SQLCMDPASSWORD`,
`OSQLPASSWORD`, `DATABASE_URL`, authentication values such as
`REDISCLI_AUTH` and `VALKEYCLI_AUTH`, and environment values containing
URLs with embedded passwords. They treat a username alone as a credential for
HTTP(S), FTP(S), Redis, and NATS transports (including TLS and WebSockets).
They strip CI credentials such as `CIRCLE_OIDC_TOKEN_V3` and Azure Pipelines'
`SYSTEM_ACCESSTOKEN`. These filters recognize credentials by variable name
and URL format. They remove variables whose names end in `_PWD`, including
`SNOWSQL_PWD` and custom settings. This rule leaves `PWD` and `OLDPWD` intact.
Other custom values selected by your shell policy can reach
checkout-selected hooks and clean filters. Keep secrets out of `set` and
`include_only` when running `patch --create-pr`.
The CLI removes AWS container and Alibaba Cloud credential URIs, AWS and
Google metadata endpoint overrides, and Azure managed identity endpoints and headers
from Git delegates. With network access enabled, delegates can reach metadata
services at known addresses. Git delegates also strip Azure Storage account
keys and connection strings, Checkmarx One API keys and Oracle Cloud CLI
signing keys and passphrases. The filesystem rules cover the Checkmarx profile
at `~/.checkmarx/checkmarxcli.yaml` or `CX_CONFIG_FILE_PATH`, the `~/.oci`
directory and files selected by `OCI_CLI_CONFIG_FILE`, `OCI_CLI_KEY_FILE`
or `OCI_CLI_SECURITY_TOKEN_FILE`. For Oracle resource principals, delegates
lose the session token, private key and passphrase, including access to files
selected by absolute paths.
For credential file selectors such as `GIT_SSL_KEY`, `REGISTRY_AUTH_FILE`, and
`AWS_WEB_IDENTITY_TOKEN_FILE`, delegates lose the selector and filesystem
access to the selected file. The rules protect
`auth.json`, `.credentials.json`, and
Codex configuration files (including named profiles) in the default Codex home,
the selected `CODEX_HOME`, and the Codex Security credential home.
In the standard gcloud directory and under `CLOUDSDK_CONFIG`, the rules cover
Application Default Credentials, `credentials.db`, `access_tokens.db`, their
SQLite journals, and the `legacy_credentials` directory. They also cover the
files selected by `GOOGLE_APPLICATION_CREDENTIALS` and `GOOGLE_GHA_CREDS_PATH`.
Databricks protection covers `~/.databrickscfg`, `~/.databricks/token-cache.json`,
and files selected by `DATABRICKS_CONFIG_FILE` or `DATABRICKS_OIDC_TOKEN_FILEPATH`.
GitLab CLI tokens are protected in `config.yml` under `GLAB_CONFIG_DIR`,
the standard `glab-cli` configuration directories and Git administration.
The rules cover DigitalOcean's `doctl/config.yaml` in platform and XDG
configuration directories and the file selected by `DIGITALOCEAN_CONFIG`.
They also protect Sentry's configuration directories, including `~/.sentry`
and `SENTRY_CONFIG_DIR`, plus `~/.sentryclirc` and `SENTRY_PROPERTIES`.
MySQL protection covers `~/.my.cnf` and `~/.mylogin.cnf` on Unix,
`%APPDATA%\MySQL\.mylogin.cnf` on Windows, and the login file selected by
`MYSQL_TEST_LOGIN_FILE`. In `MYSQL_HOME`, the rules protect `my.cnf` and, on
Windows, `my.ini`. MySQL adds a leading dot to these filenames when the
directory setting starts with a literal `~`.
PostgreSQL password and service file protection covers `PGPASSFILE`,
`PGSERVICEFILE`, the standard per-user files and `pg_service.conf` in
the directory selected by `PGSYSCONFDIR`.
TLS client identity protection covers `PGSSLKEY`, `PGSSLCERT`, and the
standard per-user `postgresql.key` and `postgresql.crt` files.
Terraform protection covers `TF_CLI_CONFIG_FILE`, `TERRAFORM_CONFIG`, the
standard CLI configuration and login files, and existing `*.tfrc` and
`*.tfrc.json` fragments in the user's Terraform configuration directory.
Git delegates also run with Terraform's `TF_TOKEN_*` variables removed.
They drop AzureRM's `ARM_CLIENT_CERTIFICATE`. The rules protect files
selected by `ARM_CLIENT_CERTIFICATE_PATH`, `ARM_CLIENT_SECRET_FILE_PATH`
and `ARM_OIDC_TOKEN_FILE_PATH`.
The model and Git delegates cannot read projected secrets under `/run/secrets`
or `/var/run/secrets`, including Kubernetes service-account tokens after
rotation. On Windows these paths use drive `C:`, and the rules include
`C:\ProgramData\Docker\secrets` and `C:\ProgramData\Docker\internal\secrets`.
The rules also cover Nomad's `NOMAD_SECRETS_DIR`, systemd's runtime
credentials, `credstore` and `credstore.encrypted` directories, and its
host credential key. Git delegates drop these services' credential selectors,
including `CREDENTIALS_DIRECTORY` and `ENCRYPTED_CREDENTIALS_DIRECTORY`.
For Erlang, the rules cover `~/.erlang.cookie` and `erlang/.erlang.cookie`
in the platform’s user configuration directory, including `XDG_CONFIG_HOME`.
Git delegates drop `RABBITMQ_ERLANG_COOKIE` and `RELEASE_COOKIE`.
They also drop 1Password's `OP_SESSION_*` and Bitwarden's `BW_SESSION`.
For Pulumi, the rules cover `credentials.json` in `~/.pulumi` and in the
directories selected by `PULUMI_HOME` and `PULUMI_CREDENTIALS_PATH`. They
also cover the shared agent's `credentials.json` and `agent-claim.json` files
in `/tmp/.pulumi` on Unix or `.pulumi` in the Windows temporary directory.
For rclone, the rules cover `~/.config/rclone/rclone.conf`, `~/.rclone.conf`,
and `rclone/rclone.conf` under `XDG_CONFIG_HOME` or Windows `APPDATA`.
Set `RCLONE_CONFIG` to protect a custom path, including a portable config
beside the rclone executable. Delegates lose that selector, `RCLONE_CONFIG_PASS`,
`RCLONE_PASSWORD_COMMAND`, and recognized rclone key and password settings.
For Vault, the rules cover `~/.vault-token`, its temporary file, and the files
selected by `VAULT_CLIENT_CERT` and `VAULT_CLIENT_KEY`. For Kerberos, they
cover file caches, directory collections and keytabs selected by `KRB5CCNAME`,
`KRB5_KTNAME` and `KRB5_CLIENT_KTNAME`. Git delegates drop those selectors and
personal access token variables such as `AZURE_DEVOPS_EXT_PAT`.
Additional protected locations include Git Credential Manager’s plaintext
store and token caches, SOPS age identities, AWS CLI role, login and SSO
caches, and Azure CLI token files. Package-manager rules cover credential
files in the standard and selected Cargo, Gradle, Maven, Bundler, RubyGems,
NuGet, Helm, Docker and Podman directories. The host transport retains access
to these files.
For `GIT_CONFIG`, patching inspects the selected file and its includes for
inline authentication and credential sources. A file containing inline
authentication prevents managed Git filters and hooks from running. Git LFS
can use ordinary selected settings, including `lfs.storage`.
The native sandbox applies these rules when it launches a command. Keep these
credential files stable until active patch commands finish. For a Windows
credential file that does not yet exist, use a path the native sandbox can
represent with ordinary drive or UNC syntax.
For unlisted credential files, the caller's filesystem permissions determine
what the patch model, filters and hooks can read. Helpers such as shell
commands and OS credential managers can use additional stores. An operator
Git configuration file can also
select a `core.askPass` program to supply credentials to the HTTPS transport.
A nonregular credential source such as a named pipe is handled the same way.
When an operator configuration names one of these sources, a patch stops
before running a publication hook that could call it. Configured filters can
stay installed. If a file's attributes select one, Git reports the incompatible
credential source before processing the file. An empty helper reset controls
Git's lookup order. A filter can still read and invoke an earlier helper named
in the same configuration. For patching with those delegates, select a
configuration that omits the opaque helper. When the CLI manages the patch
sandbox for automatic publication, a configured clean or process filter selected
for a file must succeed during snapshot staging. If the filter fails, the CLI
keeps the local edits for review. In this mode, host Git reuses the captured
blobs during publication. The delegated commit hooks retain their existing
filter configuration and permissions.

An external Git administration directory must belong to a registered worktree or
be selected with `GIT_DIR` or `GIT_COMMON_DIR`. If an explicitly selected Git
directory points to a separate external common directory, select that common
directory too unless the worktree is registered.
For Git LFS storage outside the checkout, select the cache in your user or
system Git configuration, pass it through Git's command environment, or grant
the snapshot workspace write access to the cache.

In a sparse checkout, Git can remove a materialized out-of-cone file when it
reapplies the sparse rules. If the patch sees the file disappear after an index
rewrite and cannot determine whether you intended to delete it, it stops before
publishing. For an intended deletion, stage it with
`git rm --cached --sparse -- <path>` and retry. To keep the file, restore it
before retrying.

Patching first checks that its sandbox can start. Failure reports
`SANDBOX_UNAVAILABLE`; no file changes from the task reports `NO_PATCH_APPLIED`.
Results list `applied`, `filesChanged`, and `files`, excluding preexisting edits.
File changes alone do not prove a fix. Saved findings require a verified result.
For supplied issues, output controls such as `--token-count`, `--full-output`
and `--filter-output` apply to a single result with the model text in `report`.
Errors from interrupted patches or unfinished preparation retain completed
finding results and known file lists. When the final inspection is incomplete,
they omit `applied` and `filesChanged` and
explain that limitation in the error message; local edits remain in place.

For a controlled container providing its own isolation:

```bash
codex-security patch "Security issue" --external-sandbox --json
```

This explicit option disables Codex filesystem/network enforcement for the patch
task. The container must provide it. There is no automatic fallback; optional
patch-risk assessment still uses its read-only sandbox.

`scan --patch` runs after a complete scan without a cost limit. A cost-limited
scan saves the findings and skips the interactive patch offer. Use
`codex-security patch --scan SCAN_ID` to patch separately.
`--patch-severity` defaults to `low`;
`high` selects high and critical findings. Interactive users can select findings
and add instructions. Headless runs use the severity threshold. The interactive finding browser lists critical, high,
medium, then low findings, preserving scan order within each severity.
Press Space to toggle a finding, `n` to select none, or `i` to edit instructions.
While editing, Enter saves and Esc discards the edit. Ctrl+C skips patching,
including while editing. `--create-pr` starts the draft pull or merge request
checkbox checked. Press `r` to toggle it. Enter in the browser applies the
current selection and checkbox state. Selecting none skips patching.
Patch results are `verified`, `no_change`, `blocked`, or
`failed`. Verified/already-fixed findings no longer fail the severity threshold.

### Choose a patch model

Patching focuses on fixing a known vulnerability while preserving valid
behavior. With the built-in OpenAI provider, the CLI prefers `gpt-6.2-astra`
for `patch` and the patch step of `scan --patch` when you haven't chosen a
model. Discovery and validation keep their usual settings.

Codex must list Astra for your login or API project with support for the
selected reasoning effort and Cyber access program. If the CLI can't confirm
compatibility, it keeps the usual model (`gpt-5.6-sol` by default). The CLI
prints the model, effort and reason for its automatic choice on stderr.
It uses that choice for all findings in the batch and for `--assess-patch-risk`.
Cost and latency may differ from the scan.

`scan --patch` keeps the scan's [Cyber access program](#select-a-cyber-access-program).
For example, if bundled Codex automatically selects Daybreak Blue for the
scan and Astra is available only with Standard, the patch keeps the scan
model on Blue. If `--codex daybreak=true` leaves the program up to Codex
and the scan doesn't report which program it used, the patch also keeps
the scan model. Use `--cyber-access-program daybreak_blue` or
`--cyber-access-program daybreak_red` on the scan to choose a program
explicitly and allow a compatible patch model. Choosing a model doesn't
grant Daybreak access.
For API keys, check the [required approval and request program](https://developers.openai.com/api/docs/guides/daybreak#choose-the-model-and-access-program)
for the model and the project that owns the key. Access checks still apply.
The CLI won't switch programs or try another model if a request is refused.

An explicit model set with `--model` or `--codex` takes precedence. For
`scan --patch`, a model set in the scan's project file or selected profile
also applies to both steps, even when it matches the scan default. Setting
`--effort` alone leaves automatic model selection enabled.

```bash
# Let the CLI choose a model for each step.
codex-security scan . --patch

# Pin the same model for both steps.
codex-security scan . --patch --model gpt-5.6-sol

# Ask Codex to use Daybreak when patching saved findings.
codex-security patch --scan SCAN_ID --codex daybreak=true
```

To pin different models, run the commands separately. Replace `SCAN_ID` with
the completed scan's ID. `patch --scan` reads saved findings and uses its
own authentication and Daybreak settings.

```bash
codex-security scan . --model gpt-5.6-sol
codex-security patch --scan SCAN_ID --model gpt-6.2-astra
```

This preference applies only to local CLI patching. Custom providers, the
[SDK](sdk.md#generate-and-verify-a-patch), and the plugin inside Codex keep
their existing model settings.

### Create or resume a draft pull request

For a Git installation with private libraries, use absolute directories in
`LD_LIBRARY_PATH` or the macOS library and framework search paths. Keep the
libraries and their dependencies outside the patch's writable roots. Install
them under a separate account and disable group and public write access.
The CLI omits a directory if its tree contains a path into a writable root
or a regular file the current account can modify, including through a
permission change. A file with one hard link today may have had a writable
alias during an earlier patch. Fresh patches and `patch --resume-pr` use
the same checks since each starts with a new view of the installation.
When the CLI runs as root, it treats all regular files as mutable.
It filters out relative entries and ELF loader tokens such as `$ORIGIN`, and
clears other `LD_*` and `DYLD_*` overrides when launching repository commands.
With an external sandbox or unknown write permissions, the CLI clears the
search paths as well.

For a custom SSH command, use your user Git configuration or `GIT_SSH_COMMAND`.
Publication checks the source of `core.sshCommand` and binds its executable
before Git probes a host or examines remote branches. Keep SSH, askpass and
proxy launchers, identity files and explicit configuration files outside
directories the patch can write. Use absolute paths for explicit file operands.
Keep each symlink in those paths outside the checkout.
Identity files and configuration files selected by `-i` or `-F` must already
exist. OpenSSH can create a new `UserKnownHostsFile` during a connection when
its parent directory exists outside the patch's writable roots. SSH and its
configuration probes run from the filesystem volume root, with checkout
directories excluded from their command search path. For a command that needs
shell expansion, use an operator-owned wrapper on a trusted PATH.

If a launcher symlink crosses a directory the patch can write, Git uses the
approved executable target. A virtualenv interpreter needs a protected launcher
path to retain its environment. Publication rechecks the selected transport
files before dispatch. If they change, inspect them before retrying.
`--resume-pr` selects the current operator settings for that invocation.
With `--external-sandbox`, the operator supplies the filesystem isolation.

On Unix, transport scripts can name an absolute interpreter without
arguments in the shebang (for example, `#!/bin/sh`). Publication checks
each interpreter in the chain. For the selected SSH command or credential
helper, a first line like `#!/usr/bin/env python3` also works. Publication
resolves the single program name and runs that interpreter directly. Use a
direct path for nested interpreters and avoid `env -S` or additional operands.

Publication binds the OpenSSH configuration selected by `-F`. With the default
search it checks the account's `.ssh/config` and system files under `/etc/ssh`,
standard installation prefixes or `%ProgramData%\ssh` on Windows. On Unix it
follows static `Include` paths, including `~/` paths, double-quoted names
containing spaces and `*` globs in the filename. Relative includes start in
`~/.ssh` for user configurations and the system configuration directory for
system configurations. For dynamic expansions, complex globs, Windows includes
or custom installation paths, select a self-contained configuration outside
patch-writable directories with `-F /absolute/path`.

SSH can run `Match exec` during hostname lookup and `ProxyCommand`,
`KnownHostsCommand`, or `LocalCommand` during the connection. Publication
checks these commands in every host block of the selected configuration and
its includes, along with the `SHELL` used to execute them. Use
literal executable and script paths outside the patch's writable directories,
or executable names on the protected search path. On Windows use drive-qualified
paths with forward slashes. Select an existing script file for an interpreter.
Keep `..` components out of executable and script paths.
Routing arguments after the script can use `%h`, `%n`, `%p`, and `%r`.
Publication also supports netcat and stock systemd and SSSD proxy templates.
Put nested SSH, option-based dispatch and shell expressions in a trusted
external wrapper. Select key-provider libraries and `XAuthLocation` by
absolute external path. Publication also checks `SSH_SK_PROVIDER`,
`SSH_SK_HELPER` and `SSH_PKCS11_HELPER`.

For a `git://` origin using `core.gitProxy` or `GIT_PROXY_COMMAND`,
publication also rechecks the selected executable before starting Git.
Proxy and HTTPS askpass programs run from the root of their executable’s
volume. Use absolute paths for any files they need. Publication creates
temporary launchers outside patch-writable directories and removes them
after Git exits.
A pre-push hook can run before Git launches another process for packing
or authentication, or between connections to multiple push URLs. Publication
checks hard links on the host commands it launches directly and on the
executables and input files Git can use after a hook.
It accepts links confined to the protected installation directories, including
Git's `libexec/git-core` and `bin`. On Unix it also accepts files owned by
another account when their permissions prevent modification. If a launcher
has an alias in a writable checkout, select a separate external executable.
Use HTTPS or SSH for authenticated remotes. Automatic publication rejects plain
HTTP fetch and push URLs before contacting the hosting service.

For HTTPS, publication checks `GIT_ASKPASS`, the operator's `core.askPass`, and
`SSH_ASKPASS` in order. The first defined value selects the helper. An empty
value disables askpass. If the patch branch activates a new helper, inspect
the configuration and run `codex-security patch --resume-pr BRANCH` to publish
the saved commit. For SSH, publication binds the SSH client's own
`SSH_ASKPASS` executable outside patch-writable directories.

`--create-pr` commits generated patch files and opens a draft GitHub PR with `gh`
or a GitLab merge request with `glab`. Authenticate the appropriate CLI first.
For hosting discovery, a relative `GIT_CONFIG` selects a file from the original
caller directory. Publication checks that selection again after patching. Git
stores the verified commit and branch settings in the repository configuration.
For GitHub, `GH_REPO` selects the base repository. Otherwise, publication uses
the repository selected by `gh`. For an enterprise endpoint on a custom HTTPS
port, use the account configured for that endpoint or select the base explicitly
with `GH_REPO=HOST:PORT/OWNER/REPO`. The `origin` push destination identifies
the repository that supplies the head branch.

Publication checks the hosting client's configuration before its first
request. Keep the configuration files and any GitHub CLI `http_unix_socket`
outside the checkout and other directories the patch can write to. Use
`GH_CONFIG_DIR` or `GLAB_CONFIG_DIR` to select an external directory.
If a change of working directory could redirect GitLab configuration lookup,
publication uses `glab config path` to pin the directory before patching.
The socket path must reach the same socket from every publication directory.
For socket paths with line breaks, use a double-quoted YAML value on one line
with escapes such as `\n`.
On Unix, keep these paths and their symlinks outside `/proc` and `/dev/fd`.

The `origin` push URL selects GitLab.com, including SSH and subgroup projects.
For self-hosted GitLab, set `GITLAB_HOST` to that host and authenticate with
`glab auth login --hostname HOST`. `GITLAB_URI` and `GL_HOST` are fallback aliases.
For GitLab, the first network `origin` push URL selects the source project. A
network `origin` fetch URL on the same host selects the target project.
SSH and `git+ssh` transport ports are ignored in that comparison, matching `glab`
project selectors; ports on other URL schemes remain significant. Git still uses
the original URLs and SSH configuration. If the fetch URL is a local path, a
`file://` URL, or uses another host or retained port, the target is the push
project too. On resume, an existing merge request for the patch branch is reused
only when its source project is the selected push project and its head matches
the saved patch commit. A request from another project with the same branch name
is not reused.

GitLab descriptions display the report in a blockquote so report text cannot
execute quick actions. The report contents, including code, HTML, and math,
retain their original text.

```bash
GITLAB_HOST=gitlab.example.com codex-security patch --scan SCAN_ID --create-pr
```

Both providers return `pullRequest: { branch, url }`. Publishing a supplied issue
requires a clean working tree and index. If the selected files change during
risk assessment, publication stops and preserves the edits for review.

Saved-finding publication uses the changes verified for each patch turn. An
exact move includes the source deletion when its file mode and Git object
uniquely match the reported destination in that turn. For an edited move,
report both the source and destination to publish the deletion. If Git cannot
update staging after the commit, the CLI reports the error and preserves the
existing staging. Saved-scan publication also refuses patched files that had
staged, unstaged, or untracked changes before patching; local edits and generated
patches remain available for review. Existing patch branches and pull requests
are checked before patching, including closed or merged requests. Review and
publish further patches from the same scan separately.

Automatic publication also compares changed files with in-memory digests of
nonempty, ignored regular files enumerated by Git before patching. An exact
content match is refused, including a move or copy into a new publishable path;
the edits remain available for manual review and publication. This can also
refuse independently generated content identical to an ignored template or build
output. Empty files and external link targets are not fingerprinted. Files that
disappear during preflight (`ENOENT`) are skipped. Other read errors for eligible
ignored files stop the command before patching and report the original error.
File permissions are left unchanged. This adds reads proportional to the ignored
data and does not detect arbitrary transformed or partial copies. Existing tracked
edits are protected by path overlap and Git's rename/copy recognition.

Publication preflight also reads materialized files in its checkout snapshot
and tracked files in initialized submodules. Git can report a clean file after
an attribute or clean filter discards local bytes. The CLI checks for exact
copies of content that differs from the indexed blob and its built-in checkout
representation. This adds reads proportional to the materialized data in
the snapshot and submodules. Copies of externally smudged content can require
manual review.

Choose `origin` URLs and applicable URL rewrites in Git administration
or through operator configuration outside the checkout. The CLI checks
where these settings and their includes came from before preflight and
again on the publication branch, including when resuming a saved commit.
When `origin` pushes to multiple distinct URLs, select each effective
`remote.origin.pushurl` explicitly in the system, user, or command scope.
A conditional include in your user Git configuration can select mirrors
for a single checkout. The CLI checks the effective destinations after
URL rewriting during preflight and before pushing, including on resume.
All configured push destinations are checked for existing branch namespace
collisions before patching. Separate remote servers cannot be updated atomically:
a remote can change or fail after that check, leaving an earlier push complete.

Automatic publication pushes the parent repository only. By default it checks
that changed submodule commits are available and also checks remote-tracking
refs in the retained metadata of deinitialized submodules. An explicit setting
that disables recursion skips these checks. On-demand recursion and
`submodule.recurse=true` use check-only mode. Child-only push mode stops
publication. Publish missing child commits separately, then resume the saved
parent from a configuration that allows a parent push.

When a Git hook edits the generated commit message, the CLI keeps the accepted
commit on its local branch and prints its identifier. Inspect the message
before running the printed `patch --resume-pr BRANCH` command to publish that
commit. A hook can still veto a commit.

If publication fails after saving its commit, run the printed
`patch --resume-pr BRANCH` command in the same repository. It reuses the saved
commit without rerunning Codex, but refuses changed branches or an existing
request pointing to a different commit. Retain the GitLab host setting on resume.

### Patch Linear issues

Repeat `--linear-issue ISSUE` (ID or URL), or select `--linear-project "PROJECT"`
with optional native JSON `--linear-filter`. Completed/canceled issues are
excluded unless the filter sets `state`.

Use `CODEX_SECURITY_LINEAR_API_KEY` or `LINEAR_API_KEY` for an API key, or
`LINEAR_ACCESS_TOKEN` for OAuth. Prefer environment variables over
`--linear-api-key`. Intake is read-only, includes comments, and keeps Linear
credentials out of the patch subprocess. URLs must match the selected workspace.

## Verify fixes

`verify-fix` checks fixes in a read-only sandbox. It accepts descriptions, saved
finding IDs, `--scan`, and the Linear issue/project selectors above. Explicitly
filter for completed Linear issues to check a finished backlog.

The CLI selects findings from the workbench and loads their evidence from the
saved scan artifacts. It measures the verification request with that evidence
included. Large selections use multiple requests without splitting or further
truncating any selected finding. The CLI prints verdicts in selection order
after every request returns valid results. For these selections the CLI omits
per-event progress and update notices so stderr cannot delay the verdicts.

If a finding would exceed the input limit, `validate`, `patch`, and `verify-fix`
put the complete finding data in a temporary file for Codex to search alongside
the checkout. A single input file keeps its original text and line breaks.
The file remains available until the task finishes and is then removed. The
SDK's local `validate()` and `patch()` methods use the same fallback.

`--verification-mode static` selects source-only assessment, as described above
for `patch`. Omit it or use `--verification-mode standard` for the default checks.

Results include evidence and `fixed`, `still_vulnerable`, or `inconclusive` status.
Without output options, each finding prints a verdict and its evidence.
Explicit output formats, field selection and token controls operate on the
structured result containing `repository`, optional `scanId`, and `results`.
Exit codes are `0` when all findings are
fixed, `1` when any remain vulnerable, and `2` for inconclusive/failed checks.
With `--json` or `--format jsonl`, authentication and execution failures return
`status: "failed"`, `code: "VERIFICATION_FAILED"`, and `message`. With
`--full-output`, these failures use an `ok: false` error envelope. If a saved
selection exceeds one request, the CLI sends the failure message only to the
structured output. With `--token-count`, `--token-limit`, or `--token-offset`,
stderr also carries the diagnostic so it remains available alongside a count
or a partial result. Other formats report failures on stderr. Interruptions
retain exit codes `130` and `143` without a result.

## Command discovery and integrations

Start with `codex-security --help` for the task groups and shared output and agent options. Each command’s help shows its inputs and supported output formats. Use `import --help` to choose between a live collector, a saved scanner report, and a Codex Security CSV or JSON export.

Use `--llms` for the command manifest, `--llms-full` for argument details, and `scan --schema --format json` for the scan schema. The manifests and shell completion include `scan import` alongside the ordinary `scan [repository]` command. Generate completions with `completions bash|fish|nushell|zsh`. Add `--json` to return the generated script as a JSON string. The same option returns the menu text when an omitted command or subcommand displays help. With `--full-output`, the text is in `data`. Scan output supports
`--format toon|json|yaml|jsonl` and `--full-output`. The existing `--format`,
`--filter-output`, `--token-limit`, and `--token-offset` options accept either
`--option value` or `--option=value`.

`--token-limit` and `--token-offset` take nonnegative integers and select a
text view of the formatted result. Truncated JSON and JSONL views are returned
as a JSON string containing the excerpt and its token range. With
`--full-output`, the excerpt is in `data` and `meta.nextOffset` identifies
the next page when more tokens are available. `--token-count` returns the
estimated size instead. A failed full-output JSON or JSONL response always
retains its error code and message. If the failure carries result data,
`--token-count` reports its size in `meta.tokenCount`.
For invalid `scan` arguments, stderr still explains the error in full even
when you request only a token count or a short excerpt.

`skills add` syncs generated CLI command guidance; it does not install the full
Codex Security plugin. `mcp add` registers the CLI as an MCP server, exposing
only read-only `info` because the transport cannot cancel scans. For the plugin's
scan, triage, patch, and verification workflows, see the
[agent workflow guide](https://github.com/openai/codex-security/blob/main/docs/agent-workflows.md).

Both installers default to `--scope user`. Use `--scope project` for the current
directory. Existing scripts can continue using `--no-global` for project scope.
Inspect either command with `--help`, `--schema`, or `--version` before installing.

`skills add --depth 0` creates a single skill. The default depth of 1 groups
guidance by top-level command. To check the installed files, use the same
depth with `skills list`, for example `skills list --depth 0 --json`. Each
entry includes its canonical `SKILL.md` locations in the current project and
user profile.

Incur 0.11 tracks generated skills separately for each project. If you installed
project skills with an earlier version, sync once at the original depth before
changing it. For example, run `codex-security skills add --scope project --depth 1`
before switching from the default to `--depth 0`. This lets the installer remove
the old per-command skills when it creates the combined skill.

`mcp add` registers detected compatible clients. If it finds none in the
selected scope, choose a client with `--agent NAME` (repeatable), or register
every compatible client with `--all`. For example, `mcp add --scope project
--agent cursor` writes Cursor's project configuration. In user scope, Codex
detection and registration use `CODEX_HOME` when set. Amp supports user
registration only.

By default, `mcp add` stores absolute paths to the current runtime and CLI
with the argument `--mcp`. Clients use that installation regardless of their
working directory. Use a persistent installation for long-lived registrations.
A temporary installation such as an `npx` cache may be removed.

To update an earlier registration, run `mcp add` again with the same scope and
client selection. Repeat this if the runtime or CLI moves. Review any custom
settings on that server entry before replacing it. For Codex, an unchanged
launcher leaves the file untouched. A new launcher keeps enablement, tool
preferences, and timeouts. Reapply any environment or HTTP settings the new
launcher needs. Writing the updated TOML can remove comments and reformat
the file. Project configurations with absolute paths are specific to the
machine where you created them.

To register a different executable, use its name or path with `--exec` and repeat
`--arg=VALUE` for each argument. Each value is stored literally, including
spaces, empty arguments, and leading dashes. To run an npm package, select
`--package NAME`. The existing `--command` accepts a command line or HTTP(S)
URL. HTTP and HTTPS schemes accept any ASCII letter case.
Quotes group command-line words, and backslashes are literal. A bare
executable name is stored directly. Use `--exec` for a path with
spaces, including when the executable will be installed on another machine.

```bash
codex-security mcp add --agent cursor --exec "/opt/My Tools/server" --arg=--mcp
codex-security mcp add --agent cursor --package @openai/codex-security --arg=--mcp
```

`mcp doctor` checks the current CLI's server startup and tool catalog. To
verify a registered launcher, connect from the client where it was registered.

For local findings storage, deduplication, and custom endpoints, see the
[findings guide](findings-service.md).

### Shell completions

The generated scripts register both `codex-security` and `cs`. Choose your shell
and open a new session after saving the setup.

**Bash.** Add this to `~/.bashrc` with Bash 4.4 or later:

```bash
source <(codex-security completions bash)
```

**Zsh.** In `~/.zshrc`, load the generated script after your completion system
calls `compinit`. If you initialize completions yourself, use:

```zsh
autoload -Uz compinit
compinit
source <(codex-security completions zsh)
```

**Fish.** Add this line to `~/.config/fish/config.fish`:

```fish
codex-security completions fish | source
```

**Nushell.** Save the generated closures alongside `config.nu`:

```nu
codex-security completions nushell | save --force ($nu.default-config-dir | path join codex-security-completions.nu)
```

In `config.nu`, source the file and dispatch the two names to their completers:

```nu
source codex-security-completions.nu
let previous_completer = $env.config.completions.external.completer?
$env.config.completions.external.enable = true
$env.config.completions.external.completer = {|place|
  let spans = $place.command? | default $place
  match $spans.0 {
    "codex-security" => { do $_incur_complete_codex_security $spans }
    "cs" => { do $_incur_complete_cs $spans }
    _ => { if $previous_completer != null { do $previous_completer $place } }
  }
}
```

### Hosted Standard scan

`cs scan --host` runs one scan over JSON-RPC with a host executor. Use `cs scan --diff origin/main --host` to review committed changes up to the host's frozen `revision`. Neither command performs local inference. See [the hosted scan protocol](hosted-scans.md) for requirements.

## Containerized bulk scans

Create `repositories.csv` as described under [Bulk scans](#bulk-scans), then run
from the repository root with the published image:

```bash
mkdir -p results state
chmod 700 state
export CODEX_SECURITY_USER="$(id -u):$(id -g)"
export CODEX_SECURITY_IMAGE=ghcr.io/openai/codex-security:latest
docker compose pull codex-security
docker compose run --rm codex-security login --device-auth
docker compose run --rm codex-security
```

Use device login only if your workspace permits it. For unattended scans, set
`OPENAI_API_KEY` or `CODEX_API_KEY`. Results go to `results/`; login stays in
`state/`. Private GitHub checkouts use `GH_TOKEN` or `GITHUB_TOKEN`; Enterprise
uses `CODEX_SECURITY_GIT_HOST`. The container requires CSV input.

Compose accepts `CODEX_SECURITY_IMAGE`, `CODEX_SECURITY_USER`,
`CODEX_SECURITY_SECCOMP`, `CODEX_SECURITY_CSV`, `CODEX_SECURITY_RESULTS`, and
`CODEX_SECURITY_STATE` for its image, user, seccomp policy, and mounts.

Codex requires Bubblewrap for filesystem-restricted Linux execution. On Ubuntu
hosts that restrict unprivileged user namespaces, an administrator must install
the AppArmor profile and use the Compose override:

```bash
sudo install -m 0644 docker/codex-security.apparmor /etc/apparmor.d/codex-security-container
sudo apparmor_parser -r -W /etc/apparmor.d/codex-security-container
docker compose -f compose.yaml -f compose.apparmor.yaml run --rm codex-security
```

The override enables nested namespaces while keeping the nonroot user, dropped
capabilities, no-new-privileges, and seccomp policy. Hosts that permit nested user
namespaces do not need it. The legacy Landlock fallback is unsupported.
See the [Docker guide](https://github.com/openai/codex-security/blob/main/docker/README.md)
for deployment and source-build instructions.

## Experimental container migration

Run `codex-security optimize-container --experimental --skill` to print a workflow for Codex to prepare a Dockerfile, tests and comparison plan. The CLI validates built images. It does not edit your application, deploy to production or scan for vulnerabilities.

To try the synthetic orders example on a disposable Linux Docker daemon, run `codex-security optimize-container --experimental --demo`. Docker may download the pinned base image. To compare trusted images, run `codex-security optimize-container --experimental --plan plan.json`. Both commands use your active Docker context and return a JSON report on stdout. Review the context, images, probes and plan before running. The opt-in is per invocation and provides no access control.

The service and dev shell must run with matching non-root numeric user and primary group IDs.

Docker must be installed outside the current checkout and plan directory. Both actions use the CLI’s trusted executable resolver and filter repository-controlled PATH entries before starting Docker.
