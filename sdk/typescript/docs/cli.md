# CLI and workflows

The global installation includes `codex-security` and its short alias `cs`.
Both accept the same arguments and options. If `cs` runs another program, use
`codex-security`. To skip the global install or if npm reports an `EEXIST`
conflict, use `npx @openai/codex-security` in place of either command for
login and scanning. See the [installation guide](../README.md#install).

For releases published under both names, you can also use the
[Daybreak CLI](#daybreak-cli).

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

Commands that select a single scan reject different `--scan` values in the
same invocation. Conflicting values for `--dry-run`, `--mock`, `--create-pr`,
or `--external-sandbox` also stop the command before work starts. Options
documented as lists still accept multiple values.

## Find a workflow

- [Sign in or configure a provider](#authentication) or
  [check how scans select Daybreak](#select-a-cyber-access-program).
- [Scan a repository or selected paths](#scan-options-and-output),
  [set an investigation time budget](#set-investigation-time),
  [configure a Deep Scan](#configure-deep-scans), or
  [save project settings](#project-files).
- [Scan for vulnerable dependencies](dependency-scans.md).
- [Export dependency alerts](#export-dependency-alerts) as SARIF.
- [Review one system across repositories](#review-one-system-across-repositories)
  or [run independent bulk scans](#bulk-scans).
- [Choose an import command](#import-vendor-findings-locally) to save a scan,
  collect upstream alerts, or store vendor evidence locally or in Cloud.
- [Export selected HackerOne reports](#export-selected-hackerone-reports) to a private JSON file.
- [Inspect saved scans and rerun them](#scan-history-and-reruns),
  [classify severity](#classify-finding-severity), or
  [suggest owners](#suggest-finding-owners).
- [Validate findings, CVEs and packages](validation.md),
  [patch a finding](#patch-existing-findings) or
  [verify an existing fix](#verify-fixes).
- [Publish to Cloud](#publish-findings-to-cloud) or
  [Linear](#publish-completed-scans-to-linear), or [export results](#exports-and-ci).
- [Scan with leads](lead-scans.md) (advanced).
- [Draft a security policy](#generate-a-security-policy) or
  [export a saved threat model](#export-a-threat-model).
- [Choose which checked-in credentials to report](#checked-in-credentials).
- [Optimize a container image](#optimize-a-container-image) and test a replacement with Docker.
- [Use a hosted executor](#hosted-standard-scan) or
  [run bulk scans in containers](#containerized-bulk-scans).

## Daybreak CLI

If your release also ships as `@openai/daybreak`, you can install it alongside
`@openai/codex-security` without changing existing scripts.

```sh
npm install --global @openai/daybreak
daybreak --version
daybreak scans show
```

Use `daybreak` in place of `codex-security` or `cs` in these examples. For
one-off use, run `npx @openai/daybreak`. Each CLI updates its own package.
Both use the same configuration, credentials and saved scans when run
with the same state directory. Keep `codex-security.yaml` and existing
`CODEX_SECURITY_*` variables. Installing Daybreak does not enable a cyber
access program.

Only `@openai/codex-security` provides `cs` and `codex-security`. Keep that
installation while scripts, shell completions or generated skills use it.
MCP registrations and pre-commit hooks can store absolute paths to the
previous installation. Review them before uninstalling. See
[local pre-commit checks](#local-pre-commit-checks) and the `mcp add` guidance below.

## Updating the CLI

Run `cs update` to update an npm global installation managed by the running
Node distribution. It uses Node’s bundled npm, the public npm registry, and
disabled lifecycle scripts. If you use a custom registry or proxy, run your
package manager’s update command directly.

The legacy `cs --update` spelling also works. Invoke the updater or the stdio
server (`cs --mcp`) on its own.

For a project dependency, `cs update` prints the package-manager command to run
in the declaring project. For other global installations, `cs update` prints
the corresponding package-manager command and installation location. With npx,
run `npx @openai/codex-security@latest` next time. For a standalone installation,
download the CLI archive from the newest `npm-vX.Y.Z` entry in
[GitHub Releases](https://github.com/openai/codex-security/releases).
The **Latest** badge points to the GitHub Action.

On Windows, if `cs update` shows an npm prefix like `"C:\\Tools\\npm"` that
differs from `npm prefix -g`, target that directory in PowerShell with
`npm install -g --prefix 'C:\Tools\npm' @openai/codex-security@latest`.

Interactive update notices use the same installation detection. Set
`CODEX_SECURITY_NO_UPDATE_NOTICE=1` to disable these notices. The CLI also
honors `npm_config_update_notifier=false` regardless of the variable name’s
case. If several spellings are set, any `false` disables notices. You can
still run an explicit update.

Update notices use `CODEX_SECURITY_NPM_REGISTRY` first, then
`npm_config_registry`, then `NPM_CONFIG_REGISTRY`, then the last mixed-case
spelling of the npm setting. The default is the public npm registry.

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

By default, the `openrouter` and `fireworks` presets use their provider API
key even with `--auth chatgpt`. Requests use the account associated with
that key. To change the endpoint or credentials, use a native Codex profile
or `--codex`. If you configure a credential helper, the scan and its inline
patches use that helper without adding the preset's default `env_key`.
When the CLI selects either preset, project files cannot set its endpoint,
headers, query parameters, or authentication.
To use your ChatGPT sign-in, select the OpenAI provider instead.

For custom native providers, `auto` and `api-key` use the variable named by
`model_providers.<id>.env_key`, including in file profiles. With `auto`,
`scan --dry-run --json` can list an unset variable in `authentication.source`.
Add `--auth api-key` to require a nonblank value. Only the provider can verify the key.
Use `--auth chatgpt` only with providers that support account authentication.

If a custom provider sets `requires_openai_auth = false` and declares neither
an `env_key` nor an authentication command, `auto` uses the native provider
configuration. Model requests need no OpenAI key or saved sign-in. Codex
can still use the saved workspace login and its endpoint for workspace policy.
The SDK reports this as `authentication.method = "host"`.

In host mode, `env_http_headers` can use `CODEX_API_KEY` or
`OPENAI_API_KEY`. Scans and validation pass those values to native Codex
under per-launch variable names so they cannot select workspace authentication.

Scans and Deep Scan workers use the selected provider’s `env_key` and
`env_http_headers` values. Tool shells clear the declared variables for all
configured providers, including per-launch aliases, even with
`shell_environment_policy.inherit = "all"`. Reserve those variable names
for authentication. The saved recipe keeps the mappings private. Set the
original variables again to use their current values when resuming.

On Windows, use one spelling per provider variable in the SDK environment.
If the environment contains both `GATEWAY_KEY` and `gateway_key`, a custom
provider that declares `env_key = "gateway_key"` uses the lowercase entry,
even when it is blank. The same rule applies to `env_http_headers`.

Local scans, validation, deduplication reviews, patching, patch risk assessments
and fix verification block sandboxed shell access to `.codex-security-launches`
in the OS account's home directory. The directory
must be writable and private. It holds Deep worker snapshots, validation
homes, and the contents of profiles with literal credentials or other private
settings. Native Codex looks up profiles by name, so the SDK links these files
into the managed Codex home. Validation, patching, patch risk assessment, and
fix verification default to the elevated Windows sandbox. An explicitly
selected backend must support read restrictions.

On Windows, the bundled CLI can run scans and provider validation concurrently
in elevated sandboxes. Each client keeps its own credentials and session
history. Local tool executors use `.codex-security-windows-sandbox` in the OS
account's home directory for native setup. Keep that directory private and
writable. The SDK temporarily installs `environments.toml` in its managed
homes to start the executors over standard input and output. It preserves
existing custom environments.

Moving a Windows file into a protected directory can preserve its old
permissions. The SDK registers login files, configuration files, provider
profiles and saved replay settings individually so the elevated sandbox can
deny reads when tools start. This requires permission to create file symlinks
even for profiles that only reference environment variables. If the SDK
cannot create a required link, it stops the launch. Enable Developer Mode or
ask your administrator for the symlink permission.

Windows sandbox accounts are shared across installations. If another Codex
home resets their passwords during a scan, the SDK lets one executor repair
the login before its peers try to start. This coordinates shell startup and
sandboxed filesystem requests. The shells can run concurrently, and the SDK
does not replay commands or provider requests.

If another installation resets the password again during recovery, Windows
can reject the new login with `CreateProcessWithLogonW failed: 1326`. The SDK
can retry the initial login check, a shell launch rejected before the command
started, or a read-only filesystem request up to twice. It uses noninteractive
Windows PowerShell to check for sandbox setup activity. It waits for six
seconds without activity before the first retry and eight before the second.
Each wait times out after 15 seconds.

If setup keeps running or PowerShell cannot check it, the SDK returns the
login error. Let other setup processes finish before retrying. Error 1909
means the sandbox account is locked. Wait for the Windows lockout period to
expire before retrying.

Temporary files are removed when validation exits or the SDK client closes.
An abrupt exit can leave files behind. Saved private replay settings persist
for resume. When removing a saved profile, remove both its link and the
matching `codex_security_<id>.config.json` in `.codex-security-launches`.
Deleting only the state directory leaves the private copy behind.

Each run protects its own credential files, including the targets of
`auth.json` and `config.toml` symlinks resolved at launch in the original
and managed Codex homes. Linked credential paths must be valid UTF-8.
On Unix, deduplication reviewers can read the checkout, the Codex executable
and the sandbox’s minimal system paths. Tools installed elsewhere may be
unavailable during review. Scan shells and Windows’ elevated sandbox have
broader filesystem read access. Windows reviewers also deny reads of
`auth.json`, `config.toml`, `*.config.toml` and `*.config.json` under the
shared temporary directory. Windows resolves these patterns when a sandboxed
command starts. Use separate OS accounts or containers to
isolate unrelated persistent credentials outside the protected directories.

Automatic component planning and finding comparison follow the same provider
selection. With `auto`, they use the selected provider's `env_key` or its native
authentication settings, including `env_http_headers` mappings.

Git clean filters run without known model keys such as `OPENAI_API_KEY` and
`MINIMAX_API_KEY` during diff checks and patch staging. Custom environment
variables can still reach these filters.

Stored OpenAI credentials live in
`$CODEX_SECURITY_STATE_DIR/codex-home`, or
`$CODEX_HOME/state/plugins/codex-security/codex-home`. Keep the state and
output directories outside the target and every enclosing Git worktree,
including when scanning a nested repository. This private home also serves
providers with `requires_openai_auth = true`.

For a renewable ChatGPT login, Codex Security links the private `auth.json`
to the original so both clients can save renewals. A scan or status check
can also replace an exact copy or hard link with a symbolic link. Scans deny
shell access to both the private home and the resolved login file. An explicit
keyring setting takes precedence.

Codex Security restores its last private copy if the original disappears,
becomes read-only or no longer matches the same user and workspace. Sign in
again if the saved token is spent or revoked. To start a separate session,
run `codex-security login`. Both login and logout leave Codex signed in
when the clients share a login.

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

If Codex cannot update the login file or symbolic links are unavailable
(for example, on Windows without Developer Mode), run `codex-security login`
before your first scan or status check. Otherwise the clients copy a single-use
refresh token. Renewal by either client can leave the other unable to renew,
even when it still appears signed in.

If Codex Security reports that the refresh token was already used, run
`codex-security logout`, then `codex-security login`. If your Codex CLI or app
reports that error, sign out and sign back in there.

In automation, `codex-security login status --json` reports `authenticated` and the effective authentication `method` on stdout. When an API key takes precedence, stdout and stderr both name the variable that configures it. This offline check also labels the separate stored sign-in diagnostic and keeps the exit status of the human-readable status check.

`login status` checks the default credentials in the current CLI environment. To inspect the authentication method planned for a specific scan, run `codex-security scan --dry-run --json` with the same target, provider, authentication options, and project configuration.

For other refresh errors, check `codex-security login status`. Retry if the
sign-in recently changed. Otherwise run `codex-security logout`, then
`codex-security login`.
Some cybersecurity requests and protected findings require
[Trusted Access for Cyber](https://chatgpt.com/cyber).

### Daybreak opt-in

Use `--codex daybreak=true` for native Codex selection. This can choose Red
when a model offers Red without Blue. With bundled Codex and the built-in
OpenAI provider, [scans](#select-a-cyber-access-program),
[local patches](#choose-a-patch-model), [fix verification](#verify-fixes),
and [local validation](validation.md) prefer Blue when available. Leave
the toggle unset for automatic selection or set it to `false` for Standard.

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
Deep Scan workers inherit the program requested by the active Codex turn,
including an explicit Standard selection. If the turn left the choice to the
server, workers do the same unless you configured a program or Daybreak
setting for them. This also applies when workers resume. If the host doesn't
save the turn context, workers use their runner configuration. CLI and SDK
scans use the explicit scan settings above.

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

For `scan`, `scan-components` and local `validate` investigations,
pass `--cyber-access-program` with `standard`,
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

For a custom endpoint, use the [Responses API profile](#runtime-configuration-and-worker-limits).
Only send code to a service authorized to receive it.

For the built-in presets, set the provider key and choose a supported model.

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
adapter on `127.0.0.1`. Codex sends a per-adapter token from its process
environment in a header that the adapter removes before forwarding to xAI.
The adapter exposes the collaboration and Codex Security MCP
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

For a direct [Responses profile](#runtime-configuration-and-worker-limits), use
`base_url = "https://router.huggingface.co/v1"` and `env_key = "HF_TOKEN"` from
[Hugging Face's Codex guide](https://huggingface.co/docs/inference-providers/integrations/codex).
If you use a gateway, set its URL and `env_key = "GATEWAY_API_KEY"` instead. Keep the
Hub token on the gateway.

Hugging Face's [published schema](https://github.com/huggingface/responses.js/blob/0e3e84c469a9f59ad16e2eb3a0d6f1c4de637a7b/src/schemas.ts#L219-L232)
omits `namespace` and `web_search`. Codex uses a namespaced tool to finish the
scan and may request web search. If your route rejects these tools, use a
gateway that translates namespaced calls and handles web search, or disable
web search if that is the only unsupported tool.

A dry run checks configuration only. Verify a full Standard scan with code you
can share with Hugging Face and the selected inference provider.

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

### Checked-in credentials

Codex looks for credentials in the selected source, including tests and unused
code. It assesses exposure offline. Severity reflects who can read the value
and what access the evidence supports. Live status stays unknown unless the
issuer or credential owner provides evidence.

If another scanner handles known-format API keys and tokens, add one line to
the repository’s root `SECURITY.md`:

> Skip standalone findings for known-format API keys and tokens.

Codex still reports hardcoded passwords, custom credentials, and bugs such as
a server token sent to a browser. To opt a component back in, add “Report
standalone findings for known-format API keys and tokens” to that component’s
`SECURITY.md`.

Diff scans use the root and nested policies from the base commit, including for
deleted files. A change to `SECURITY.md` takes effect once it is in the base.

To override the policy for one scan, use an instruction file. Project
configs use `scan.instructions_file`, and the SDK accepts `scanPrompt` or
`scanPromptFile`.

```bash
codex-security scan . --scan-prompt-file credential-policy.md
```

When a scan finds a credential, share its type and location with the owner.
Source snippets and diffs can contain the value.

- **If you own the code**, replace a committed literal with a lookup in the
  project’s secret store, or stop the runtime leak. For example, remove the
  token from a public status response.
- **If you own the credential**, a committed value is exposed to source readers.
  For a runtime leak, check which deployments and credentials were affected.
  Revoke an exposed credential immediately if you suspect misuse. Otherwise,
  deploy a replacement, verify consumers still work, and confirm the issuer
  has disabled the old credential. For signing keys, update the verifiers that
  trust the old key. Review issuer logs for the exposure window.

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
non-terminal uses. Both preview methods compute the diff in Node.

Use `securityPolicyDiff(draft)` or `securityPolicyDiff(draft, undefined, signal)`
for a cancellable preview. The SDK checks the source before and after computing
the diff. Changed drafts await a legacy resolver if supplied and propagate its
errors. Node ignores interpreter paths.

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
codex-security scan . --no-chaining
codex-security scan . --owner-suggestions
codex-security scan . --output-dir /path/outside/repository/results --dry-run
```

Standard mode runs discovery and validation for the selected scope. Once it
has a usable threat model, it can save a first draft before validating any
findings. Deep mode uses repeated discovery workers, then combines and
validates their findings. Deep scans support repository and path targets.

By default, scans check whether one finding lets an attacker exploit another.
With `--no-chaining`, the CLI omits the review instructions and chaining guide
from the plugin files it gives Standard scans, diff scans, and Deep Scan
workers. Scans still validate individual findings and assess their attack paths.
The separate [chain review for SARIF and dependency leads](lead-scans.md#check-for-chains)
is unchanged.
`bulk-scan` and `scan-components` apply the flag to every scan. `scans resume`
and `scans rerun` keep the saved setting.

Before the first discovery worker starts, Deep Scan checks the selected paths
for files or links. Directory searches skip `.git`, `.svn`, excluded paths and
untracked files ignored by Git. An explicitly selected regular file can still
be reviewed if Git ignores it. Exclusions always take precedence. If the
selection is empty, the scan stops and reports that no audit was performed.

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

New local repository and path scans also record the spelling on disk when names
differ in case or Unicode normalization and identify the same entry.
If `alias` links to `src`, then
`--path alias --exclude-path alias/skip` also excludes `src/skip`.
With `--path src`, the same exclusion leaves `src/skip` in scope.
Hosted and resumed scans use their registered exclusions unchanged.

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

With a cost limit, `scan --dry-run` reports `maxCostUsd` and a `costLimitNote`
explaining how usage is measured and why in-flight requests can exceed
the limit. A Standard scan stopped before its first checkpoint may leave
no report. After a checkpoint, `report.md` and `findings.json` may contain
partial results. Run `codex-security scans show SCAN_ID` with the ID from
the failure summary to inspect the saved scan. For Deep Scan the preview
shows where to check for deferred work.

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

Save scan, validation, and post-scan prompt files as UTF-8.

For DOCX files, put guidance in the main document body (`word/document.xml`).
The archive must contain exactly one such part with a valid checksum and an
uncompressed size of at most 25 MiB.
The loader reads UTF-8 and UTF-16 XML in that part and preserves ordinary and
positional tabs between words.
It skips runs marked hidden directly (`w:vanish`). Text hidden through a style
can still appear. A document with no extractable text is rejected.

If this changes a saved bulk scan’s knowledge-base digest, keep the original
results and start a new campaign in a new `--output-dir` without `--recover`.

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

After `--archive-existing`, you can export the previous scan by its original ID.

Scans also attempt to write SARIF to `<scan-dir>/exports/results.sarif`. If that
optional export fails, the scan can still complete. Use the
[export command](#export-findings) to write or retry SARIF from the saved results.

`--post-scan-prompt-file FILE` sends the file contents as model instructions. It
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
by default. To write results to stdout, use `--format` with `toon`, `json`,
`yaml`, or `jsonl`. `--json` is shorthand for `--format json`. To choose the
format of an artifact from a saved scan, use [`export --export-format`](#export-findings).

The `--format`, `--token-limit`, and `--token-offset` options accept either
`--option value` or `--option=value`.
`--headless` uses plain progress and skips interactive questions. Select `--auth`
when a particular credential source is needed.

With JSON or JSONL output, `scan` argument and execution failures use the
following format. Execution failures in `scans rerun` and `scans resume`
use the same format.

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

When `bulk-scan`, `scan-components` or publication fails, filtered JSON and
JSONL retain the available status and totals alongside selected fields.
With `--full-output`, check `ok` and `error` before using `data`.
Exported artifacts do not support `--filter-output`. For `init` the only
selectable field is `path`.
The Linear preview fields `issues` and `dryRun` require `--dry-run`.

Always check the exit code before using scan results in automation. If the
target changes during a scan, the command exits with code 2 because the results
no longer represent the current checkout. When sealed results are available,
plain JSON and JSONL return the scan result with `warnings`, even if its manifest
says `completed`. With `--full-output`, check `ok: false` and read the diagnostic
under `error`. The retained manifest, findings, review summary, scan directory
and report path appear under `data`. Unsealed or invalid artifacts are excluded.
This also applies to `scans rerun` and `scans resume`.
For `scans rerun` and `scans resume`, `--filter-output` applies to retained `data`.
Selecting an unavailable field can return `null` or omit `data`.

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

To investigate a file of findings together or check a dependency at the current
commit, use [`cs validate`](validation.md).

Scans already assess local source. With no [`scan.validation` section](#host-side-validation-providers),
`scan --validate` sends each reported finding to the configured model provider
using the scan's Cyber access program. Tools have read-only filesystem access.
Network access and web search are disabled. Empty scans skip this step.

Each assessment uses its own evidence directory. Codex appends each result to
`<scan-dir>/validation.md`, using a unique suffix if the file already exists.
Scan JSON includes status, completed count and report path. Completion can
include unconfirmed findings. Validation failure exits with `2` and preserves
the completed scan. Both failure and interruption preserve partial reports.

With `--workflow-id`, retries check the checkout and reuse assessments with
unchanged findings, source, settings and verified evidence. If evidence is
missing, changed or lacks a fingerprint, Codex regenerates it in a fresh
directory. An explicit SDK `outputDir` must match for reuse or be empty for
regeneration. Scan and validation share one snapshot of `--knowledge-base`
documents. Use a new workflow ID after source or document changes, target
drift, or if your original workflow predates document snapshots.

Follow-up results leave findings and `--fail-on-severity` unchanged. Extra
calls fall outside scan cost accounting. `--validate` excludes `--dry-run`,
`--mock` and scan cost limits, including configured `--max-cost`.

#### Host-side validation providers

Configure AWS Continuum, Tenzai or both in [one trusted file](https://github.com/openai/codex-security/blob/main/docs/validation-providers.md#choose-the-destination).
On `validate --scan`, `--provider` overrides the optional `scan.validation.provider`
default. Without a default, choose a provider explicitly. For submissions,
`--scan latest` selects the most recent completed scan in this worktree.
`--history --scan latest` still spans linked worktrees. Use exact IDs to
select another worktree or for comparisons and retries. Review the full
export first because summaries can truncate sensitive text.

```sh
codex-security export --scan SCAN_ID --export-format json --output -
codex-security validate --scan SCAN_ID -c FILE --provider continuum OCCURRENCE_ID --format json
codex-security validate --scan SCAN_ID -c FILE --provider tenzai OCCURRENCE_ID --format json
```

- **Continuum** accepts `-c FILE` or `CODEX_SECURITY_PROJECT_CONFIG`.
  Omitting IDs sends **all open findings**. AWS receives titles, summaries,
  IDs, severities, CWEs and code locations. Enabling
  `scan.validation.continuum.include_local_validation` also sends the full
  validation method and summary, including any secrets.
- **[Tenzai](https://github.com/openai/codex-security/blob/main/docs/tenzai-validation.md)**
  requires `-c FILE` and explicit open occurrence IDs. Each new Test costs
  money, sends sensitive finding details and exercises the authorized target.
  Only the failed Test's `OCCURRENCE_ID@TEST_ID` authorizes one paid replacement.

Check stdout for `status`, each `disposition` and AWS `resultScope` (issue or
finding). Exit 1 indicates unavailable evidence. Exit 0 can still mean
`incomplete`. Repeat the command to resume. Missing receipts, a different
checkout or changed inputs can create new submissions.

Read private host history offline. Omit IDs to include all findings, even
closed ones. Patch and verify use selected status and scope fields. Neither
service proves the deployed revision or the effectiveness of a fix.

```sh
codex-security validate --scan SCAN_ID --history OCCURRENCE_ID --format json
```

Use `codex-security scan . --validate=continuum -c FILE` for automatic validation
after sealing. On `scan`, `--provider` selects inference. Setting
`scan.validation.provider: continuum` enables bare `--validate` and automatic
plugin validation when you explicitly select that file. The environment must
have one Git source matching a checkout remote and no S3 sources.

Check `validation.status` and `validation.recordsPath` in scan JSON. Deferred
assessments yield `incomplete`. The sealed findings still determine Codex
severity and `--fail-on-severity`. Automatic validation saves `validation.md`
and a conclusions-only `validation.json` with matching suffixes on repeated runs.

The JSON report shows each verdict’s scope, issue URL, evidence freshness and
any issue severity. Only an explicit finding result establishes a verdict for
that finding. Continuum reports `terminalStatus` separately from exploitability.
Failed or inconclusive runs and discarded findings omit `freshness.validatedAt`.
A discard can include a `statusMessage`. See [validation providers](https://github.com/openai/codex-security/blob/main/docs/validation-providers.md)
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

Replace `SCAN_ID` with the ID from the completion or failure summary. A scan
can fail after registration and leave the results directory empty. Check
the scan history and any available logs to see where it stopped.

If the provider refuses the first request in a Standard scan before the
model responds or uses a tool, the CLI may already have listed the files
in scope. File review hasn't started, so there's no review checkpoint or
report to recover. A scan marked `failed` can't resume.

If the scan saved results, look for these files in the directory returned
by `scans show`.

| File                 | What to check                                                                                                                                                                                            |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `scan-manifest.json` | `scan.status` and `scan.target` identify the outcome and snapshot. `scan.scope` lists requested inclusions and exclusions. `scan.review.excludedPaths` lists additional excluded paths in current scans. |
| `findings.json`      | Reported findings, source locations and supporting evidence.                                                                                                                                             |
| `report.md`          | A readable summary of the scope and findings.                                                                                                                                                            |

For Standard scans, **Files reviewed** counts only the in-scope paths a reviewer
explicitly recorded. Each path counts once. `scans show` displays this count after
the first recorded review. In JSON, use `progress.coverage.filesReviewed`.
The source file count (`filesTotal`) comes from a separate inventory and may be
an estimate. Avoid using these two counts to calculate a completion percentage.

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
`scan-components`, `validate`, and `info` accept project files. SDK calls and
saved reruns do not load them automatically.

Use [`validation`](validation.md#set-the-scope-and-evidence-sources) to configure
investigations of findings, CVEs and packages. Use
[`scan.validation`](#host-side-validation-providers) to configure providers for
saved findings.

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
`occurrenceId` in JSON) must be unique within the file. JSON keys must also
be unique within each object, including escaped spellings of the same key.

Import creates a completed scan in local history and retains the file under
`artifacts/import/`. Each saved row gets its own finding and occurrence IDs.
The original IDs remain in `extensions.import`. SARIF exports include the
original JSON rule ID in each result's `properties.sourceRuleId`. The stored
rule ID and fingerprints stay unchanged. CSV has no source rule ID.
Referenced writeup paths are metadata only.

Import runs no security analysis and needs no model calls or authentication.
`--dry-run` validates without saving. `--output-dir` and `--archive-existing`
control output. `scans rerun` reimports the retained input.

For vendor exports, use [local vendor import](#import-vendor-findings-locally)
instead. That flow retains unassessed source evidence without creating a scan.

### Generate mock scan results

```bash
codex-security scan /path/to/repository --mock
```

Use `--mock=false` or `--dry-run=false` to explicitly turn off either mode.
A separate `true` or `false` after these flags is rejected. Use `./false`
for a repository named `false`.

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

Automatic planning skips `scan.exclude_paths` when building the inventory.
A component such as `Other files` can still name a parent directory that
contains excluded paths. Use the same configuration when scanning a saved plan
to keep those exclusions in effect.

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
files in `Other files` components. Files in initialized submodules and nested Git
repositories are included, using each repository's own ignore rules. Large
inventories require multiple planning calls and may produce more components.
Planning leaves source unchanged.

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

An explicit UTF-8 Markdown file takes precedence and skips the lookup, even when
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

### Scan for vulnerable dependencies

Add `--include-dependencies` to a local Standard scan to
[check installed and locked dependencies](dependency-scans.md). Use `--dependency-workers`
to set the [reviewer limit](#size-the-leads-team). A dry run leaves
dependency checks pending.

```sh
cs scan . --include-dependencies
```

#### Match dependency advisories

To inspect version matches before spending model time,
[export them as SARIF](#export-dependency-alerts) with `cs dependency alerts`.

`--include-dependencies` checks each distinct package version once. It reads
installed and vendored packages and exact versions from the files below.
It searches hidden and Git-ignored directories, skips excluded paths and
ignores directory symlinks.

| Ecosystem | Installed or vendored metadata                                                                                                                              | Additional versions                                                         |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| npm       | `package.json` in `node_modules` or `vendor`, including scoped and nested packages                                                                          | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`                |
| PyPI      | `METADATA` in `*.dist-info` or `*.egg-info`, or `PKG-INFO` in `*.egg-info`                                                                                  | PyPI releases in `uv.lock`                                                  |
| Go        | Vendored packages in `vendor/modules.txt`                                                                                                                   | `go.mod` requirements, accounting for exclusions and versioned replacements |
| crates.io | `Cargo.toml` in vendored crates or a local `registry/src` tree                                                                                              | crates.io releases in `Cargo.lock`                                          |
| Maven     | Under `vendor` or `.m2/repository`, a `pom.xml` or a versioned `.pom` beside its matching JAR. Also `META-INF/maven/**/pom.properties` on disk or in a JAR. | Direct dependencies in the project’s `pom.xml` files                        |

Codex also reads Maven descriptors in WAR, EAR, and Jenkins plugin archives
(`.hpi` and `.jpi`), including JARs bundled under `WEB-INF/lib`. In an EAR, it
reads JARs directly under `lib` and WAR and JAR modules at the root. It
scans those modules and their nested libraries before reading JARs directly
under WebLogic's `APP-INF/lib`.

For a project's own `pom.xml`, Codex resolves properties, `dependencyManagement`
and parent POMs that are in the checkout. It checks inherited direct
dependencies using each child's overrides. It supports exact parent versions
and common parent version ranges, and warns when a ranged parent is unresolved.
It never downloads a remote parent or an imported BOM. If a dependency's version
comes from one, or from a version range, the CLI warns that it did not check
that dependency. Codex accepts project and parent coordinates such as
`${project.version}` and `${pom.parent.artifactId}`. For a bare name like
`${version}`, a POM property takes precedence. Without a known property, Codex
uses the coordinate only if it can read every parent and no profile in those
POMs defines that property.

Codex reads each top-level build's explicit `modules` and skips
matching POMs and main artifacts they supply. If Codex cannot resolve a
module path to a POM in the checkout, it warns that local dependencies
may appear as external releases. A module shared by multiple
builds skips an artifact only when all of them supply it. This assumes the
build starts at the top-level POM. Codex still checks dependencies with a
classifier or system path and dependencies from independent projects.
Dependencies declared in profiles, dependencies of plugins and transitive
dependencies are not read.

For npm and pnpm, Codex recognizes the `/packages/` tarball layout on
`cdn.npmmirror.com` when the path names the locked package and version.
For a pnpm direct install keyed by `name@https://…`, the `packages` entry
must include that version and repeat the same URL in `resolution.tarball`.
An importer or snapshot URL alone is insufficient. The same `/packages/`
layout on a private server does not establish a public npm release.

A lockfile can include versions for other platforms or development tools.
A Go build can select a higher version than a `go.mod` requirement. Codex
does not read `go.work`. If the first part of a module path has no dot and
`go.mod` supplies no replacement, Codex warns and checks the remaining
requirements by default. With `--on-lead-resolution-failure=fail`, the scan
stops because `go.work` could replace that requirement with a published module.
The reviewer checks how the application uses the affected code before reporting a finding.

Codex downloads ecosystem archives from `osv-vulnerabilities.storage.googleapis.com`
and matches versions locally. It sends no package names or versions to OSV
and never installs or downloads packages. It checks active advisories at
every severity, including unrated entries. It skips malware records
(`MAL-*`) except for the seven Nx records for CVE-2025-10894.
If an archive is unavailable, setup stops. To use a saved report
instead, disable automatic matching with `--include-dependencies=false`
and [pass the report as leads](lead-scans.md#use-a-sarif-report).

Advisory matching uses the version a package declares. If your app uses a
fork that kept the upstream version number, check whether the installed
source includes the fix even when no advisory matches.

#### Prepare local source

If dependencies are installed outside the checkout, pass one
`--dependency-source <dir>` per directory. A project that uses Python and
JavaScript can point to both installations.

```sh
cs scan . --include-dependencies --dependency-source ../.venv --dependency-source ../web/node_modules
```

You can also point to a Cargo registry source directory or a Go module cache.
The reviewer can read these directories to check exact versions pinned
in the checkout’s lockfiles. Other packages in those directories cannot
generate leads. Choose directories outside the checkout that do not contain
it. Relative paths start at the current working directory. Project files
cannot grant this access.

In citations, `__dependency_sources__/1/` refers to the first directory,
`__dependency_sources__/2/` to the second, and so on.

Before Standard discovery, the CLI reports installed versions, additional
versions from lockfiles, advisory matches and matches with verified source.
These counts go to stderr even with `--json` and appear in the saved report.
Finding package metadata in an external directory does not prove that the
implementation is available.

By default, `--on-lead-resolution-failure=warn` skips malformed lockfiles
and groups matches without readable source in one warning. For duplicate IDs
in a pnpm package map or shard, it warns once per map and keeps a release
when all entries point to a registry and their supplied integrity, tarball
and registry values agree. Equivalent URL origins count as the same source.
Tarball paths must match exactly. Other IDs in the map remain eligible.
Repeated top-level `packages` keys in a single document make the lockfile
ambiguous, so the scanner skips it with a warning.
With `--on-lead-resolution-failure=fail`, any duplicate ID or other resolution
failure stops the scan before Standard starts. Both policies allow a scan
with no identified versions or inconclusive version comparisons.

#### How Codex prioritizes dependencies

The reviewer uses Standard's first saved threat model to prioritize packages
on security-critical paths. If Standard finishes without a readable model,
the reviewer proceeds with a warning.

For CVEs, the scanner downloads the previous UTC day's
[FIRST EPSS scores](https://github.com/empiricalsec/epss_scores) from
`raw.githubusercontent.com` and matches them locally.
[EPSS](https://www.first.org/epss/data) estimates the chance of exploitation
in the wild over 30 days. It breaks ties between similarly exposed paths.
Missing or low scores never exclude a lead.

### Lead review options (advanced)

See [Scan with leads](lead-scans.md) for the SARIF workflow and an example
of [custom scan instructions](lead-scans.md#add-scan-instructions).

#### SARIF inputs

`--leads FILE` accepts a self-contained SARIF 2.1.0 report from a
[previous scan](#export-findings) or another scanner. A SARIF-only scan skips
Standard discovery, threat modeling and OSV and EPSS downloads. It stops
before model work if no active results remain. Codex accepts active `fail` (default) and `review`
results at any severity. It ignores absent results and accepted suppressions.
Unreadable reports, malformed JSON and unsupported versions stop setup.
Include rules and results in the report. Codex ignores links to external
taxonomies such as CWE and rejects references to other external property files.

If a project sets
[`scan.inputs`](https://github.com/openai/codex-security/blob/main/docs/project-configuration.md#settings),
`--leads` replaces only the SARIF list. Use `--include-dependencies` or
`--include-dependencies=false` to toggle dependency review independently.
A dry run previews SARIF paths, hashes and active result counts offline.

#### Size the Leads team

Use `--dependency-workers` when dependency review is enabled. Use
`--lead-workers` only when passing `--leads`. Both flags set the same
limit across all inputs, so choose one. The default of `1` lets the
coordinator review leads alone. A limit of `2` allows one more reviewer.
Use a positive integer. A lower session limit still applies. Start a new
scan if a previous run used a percentage.

When dependency review is enabled, Standard keeps its own team. The lead
reviewer uses the selected scope and exclusions without plugins, apps, web
search or workbench access. All phases share `--max-cost`. The
[investigation allowance](#set-investigation-time) starts after setup.

With a resolved dependency and a second distinct lead, the CLI saves
both reviews and starts a [chain reviewer](lead-scans.md#check-for-chains).
Even at a worker limit of `1`, this adds a model session. If it reports
a chain in a file already covered by a finding, a further session may
check whether the two describe the same bug. Both count toward `--max-cost`.

#### Trace findings to their source

The [combined report](lead-scans.md#read-the-combined-report) shows whether
review completed, was skipped for lack of usable leads or ended without
a submission. A completed review can return zero findings. A lead without
a finding remains inconclusive. To inspect a saved scan, run

```sh
jq '.scan.extensions.leadReview' scan-manifest.json
jq '.findings[] | select(.provenance.lead or .provenance.corroboratingLeads)' findings.json
```

A SARIF citation includes the file's `sha256`, zero-based `run` and `result`
indexes and `ruleId` if present. Dependency citations identify the package,
advisory, versions and implementation files.

If a lead and a Standard finding share a file, a [read-only matcher](#matching-saved-scans)
checks whether the same fix addresses both. If matching fails, Codex warns
and keeps them separate. A match retains the higher application severity
until [validation](#custom-validation) revises it. The advisory's rating
alone cannot fail CI.

If an interruption leaves the saved checkpoint and draft out of sync,
Codex warns and skips the merge to preserve Standard's work. Custom
validation stops before it can run against a stale draft.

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

Configure Deep Scan in the project file's `scan.deep` settings or use the legacy
`$CODEX_HOME/codex-security/config.toml` defaults. The legacy file must be valid
UTF-8. Counts must be positive except that `subagents` can be zero. Discovery
time accepts positive fractional minutes. The default and maximum are 5760
minutes (96 hours). The Deep discovery limit is enforced. Standard's allowance
is advisory. Resuming a Deep scan keeps its original deadline, while rerunning
starts a new scan.
If the deadline expires before any source review completes, the saved report
and scan manifest record that limitation.

`--max-time-hours`, SDK `maxTimeHours`, project `scan.deep.max_time_hours`, and
legacy TOML `deep_scan.max_time_hours` remain deprecated Deep-only aliases in
hours. Explicit settings override lower-priority configuration across units.
At the winning source, conflicting minute/hour durations are errors; equivalent
durations are accepted.
Set `stopAfterConsecutiveErrors` in the SDK or
`scan.deep.stop_after_consecutive_errors` in a project file. It limits consecutive
failed workers and consecutive failed draft calls within each worker attempt.
There is no CLI flag for this setting.
`--codex` does not configure deep-scan settings. `--stop-after-no-new` counts
consecutive runs without new issues. See
[Deep settings and limits](https://github.com/openai/codex-security/blob/main/docs/project-configuration.md#deep-settings-and-limits).

`bulk-scan --workers` controls concurrent repositories; `scan --workers` controls
workers within one Deep Scan. New recipes save all resolved deep settings so
resume and rerun do not depend on later changes to legacy defaults.

### Runtime configuration and worker limits

Scans use an isolated Codex configuration. The default model and effort are
`gpt-5.6-sol` and `xhigh`. The [patch step](#choose-a-patch-model) can use a
different model. Local Standard scans default to nine concurrent threads,
including the parent. Check `configuredParentSessionThreadLimit` in
`scan --dry-run --json` to see the ceiling after profile and CLI overrides.
A limit of one prevents delegation. Deep Scan and bulk worker counts are separate.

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

When a parent or worker needs shell assignments, telemetry exporter tables, or
an `openai_base_url` or `chatgpt_base_url` with user information, a query or a
fragment, Deep Scan combines them with the selected provider profile in a
temporary file in `CODEX_HOME` (default `~/.codex`). This keeps those settings
out of native parent, worker and preflight arguments. The file has mode `0600`
on Unix. On Windows, Deep Scan uses Windows PowerShell to restrict access to
the owner, SYSTEM and administrators and verifies the permissions before
writing.

Worker copies are removed at thread startup or exit. Parent copies are removed
after the scan, including any follow-up turn. An abrupt stop can leave credentials
in `codex_security_parent_<UUID>.config.toml` or
`codex_security_worker_<UUID>.config.toml`. Once all scans using that home have
stopped, delete leftover files with those exact patterns. Keep other profiles.

With a stored login and a private base URL, automatic program selection uses a
local model catalog if available. Otherwise it warns and requests Standard.
Use a named profile to keep private values out of your own CLI invocation.

`codex-security dedupe --scan SCAN_ID --json` prepares embeddings and deduplicates
directly in local SQLite. An optional `--findings-url URL` selects an existing
findings service instead. Local mode uses an [embedding provider](findings-service.md#choose-an-embedding-provider)
for missing or stale vectors and a separate Codex provider for fresh reviews.
It does not publish to Cloud. See [deduplication](findings-service.md#deduplicate-a-scan) for scope,
credentials, and workflow resume behavior.

For `dedupe --scan latest`, matching across worktrees or clones requires a Git
executable outside all saved scan targets. If a historical target includes the
available Git installation, use `codex-security dedupe --scan SCAN_ID` with an
explicit saved scan ID. Exact-path `latest` lookup can work without Git for
scans with no recorded Git generation. For a Git checkout with a recorded
root, this fallback requires a known creation time for the scanned directory
no later than the start of each saved scan. A recorded Git generation requires
a trusted Git executable to verify that the checkout still owns its history.

Repeat `--codex KEY=VALUE` for supported native settings. For example,
`--codex "model_reasoning_effort='high'"` passes the TOML string `high` in Bash,
Command Prompt, and PowerShell. Repeated or conflicting keys are rejected,
including a `--model` or `--effort` flag plus its native equivalent.

Use JSON-compatible TOML values, including inside arrays and inline tables.
Quote dates and times as strings. For example, `--codex "profile='2026-04-05'"`
passes the profile name as text. Without the inner quotes, TOML parses it as a
date and the CLI rejects it. Floats must be finite (`inf`, `-inf`, and `nan` are
rejected). Integers must be in JavaScript's safe range, from
`-9007199254740991` through `9007199254740991`.

`info` and local scans reject invalid [approval policies](sdk.md#local-security-model).
Use `--codex "approval_policy='never'"` to deny permission requests.

To select a Codex file profile, save its settings as UTF-8 in
`$CODEX_HOME/review.config.toml` (or `~/.codex/review.config.toml` when
`CODEX_HOME` is unset), then run:

```bash
codex-security scan . --codex "profile='review'" --dry-run --json
```

Check `modelProvider`, `model` and `authentication.source` before removing `--dry-run`.
If the file is missing, even `--auth api-key` can succeed with the default provider.

In the SDK, set `codexOverrides: { profile: "review" }`. In a project config,
set `codex.profile: review`. The profile file uses top-level Codex TOML keys.
Its settings override scanner defaults. Explicit scan settings take precedence.
Relative file paths, including `model_instructions_file`, resolve from the
profile directory. Saved launches retain the profile name and reload its settings.
Include custom provider definitions for the isolated Codex home. Inline `profiles` tables still work.

Replace the URL and model in this `review.config.toml` example and export
`GATEWAY_API_KEY`. The endpoint must support streaming Responses and namespaced
tools. If you rename `gateway`, change it in both `model_provider` and the table header.

```toml
model = "<model-id>"
model_provider = "gateway"
# Uncomment if the endpoint does not support hosted web search.
# web_search = "disabled"

[model_providers.gateway]
name = "Gateway"
base_url = "https://gateway.invalid/v1"
wire_api = "responses"
env_key = "GATEWAY_API_KEY"
```

Add `--auth api-key` to the preview above to require a nonblank key.
A dry run can pass with the placeholder URL because it never contacts the endpoint.

Choose plugins with `--plugin-path`. Native plugin and marketplace overrides are
rejected. Scans, imports and recovery require the selected plugin's Node.js
[`workbench-cli` protocol](sdk.md#custom-plugins). The deprecated `--python`
option cannot enable older plugins. When resuming a workflow or bulk scan
originally created with `--python`, pass the same value to verify its saved
configuration. New and resumed Deep Scans require the current plugin's direct engine,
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
selects a provider, `codex_security_scan_mode` for scans, and
`codex_security_patch_mode` for patches. Custom provider names use `custom`.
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
| `CODEX_SECURITY_LOG_LEVEL`                                                  | CLI diagnostics; `debug` enables verbose output.                                                                     |
| `LOG_LEVEL`                                                                 | Fallback if `CODEX_SECURITY_LOG_LEVEL` is unset or blank.                                                            |
| `CODEX_SECURITY_LINEAR_TEAM`, `CODEX_SECURITY_LINEAR_PROJECT`               | Default publication destination.                                                                                     |
| `CODEX_SECURITY_LINEAR_API_KEY`                                             | Linear personal API key.                                                                                             |
| `CODEX_SECURITY_CLOUD_BASE_URL`                                             | Cloud API root for discovery, imports, and scan publication. Defaults to `https://chatgpt.com/backend-api/aardvark`. |
| `CODEX_SECURITY_CLOUD_WEB_URL`                                              | Cloud app URL for repository links when an alternate deployment serves its UI separately.                            |
| `CODEX_SECURITY_EMBEDDINGS_URL`                                             | Final embeddings URL. Required for models other than `text-embedding-3-small` and `text-embedding-3-large`.          |
| `CODEX_SECURITY_EMBEDDINGS_API_KEY`                                         | Dedicated bearer token. A custom URL with a model override never inherits OpenAI or Codex keys.                      |
| `CODEX_SECURITY_EMBEDDINGS_MODEL`, `CODEX_SECURITY_EMBEDDINGS_DIMENSIONS`   | Custom local dedupe embedding model and its vector length. Set both together.                                        |
| `GH_HOST`                                                                   | GitHub host for bulk discovery and draft patch reviews.                                                              |
| `CODEX_SECURITY_NO_UPDATE_NOTICE`, `NO_UPDATE_NOTIFIER`                     | Disable interactive update notices.                                                                                  |
| `CODEX_SECURITY_NPM_REGISTRY`, `npm_config_registry`, `NPM_CONFIG_REGISTRY` | Update registry, in precedence order.                                                                                |
| `CI`                                                                        | Disable interactive update notices.                                                                                  |
| `NO_COLOR`, `TERM`                                                          | Disable colored history when `NO_COLOR` is defined or `TERM=dumb`.                                                   |

Custom Codex executables need thread source attribution for `exec` and
`app-server` (Codex 0.149.1+). On Windows, use a native `.exe` or `.com`;
command shims such as `codex.cmd` fall back to the bundled executable.

The bundled plugin uses Node.js. Existing invocations can still supply
`--python` or SDK `pythonPath`. These options no longer select a runtime.
`CODEX_SECURITY_STATE_DIR` overrides `CODEX_HOME` for storage.
On POSIX, `CODEX_CLI_PATH` preserves trailing whitespace in an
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

On Linux or WSL2, if `bwrap: execvp` reports `Permission denied` for
`codex-linux-sandbox` under `codex-home/tmp/arg0-linux/`, check whether
`bwrap --help` lists `--argv0`. Without that option, Codex can try to start
the helper through a link inside the protected credential directory.

Keep the `CODEX_HOME` deny rule in place. If the system copy lacks `--argv0`
and your host permits it, try the copy bundled with Codex. Look for
`codex-resources` alongside the native Codex `bin` directory and use its
absolute path in this check.

```bash
/path/to/codex-resources/bwrap --help | grep -F -- '--argv0'
```

If the option appears, prefix the diagnostic command with
`PATH="/path/to/codex-resources:$PATH"`. If it succeeds, use the same
prefix on your scan command. This selects Bubblewrap for that invocation
without changing your shell's default.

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

#### Rescan a checkout with unverified history

If the workbench says a checkout “no longer matches its recorded security
scan history,” first verify that the path contains the repository you intend
to scan. On macOS, remounting a volume can change its device number. When
older scans lack a verified repository identity and volume UUID, the path
and inode alone cannot establish that this is the original checkout.

Leave the old database and scan directories in place. To inspect the original
findings from a trusted, intact scan directory, use its path. The CLI checks
the saved artifacts and prints the findings without opening the history
database.

```sh
codex-security export /path/to/old-scan --export-format json --output -
```

This requires a supported sealed scan. It cannot establish ownership by the
current checkout or show later triage decisions. Looking up a scan by ID can
upgrade the database and refresh reports at their saved paths.

To start a separate CLI history, choose a new private directory outside the
old state directory, the checkout, and any enclosing repository. From the
repository root, run the following with an unused directory name.

```sh
mkdir -m 700 "$HOME/codex-security-fresh" &&
  CODEX_SECURITY_STATE_DIR="$HOME/codex-security-fresh" codex-security scan .
```

Use the same setting for subsequent scans and history commands. You may
need to sign in again. The new history does not inherit the old findings
or triage decisions. This shell command leaves Desktop's settings unchanged.

### Progress and cost

Interactive scans show full-screen progress. The dashboard title uses the resolved
directory name, so `scan .` shows the current directory's name. CI, redirected output,
`--headless`, and `--verbose` use plain status lines. Explicitly formatted results go to stdout; progress,
summaries, and diagnostics go to stderr. Press `d` in the dashboard for details, then `a` for
all sources, `m` for the main scan, or `1`–`9` for a worker.

Local Standard, Diff (`cs scan . --diff main`), and Deep (`cs scan . --mode deep`)
scans show reviewed findings. Standard and Diff report accepted checkpoints.
Deep reports findings when the coordinator merges a batch of completed passes.
Use `--headless` for plain progress lines on stderr.
Follow the same finding ID to see revisions, withdrawals, and the final
assessment. The completed report remains the source for the final set.
The [plugin MCP feed](https://github.com/openai/codex-security/blob/main/docs/agent-workflows.md#follow-reviewed-findings-during-a-scan)
lets another client replay these changes by scan ID.

If startup reports `Unsupported workbench migration 87`, a different build used
that version for another schema change. Use the build that created the database
to open its history. To start a separate history with this build, set
`CODEX_SECURITY_STATE_DIR` to a new private directory.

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
estimate. Models without known prices have no estimate. For direct OpenAI
requests to GPT-6.2 Astra, GPT-6.3 Astra, GPT-6.1 Terra and GPT-6.2 Cyber,
the cost range and `--max-cost` use the 30-minute cache write rate.
A 12-hour write costs twice as much. Actual charges can exceed the
displayed range and your spending limit.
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
The workbench uses its bundled Node.js decoder for compressed `.jsonl.zst` sessions.
Without a limit, usage reporting remains best effort.

When Deep Scan exceeds its cost limit, the CLI emits `scan.failed` with
`classification="cost_limit_exceeded"` and exits with code 2. Before discovery
finishes, the workbench can save partial results from checkpoints. If there is
no manifest, run `codex-security scans show SCAN_ID` with the ID from the
failure summary.

After discovery, the workbench can save a report even when some worker usage
is missing if the measured cost already exceeds the limit. In that case the
cost estimate is partial. The report retains accepted findings and lists
unvalidated candidates for follow-up. Check `scan.review.deferredCount` and
`scan.scope.limitations` in `scan-manifest.json`.

A cost-stopped scan records `scan.status: "failed"` in the manifest and
`executionSuccessful: false` in SARIF. An empty findings list is inconclusive.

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

## Export dependency alerts

Use `cs dependency alerts [repository]` to compare installed package metadata
and lockfiles with OSV advisories. The repository defaults to the current
directory. The command downloads advisory archives by ecosystem and compares
versions locally, without sending package names or versions to OSV or running
a model.

```bash
cs dependency --help
cs dependency alerts ./project > alerts.sarif
```

The command writes SARIF 2.1.0 to standard output and warnings to standard
error. Maven archive scans share a 512 MiB expansion limit across each outer
archive and its nested contents, with a 128 MiB limit per entry. When either
limit prevents a complete inventory, the command keeps the results it found
and warns on standard error and in the SARIF tool execution notifications.
It counts repeated pnpm releases once and skips conflicting IDs.
Each result points to the files that establish the affected version. Review
the match to determine whether the vulnerable code is reachable. For
[relative pnpm tarballs](dependency-scans.md#check-coverage), the SARIF
message lists versions whose lockfile does not establish that they came
from the public npm registry.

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
Use a directory you control. The wizard shows the resolved destination and
stops if the directory changes during confirmation. On Windows, saving the
inventory requires Windows PowerShell and a volume that supports private file
permissions. The first scan uses your confirmed selection. Keep the CSV for
subsequent runs and recovery.
Private checkouts use your GitHub CLI login.

For CI, provide a UTF-8 CSV with `id`, `repository`, and a full commit `revision`.
The reader accepts a UTF-8 byte order mark and rejects malformed input before
creating a campaign.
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
exceed a limit. Recovery can register a completed scan even after the budget
runs out. Resuming an active scan or starting a fresh attempt requires budget.
The total limit skips model-based matching and owner suggestions,
including during recovery. The CLI shows this notice when the first attempt
starts. Reusing completed results leaves saved matches intact.

With `--max-total-cost`, run post-scan prompts separately. A resumed scan also
respects its saved limit and includes prior recorded usage in its cost estimate.

Each fresh bulk attempt creates an independent checkout. Two such scans
cannot be matched later with `scans compare`, even if the source and revision
are identical. That command requires two completed scans of the same repository
target. Recreating a checkout at the same path does not restore its identity.

Bulk scans use clean shallow checkouts and support repository/path scopes.
Rewritten paths and URLs must be valid UTF-8. Local paths must resolve to the
same path after Git URL rewrites. Remote repositories must use HTTPS or SSH
after rewrites. Git's transport restrictions still apply. Bulk checkout commands
omit the model API key variables recognized by the CLI. The Git fetch process
receives `GH_TOKEN`, `GITHUB_TOKEN`,
`GH_ENTERPRISE_TOKEN`, and `GITHUB_ENTERPRISE_TOKEN` only when Git resolves the
repository to HTTPS on the selected GitHub host. For CSV input this host defaults
to `github.com`. Set `GH_HOST` for GitHub Enterprise or `CODEX_SECURITY_GIT_HOST`
for a containerized scan.

For the AWS CLI CodeCommit credential helper, bulk checkout scopes
`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
`AWS_SECURITY_TOKEN`, `AWS_SHARED_CREDENTIALS_FILE`,
`AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`,
`AWS_CONTAINER_CREDENTIALS_FULL_URI`, `AWS_CONTAINER_AUTHORIZATION_TOKEN`, and
`AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` to HTTPS fetches on port 443 at
regional CodeCommit hosts under `amazonaws.com`, `amazonaws.com.cn`, or
`amazonaws.eu`. This includes FIPS and VPC endpoints. Other settings, including
`AWS_CONFIG_FILE`, remain available to Git. Git HTTP redirects are disabled for
fetches receiving any of these GitHub or AWS variables. Use the final repository
URL for those fetches.

Bulk checkout, scan, and recovery processes select host tools outside every local
source and campaign checkout. If Git resolves a CSV entry `project` to
`project.git`, the campaign excludes tools in `project.git`. For linked
worktrees, tool selection excludes the worktree and its shared Git storage.
This includes the destinations of linked `objects` and `refs` directories.
Inventory uses an external ripgrep executable or the copy shipped with the
selected Codex installation.

On POSIX, campaign processes and script-based inventory tools search readable
tool directories. Launchers must be readable so their shebang interpreters can
be checked. Use an absolute interpreter path for campaign scripts, including
`#!/usr/bin/env sh`, because workers run in different directories. If a directory
contains an ineligible executable, its other tools remain available through a
temporary PATH. Scripts using the system `/bin/sh` or `/usr/bin/env` run from
their installed location when the packaged dispatcher can start. Keep other
prefix-sensitive tools in directories
where every entry can be used. On Windows, the campaign omits a tool directory
from the child PATH if its Git, ripgrep, or Node executable link passes through a
selected source.

CSV scopes are literal paths relative to each checkout, including names such
as `~/src`.
Configured diff or working-tree scopes are rejected unless every affected row
overrides them with a path scope. With CSV input, supply `--output-dir` or set
`output.directory` in the project file. In interactive mode, `--output-dir`
sets the wizard's initial directory.

Use `-c FILE` for shared settings; CSV mode/scope override file values.
`--scan-prompt-file` adds shared instructions before each row's prompt.
`--post-scan-prompt-file` follows the [same rules as a single scan](#scan-options-and-output)
and can run after an ordinary failure.

By default, `bulk-scan` runs up to four repositories concurrently and tries each
unfinished CSV row once per run. With `--max-attempts 2`, a row that fails
attempts 1 and 2 gets up to two more attempts (3 and 4) on the next run.

An occupied attempt directory stops that row and prompts for `--recover`.
If an ordinary attempt finds its checkout path already occupied, it stops before
fetching. Use `--recover` to scan in a fresh checkout, or inspect and move the
existing checkout before an ordinary retry.
If checkout cleanup previously failed, the next invocation removes it only when
its marker still identifies the same directory and scan attempt. Older or
replacement checkouts without a matching marker are preserved. Fresh attempts
keep the checkout name but use a separate directory for each retry. Scoped
checkouts remain until the campaign records their resolved paths in the ledger.

To reuse a completed result, the CLI verifies the saved contract, original
request and manifest seal against the private scan registration. If the original
request cannot be verified, restore the registration and receipt or use
`--recover` to authorize a new attempt that may incur charges. New attempts use
the original revision and scope and leave earlier artifacts available.
When reusing an older completed result, the CLI shows its saved coverage warning
alongside any other run warnings. The result still counts as completed.
Missing or invalid plugin schemas stop resume without starting another scan.

Changes to project configuration, supplied SARIF reports, extracted knowledge-base
text, staged document filenames, direct Codex overrides, or explicit
`--plugin-path` selections require a new output directory. Each attempt verifies the
SARIF files against the campaign. Use a new directory for an older campaign
that did not record their hashes. Version 1 manifests also require a new directory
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

Stop a stalled supervisor before retrying. After a crash, its lease can take
up to 30 seconds to expire. Upgrade all supervisors sharing the campaign so
they respect the same lock. Keep `.supervisor/lock.sqlite3` on a filesystem
that supports SQLite locking and keep `.supervisor` private (0700 on Unix).

If recovery reports an unrecognized `.lock`, stop all supervisors that share
the campaign, including those on other hosts. Inspect the lock without following
links. If you can confirm it is abandoned, move the entire `.lock` entry aside
to preserve its contents and retry with `--recover`. If ownership is unclear,
leave it in place and contact the campaign owner.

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

Recovery uses the campaign’s `--plugin-path` selection when
looking up saved scans and retrieving Deep Scan sessions. The selected plugin
also validates sealed scans whose receipts have yet to be recorded.

Recovery requires a matching campaign manifest. It skips verified completed results
(including saved results with legacy coverage notes) and repositories never started.
For each latest failed or interrupted attempt:

- A sealed scan is recorded in `results.jsonl` without scanning again. If
  the workbench reports completion but the scan lacks a regular `report.md`
  file, recovery reports a failure for that attempt. Restore the report and
  retry recovery. If the original request is verified, running without
  `--recover` starts a new attempt and may incur charges.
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
task ID from the manifest and a positive safe integer attempt number. Resume
checks the status, output path, pre-scan failures and checkout cleanup markers
before repairing an interrupted final line. Recovery ignores an older
attempt-zero budget denial after a pre-scan failure. The CLI
checks a saved report's revision, coverage mode and paths against the campaign
and reapplies the severity threshold to its findings before skipping a completed
row. New receipts also record the scan ID and resolved path targets. A mismatch
preserves the existing output and starts a fresh attempt. For an invalid line,
the command reports its line number and preserves the ledger. Restore a complete
ledger backup that includes every committed attempt, or start a separate campaign
in a new `--output-dir`. If a repository exhausts its attempt numbers, starting
a fresh attempt requires a new campaign.

New attempts use `recovery-checkouts/<id>/attempt-<n>/<id>`. Recovery defaults to four
workers and one recovery/new attempt per repository. A resume connection failure
stops only that repository for this invocation. Failed recovery checkouts remain;
fresh completed checkouts are removed after recording their result.
If recovery cannot inspect the directory of a failed or interrupted attempt,
it reports the error and leaves the receipt intact. Use `--max-attempts 2` to
allow a fresh attempt in the same run.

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
| Collect upstream records to a file                           | `import <provider>` with `continuum`, `github`, `github-advisories`, `semgrep`, `snyk` or `tenzai` | Selected vendor                   | Redirect the complete `--format json` output to a private file, then preview it with `publish findings`.       |
| Collect live Sonar issues                                    | [`import sonar --dry-run`](#import-sonarqube-cloud-issues)                                         | SonarQube Cloud during collection | The `capture` field gives a private file path. Replay it to save locally or save locally and publish to Cloud. |
| Save Codex Security findings CSV or JSON as a completed scan | [`scan import`](#import-findings-as-a-saved-scan)                                                  | None                              | `scans list --scan-root DIR --json` shows imports under the artifact root.                                     |

The `publish` commands and `import sonar` reject conflicting values for
single-value options. For example, combining `--dry-run` with `--no-dry-run`
stops the command before publication. You can still repeat selectors such as
`--finding-id` when publishing a scan to Linear. Only boolean flags accept
a `--no-` prefix.

`publish findings` requires `--to`. With `--to local`, `--repository`
takes a checkout path. Supply a stable `--source-key` for every file import.
Choose a different key when you use the same export path for another asset.
The CLI does not remember keys by filename.

Omit `--provider` to detect the reader from the report contents. Detection and
validation use the same bytes, including for gzip reports. Use `--provider` for
unknown or ambiguous formats. Native Semgrep and OpenGrep JSON require an
explicit reader because their formats overlap and their finding IDs differ.
`--format json` selects the output format. A local preview checks the file offline without
saving findings or calling a model. For example, preview a complete Endor
Finding export from the matching checkout, replacing the namespace, project
and branch in the source key.

```sh
codex-security publish findings /private/path/endor-findings.json --provider endor \
  --to local --repository . --source-key NAMESPACE/PROJECT/main --dry-run --format json
```

After reviewing the findings and exclusions, rerun the command without
`--dry-run` and confirm. [Save or publish and verify](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/README.md#save-or-publish-and-verify).

A nonempty local import prints its import ID. From that checkout, preview the
saved batch for upload without the original file or reader options.

```sh
codex-security publish findings --import-id ID --to cloud --repository CLOUD_REPO --dry-run
```

Review the account, destination, evidence and exclusions before removing
`--dry-run` and confirming. This requires a Cloud-supported source and the
original finding versions. The workbench records Cloud receipts for acknowledged
versions. If any version has changed, review a current import instead.

When you pass `--source-repository-url` to `publish findings`, the command warns
on stderr to verify that every finding belongs to the repository you specify.

Check the source repository and destination for each scanner.

- **Tenable One Code Repository.** Use `--provider tenable` and set `--source-repository-url` to the verified HTTPS remote of the checkout or connected Cloud repository. See the [Tenable export and import guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/tenable.md).
- **Tenzai Test (local only).** Run `codex-security import tenzai TEST_ID --format json` with `TENZAI_SERVICE_ACCOUNT_TOKEN` to collect all findings from a Test. Save the array outside the checkout. Verify each finding belongs to this repository before importing with `--provider tenzai --to local` and a `--source-repository-url` matching a Git fetch remote. The import retains native code references and runtime evidence without guessing checkout locations. See the [Tenzai export and import guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/tenzai.md).
- **Apiiro risks (local only).** Save the SAST, OSS or secrets risk pages of one repository, then use `--provider apiiro --to local` and `--source-repository-url` for that repository. The URL must match the export and a Git fetch remote of the selected checkout. AI-triaged false-positive SAST risks are imported with `FalsePositive` as the scanner verdict, OSS license risks are left out and counted under `report.skipped` in JSON output, and secret previews are not stored. See the [Apiiro export and import guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/apiiro.md).
- **ModelScan (local only).** Import a saved JSON report with a checkout-relative input path. Use `--provider modelscan --to local` and set `--source-repository-url` to a Git fetch remote of the checkout containing the models. See the [ModelScan import guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/modelscan.md).

For CrowdStrike FCS CLI 4.x IaC reports, use `--provider crowdstrike --to local` and select the directory where FCS ran with `--repository`. It does not need to be a Git checkout, but each scanned file must be unchanged since the scan. Add `--source-repository-url` to record the repository; it must match a fetch remote when the directory is a Git checkout. For Cloud, run from the scanned Git checkout, use `--to cloud --repository CONNECTED_REPOSITORY --source-repository-url CLONE_URL`, and preview with `--dry-run`. Each detection must still match the checked-out file, and the checkout and Cloud destination must identify the same repository. [CrowdStrike import guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/crowdstrike.md)

For Endor and Snyk file imports, an explicit `--source-repository-url` must
agree with the selected Cloud repository or the checkout’s comparable Git
remotes even when the file omits its own repository URL.

In a terminal, `findings imported` groups Trivy and normalized Grype packages
by their primary advisory. CVE and GHSA IDs match regardless of case. When
the primary ID is ambiguous, the finding stays separate. Confirm the
consuming repository and build input before patching. If the scanner reports
no fix, investigate exposure and vendor guidance. JSON output preserves each
unassessed finding.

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

If processing deeply nested evidence exhausts the JavaScript call stack while
reading a finding ID or preparing a finding, the import stops before saving any
records from that batch. Previously saved records stay intact.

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

Check the scanner's exit status as well as the import's. For SARIF imports,
each run needs a `results` array, even when empty. A rules-only run without
`results` fails the entire import. Reports with `"runs": []` and `endorctl`
reports with a single run containing only the driver's `name` and
`semanticVersion` still import as `empty`.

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

Use `publish scan --help` for Linear and custom publication from saved scans. If
your installation has Cloud publication access, preview completed scans locally
before uploading them. The CSV input described below is for Cloud publication.

```bash
codex-security publish scan --to cloud --dry-run --json
codex-security publish scan --scan SCAN_ID_A --scan SCAN_ID_B \
  --to cloud --dry-run --json
```

The interactive picker starts with nothing selected; press Space to select and
Enter to submit. Find IDs with `scans list --json`. Select by full ID, unique
prefix of at least eight characters, or `latest` for the current worktree.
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

Select one completed scan by ID, prefix, `latest`, or directory. Omit the selector
for the picker. For all publication destinations, `latest` selects the most recent
completed scan in this worktree. Use an ID to select a scan from another worktree.
Live publication and `--skip-existing` require local history.
A directory-only dry run does not. If a finding has an attack chain, the
Linear description includes the linked CVEs and how they connect.

`--linear-project PROJECT_ID` selects a project. Existing scripts using the deprecated
`--project PROJECT_ID` spelling continue to work. Flags override
`CODEX_SECURITY_LINEAR_TEAM` and `CODEX_SECURITY_LINEAR_PROJECT`. Omit a flag
to use its environment default. Blank team or project IDs are rejected.
`--dry-run` previews titles offline. `--json` returns structured output.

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
state directory. For direct API publication the CLI saves the acknowledged
issue ID before fetching the issue key and URL. If that lookup fails, retry
with the API key and `--skip-existing` in the same state directory. For that
scan, occurrence, team and project, the CLI resumes the lookup. The issue
remains pending until the returned identity is verified and saved in history.
Both `publish check` and `--skip-existing --dry-run` count it as pending even
if an older issue for that finding was successfully recorded.
If Linear confirmed a create without a usable ID, reconcile the finding in
Linear before removing the pending record named in the diagnostic.

When the connected app provides an issue key only through the publication
handoff, the CLI warns you to verify the key in Linear. The publisher keeps
these keys in local history so a retry with `--skip-existing` can avoid
creating duplicate issues. The warning also appears in partial receipts
and when the CLI skips one of those keys on a later attempt. Older history
does not distinguish handoff-only keys.

By default, publishing a fully recorded scan again creates new issues.
Pending acknowledgments always resume verification. With `--skip-existing`,
the CLI also skips occurrences with a recorded success for the
same team and project. This includes issues the plugin created or reused.
The CLI checks local history only. Two concurrent publishers can create
duplicate issues before either receives an acknowledgment. After an interrupted
or concurrent run, check Linear for an existing issue before retrying. If the
publisher reports a replaced or missing handoff, review the recovery file at
the path in the diagnostic alongside the connector events. Verified issues may
already be recorded even when publication returns an indeterminate outcome.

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

## Review audit events

Review native CEF records from stdin, one record per line, or a version 1 JSON batch.
No event translation is required. The optional batch envelope groups related events
and supplies earlier records as context. Each observation must cite a new event from
its own group.

```sh
codex-security review-events --json < events.cef
codex-security review-events --screen-with-decisions --json < events.cef
codex-security review-events --json < batch.json
```

Use UTF-8 input. The CLI skips one optional byte order mark at the start of stdin
and reports the line number of invalid UTF-8. LF and CRLF both delimit CEF records.
The first `CEF:` marker after an optional syslog prefix must specify version 0 or 1.
The CLI checks the header fields, escapes and severity. It preserves the original
record, including the prefix and extensions, without validating the transport
or every extension. Try the [synthetic CEF examples](../../../examples/audit-events/README.md).

The optional envelope remains `{schemaVersion: 1, source, serviceContext?, groups}`.
Each group has a unique `id`, an `events` array of unchanged CEF strings, and an
optional `contextEvents` array of earlier strings. Raw CEF uses group `events` and
source `cef`; use the envelope for explicit source, grouping, and history.

CEF's event class ID identifies a type. Citations use `sha256:`
plus SHA-256 of the exact UTF-8 record, including its optional syslog prefix and
escaping but excluding the line terminator. Repeated identical records share an ID;
changing content or formatting changes it. The model receives parallel `eventReferences`
arrays. Citation IDs must be unique across new and historical events within a group.

The SDK accepts a CEF string, an array of CEF strings, or a version 1 envelope.
You can also supply a CloudTrail 1.x event, a CloudTrail export containing only
`Records`, or an OCSF 1.x.y event. A single event may include a `Records` extension.
CloudTrail citations use `eventID`. OCSF uses `metadata.uid` or a hash of recursively
key-sorted JSON when the UID is absent. Legacy custom events inside a group use `id`.

For JSON input, send one value per invocation with no duplicate keys.
The CLI rejects numbers that would change value when reserialized. Encode
precision-sensitive values as strings. Both the SDK and CLI reject records
matching both CloudTrail and OCSF, properties named `__proto__`, and integers
outside JavaScript's safe range.

By default each nonempty group gets one read-only Codex review using your configured Codex authentication, including a ChatGPT sign-in. **Decisions screening requires an OpenAI API key in `OPENAI_API_KEY`.** Signing in to Codex with ChatGPT alone cannot authenticate the Decisions API call. This applies to both single-batch and live reviews.

With `--screen-with-decisions`, the command sends each group's evidence and service context to the OpenAI Decisions API in a separate call, even when full reviews use a different Codex provider. The v1 screen uses `gpt-6-luna` and skips Codex only for a `routine` choice whose confidence meets or exceeds the cutoff. Set `--decisions-cutoff` to a number from 0 to 1 (default 0.95). Setting the cutoff alone leaves screening off. Uncertain or suspicious activity goes to Codex with the same evidence. Empty groups make no model calls.

For repeated reviews, select a trusted project file with `-c FILE` or `CODEX_SECURITY_PROJECT_CONFIG`. Explicit CLI options take precedence over the file.

```yaml
review_events:
  screen_with_decisions: true
  decisions_cutoff: 0.98
```

```sh
codex-security review-events -c review.yaml --json < batch.json
codex-security review-events -c review.yaml --decisions-cutoff 0.99 --json < batch.json
```

Results report the source and each group's `id`, `status` (`empty`, `screened`, or `reviewed`), `screening` (choice and confidence when screened), and `observations`. A full review can return zero observations. Each observation carries a `review` or `page` disposition, `rationale`, and supporting `eventIds`. A refusal, API failure, or invalid result fails the batch. Advance your collector's cursor only after persisting a successful review. The caller owns scheduling, deduplication, and pager delivery.

The TypeScript package exports the same operation and Zod schemas.

```ts
import {
  reviewSecurityEvents,
  securityEventInputSchema,
} from "@openai/codex-security";

const batch = securityEventInputSchema.parse(input);
const result = await reviewSecurityEvents(batch, {
  screenWithDecisions: true,
  decisionsCutoff: 0.98,
  cyberAccessProgram: "daybreak_blue",
});
```

To reuse a YAML file in the SDK, pass `(await loadProjectConfig("review.yaml")).reviewEvents` as the options argument. An explicit `decisionsCutoff` after spreading those options overrides the file.

### Follow a stream

Use `--live` to read UTF-8 CEF records, one per line, or JSONL on stdin. Each JSONL line can contain a CEF string, an array of CEF strings, or a version 1 batch. The CLI accepts LF and CRLF and skips one optional byte order mark at the start of the stream. Keep extension newlines escaped.

Live output uses JSONL. Apply filters or token limits downstream. The command rejects output transformations and non-JSON formats before reviewing events. Each review includes `firstLine` and `lastLine`, the inclusive one-based input lines covered by that result. The command starts emitting while the producer is still connected.

```sh
tail -n 0 -F review-batches.jsonl |
  codex-security review-events --live --batch-size 10 --max-wait-seconds 600
```

Flush after `--batch-size` records (positive integer, default 10) or `--max-wait-seconds` seconds from the first pending record (positive number, default 600), whichever comes first. Set 900 for a 15-minute window or 1 for `--batch-size` to review each line immediately. A source or service-context change flushes the prior window.

Each input line must pass validation on its own. Within one array or envelope, each group must have unique event IDs across new and historical events. Across compatible lines in the same window, the monitor combines events with the same group ID in source order. Identical copies count once, and new evidence takes precedence over historical copies. Conflicting copies fail the window.

The timer starts with the first pending input, and idle input makes no model calls. The wait controls collection time. A reviewer or output consumer can add latency. EOF flushes a partial window. A line received at or after the deadline belongs to the next window. The CLI emits the due window before reporting any error in that line.

Invalid UTF-8, an invalid record, or a model error ends the stream with a diagnostic on stderr and a nonzero exit status. An interrupt cancels the pending review. Previously emitted windows remain available. A replayable collector can map line positions to its own cursor, persist a result before acknowledging its last line, and replay the unacknowledged suffix after a restart. Line numbering starts over on each invocation.

```yaml
review_events:
  batch_size: 10
  max_wait_seconds: 600
  screen_with_decisions: true
  decisions_cutoff: 0.98
```

```ts
import {
  loadProjectConfig,
  monitorSecurityEvents,
} from "@openai/codex-security";

const { reviewEvents } = await loadProjectConfig("monitor.yaml");
for await (const review of monitorSecurityEvents(batches, {
  ...reviewEvents,
  batchSize: 10,
  maxWaitSeconds: 600,
  signal,
})) {
  await saveWindow(review);
}
```

The SDK pulls from an `AsyncIterable<SecurityEventInput>`. Use the same abort signal in a producer that can block on I/O. See the [runnable CEF examples](https://github.com/openai/codex-security/tree/main/examples/live-audit) for direct native CEF input and a static JSONL history example. No collector is included.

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

Each finding receives three independent classifications by default. Set
`--runs N` or SDK `classificationRuns` to an integer from 1 through 10 to change
the count. Reviews use the same report, rubric, and supplied context in separate
read-only turns, without tools or source inspection.

The most common normalized severity wins; ties go to the highest severity
(`critical` > `high` > `medium` > `low` > `informational`). Exclusion can win by
count but loses ties to assessed severities. The first answer matching the winner
supplies its label, rationale, confidence, and review trigger. If any requested
review fails or returns an invalid answer, that finding fails without saving a
partial vote or falling back to scanner severity.

Each uncached finding uses the requested number of model calls, even with the
built-in rubric. It requires the same Codex authentication and model access as
custom classification, and Codex retains usage for each turn. `--model` and
`--effort` override Codex's configured model and the default medium effort.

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
assessments only when evidence, rubric, context hashes, and classification run
count match. Failed or canceled runs keep completed work. The result and
checkpoint both record `classificationRuns`. Changing the count, or using an
older checkpoint without it, triggers a fresh classification.

Default-rubric assessments record `source: "rubric"` and a content hash. Former
inherited assessments without a rubric hash are reclassified on the next run.
Changing the bundled policy or switching between default and custom policies
also invalidates matching checkpoints. Older results remain readable. Publication
does not silently run a model.

Use `--reprocess` to replace assessments, including when only the model or effort
changes. If classifications overlap for the same scan, the last one to begin
checkpointing owns the selection. An earlier review gets an error if it tries
to save further votes or replace the JSON export. A successful run writes
`severity-classification.json`. Publication reads completed reviews from
the database. To resume an interrupted review, repeat the command without
`--reprocess`. Original findings and sealed artifacts remain unchanged.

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
Scans without this evidence, such as older scans and scans of checkouts that Git
could not identify, remain target-local. Removed worktrees retain
their recorded history; a reused checkout path does not inherit its previous
owner's history. Separately verified clones can still be compared explicitly,
but their finding histories remain separate. When comparing clone origins,
Git decodes percent escapes in SSH URLs and treats them literally in SCP paths.
For example, `ssh://example.test/team%2Frepo` matches `example.test:team/repo`.
The SCP path `example.test:team%2Frepo` names a different repository.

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
| `findings list --scan SCAN_ID`                        | Browse occurrences from one scan, including closed ones.                         |
| `findings show OCCURRENCE_ID`                         | Show an occurrence, its location, related findings and triage decision.          |
| `findings imported [REPOSITORY]`                      | Read locally imported, unassessed vendor evidence.                               |
| `findings false-positive OCCURRENCE_ID --reason TEXT` | Dismiss a finding while the reason applies.                                      |

By default, `findings list` returns all open findings for the repository.
Use `--all-repositories` for all saved repositories or `--scan` with an ID
or unique prefix for one run. Omit the repository argument with either option.
Narrow results with `--query TEXT`, `--severity LEVEL` or `--status open|closed`.
`--query` searches the displayed occurrence's title, summary and every recorded
source path, including paths omitted from the list. To search saved checkout
paths as well, use `--all-repositories`.
Filtered lists and explicit scan or all-repository views return a page of 20
by default. Use `--limit` for a smaller page and pass `nextOffset` to
`--offset` to continue. Repository views return at most 20 groups per page.
The per-scan view shows individual occurrences, including those outside the
`scans show` preview. Read the saved decision directly with
`findings show OCCURRENCE_ID --json` in `finding.triage.note`.

In an interactive terminal, `findings show OCCURRENCE_ID` previews the saved
validation method, outcome, evidence and limitations for that occurrence.
The preview can omit or shorten details. Check the scan's `report.md` when
available. A confirmed finding can be based on source review alone.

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

`scans show SCAN_ID --json` includes `rolloutSessions`. Each entry has a
`threadId` and a `parentThreadId` that is `null` when the parent is unknown.
History includes registered threads, scan-specific usage receipts and verified
descendants of dedicated scan sessions. A shared Desktop conversation can
contain other tasks, so its children need their own scan association.

When a scan completes, fails, or is canceled, local history retains the observed
IDs and links even if you replace the output directory or remove the receipts.
Older scans depend on the registrations and receipts still available.
To keep events, export `scans logs SCAN_ID --json` before the native logs expire.
Keep exports private because they can include prompts and source code.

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
the original custom prompt files for reruns.

For failed or canceled local Standard scans using the default validation
workflow, `scans show SCAN_ID` also shows the last phase reported directly by
the primary model, when available. In JSON, `progress.lastObservedPhase`
contains the reported `phase` and the time the SDK received it (`observedAt`).
The saved checkpoint supplies `progress.phase` and confirmed review counts.
Before the first review checkpoint, the file count describes scope only.

Use `scans list --scan-root DIR` to list scans under an output root. On Linux
the workbench uses Git and `/usr/bin/stat` to verify repository identity.
A fresh profile returns an empty list without creating a history database.

With `scans rerun` and `scans resume`, use `--json --filter-output findings`
or `--json --filter-output=findings` to print only the findings.

Run `codex-security scans rerun` with no ID to select the latest completed scan
in the current worktree. Omit the word `latest` for this command.
If only a related checkout has a completed scan, rerun shows its ID, path, and
revision. Pass that ID to run the saved recipe using the files currently at its
saved checkout and context paths. Reruns do not reload project files.
The bundled CLI can read a saved recipe by scan ID.

The readable scan recipe records your authentication choice. A separate private
replay profile stores explicit `openai_base_url`, `chatgpt_base_url`, and custom
`model_providers` settings, including any credentials written directly in
`http_headers`. It also retains explicit login restrictions, credential-store
selection, feature overrides omitted from the recipe, OpenTelemetry settings
(including exporter headers), and `shell_environment_policy` exclusions and
assignments. If you use `env_key` or `env_http_headers`, the profile stores
the variable names. Set those variables when you rerun or resume. Settings
inherited from a named file profile are reloaded from that file. If an older
scan omitted an override you need, start a new scan with the original settings.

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
rerun reports changes to the scan instructions or knowledge base.
`scans show` includes the saved scope, runtime and Deep Scan settings, instruction digest,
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
executable outside the checkouts.

Running scans omit turns that ended before registration. After completion,
saved logs keep the full launching and finishing turns, including the final
response, and omit later turns. Older completed scans without a recorded log
boundary retain the full history of their attributed sessions. The same
boundaries apply to logs attached with `feedback --include-logs`.

For scans on a local Windows drive, `scans logs --json` includes the primary
SDK activities whose paths required a checkout identity check under
`sessions[].observedActivities`. Each entry carries the live activity ID,
kind, status, and repository-relative paths. For workers, the saved tool call
is the source event, so its verified paths appear on the matching entry in
`events[].paths`. The original Codex event stays in `event`. Retaining the
scan's Codex home keeps these observations available after the checkout moves.
Older logs retain their original event data.

Codex may compress saved session logs to `.jsonl.zst`. Plain and compressed logs
work on all supported Node.js versions, including logs, feedback attachments,
usage accounting, and saved-session discovery for resume. A bundled decoder
reads concatenated frames and reports truncated streams as collection errors.

### Resuming an interrupted scan

```bash
codex-security scans list --scan-root /path/to/security-scans
codex-security scans resume SCAN_ID
```

The terminal list shows the full scan ID. After 24 hours without an update,
a `running` scan shows its last activity in the original timestamp format,
including compact timestamps from older scans. For a Standard or Deep Scan
with a saved launch recipe and its original session, the list also shows
the resume command to use after interruption.

The scan must still be `running`, with its original checkout, output directory,
and Codex session in the same state directory. Checkout identity, revision, and
contents must match. Completed, failed, and canceled scans need a rerun instead.

On Windows, keep the protected `.codex-security-resume` directory in the scan
output. It lets the workbench verify the original output even before the first
checkpoint. If an older scan stopped with an empty output, start a new scan with
`codex-security scans rerun SCAN_ID`.

New Windows Standard and Deep Scans also record the checkout's native volume and file ID
when the filesystem supplies them. Validation and remediation verify the same
checkout identity. If the workbench cannot verify an older scan, use
`codex-security scans rerun SCAN_ID` to start a new scan.

Resume keeps the scan ID, saved settings and instructions, completed workers, artifacts,
and accumulated cost. Before continuing model work, the CLI and SDK check the
paths and contents of the files selected by `model_instructions_file`,
`experimental_compact_prompt_file` and `model_catalog_json` for a Deep Scan.
Selecting a different path requires a new scan even if the file has identical
contents. To resume, restore the original setting and bytes. Older scans
check only the inputs they recorded. Reading a sealed result or finishing a
recorded budget stop requires no new model turn or input check.

A Standard scan continues in its original Codex session with
the same `--max-cost` limit and `--max-time` deadline. Only one CLI or SDK call
can run it at a time. If the connection fails after the session is saved, the CLI
prints the resume command. Work since the last checkpoint may need to be repeated.

If the CLI reports that `scan-manifest.json` does not match the canonical
manifest and offers a resume command, use it to have the original Standard
scan session save a fresh draft. The SDK validates and seals the draft.

Use `scans rerun` for canceled or failed scans, including authentication failures.
For custom validation, rerun with the original validation instructions.
Resume uses the saved alert sources and reviewer limit. For `--leads`,
resume checks the hashes of supplied SARIF files. With
`--include-dependencies`, Codex [resolves dependencies](#match-dependency-advisories)
again if needed. If you used `--dependency-source`, pass it again on
`scans resume` or `scans rerun`. Resume requires the same directories in
the same order. Use `scans rerun` after editing local package files because
resume does not check them for changes.

If Deep Scan recorded a cost stop but was interrupted while saving results,
`scans resume` finishes saving the findings and reports the original cost
limit failure without starting another model turn.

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
original producer version. When available, `scan.producer.instructionDigests`
in the manifest records the bundles selected at registration and by Deep workers
that started, including replacement workers on resume. Unsupported artifacts
are rejected without rewriting them.

For bulk scans, use [bulk recovery](#recovering-failed-or-interrupted-bulk-scans)
to update campaign receipts. Individual resume does not update `results.jsonl`.

### Matching saved scans

`scans compare [BEFORE] [AFTER]` defaults to the latest two completed scans.
With one ID, it compares that scan to the latest completed scan.
A cache miss can use the model and save its decisions. Use the same scan order
to reuse them. Reversing the order can replace saved matches.
Pass `--force` to recompute matches. If the saved comparison changes during
matching, the save fails unless you used `--force`.

`scans compare --skip-model` uses finding IDs and saved matches without calling
a model or saving new decisions. Omit `--force`, `--model`, and `--effort`.
Without a saved match, a changed ID can make one issue appear as both `new` and
`not_observed`. A reused ID can make distinct issues look `persisting`.
When a lead or a confirmed match to a lead shares an ID with another caller,
matching also considers the reported root controls, or all source locations
if none are labeled as controls. This also applies to the original ID a lead
retains before any confirmed match. Separate confirmed matches take precedence
when callers exchange lines. The reviewer can see more prior
locations, and a moved caller or changed ID may need another model comparison.
To revisit previously saved matches, use `--force`.

The older `scans match BEFORE AFTER` spelling is also supported.
Use `scans match --all` to match completed scans in this repository generation, including linked worktrees.
The SDK accepts matching plans with inline findings and asks compatible workbenches to send each scan’s findings once.
If another process saves a pair while `scans match --all` runs without `--force`,
the current batch stops without overwriting it. Rerun the command to match the remaining pairs.
Comparisons classify findings as new, persisting, reopened, not observed, resolved,
or unknown. An absent finding in the later scope is not observed; absence alone
does not verify remediation. For `resolved`, every earlier occurrence must have
an already-fixed decision with a verification note for the exact Git commit
scanned. The sealed review must cover all affected locations in that commit.
Excluded paths and uncertain matches remain `unknown`. Deferred work, a dirty
snapshot, missing Git objects or older records without verification evidence
leave an otherwise covered absence `not_observed`. This also applies if the
commit removed an affected file or if the run only imported or investigated
supplied leads or used mock data. Verification does not carry over to a
descendant commit, even if the files are unchanged. To verify a later commit,
use the plugin's `set_codex_security_finding_triage` tool with
`closeReason: "already_fixed"`, its full commit ID in `fixedRevision`, and a
`note` describing how you checked the fix there. Older inline reviews may lack
the saved follow-up state needed to establish coverage. Run a fresh scan in
that case.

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

### Export selected HackerOne reports

Use `hackerone export` to save selected fields from 1–100 distinct reports in
one program. Set `HACKERONE_API_USERNAME` to the Customer API token identifier
and `HACKERONE_API_TOKEN` to its value in the command environment. Use a token
authorized to read the selected reports. Keep credentials out of command arguments.

```sh
codex-security hackerone export --program-id 11 --report-ids 7101,7102 --output reports.json
```

On success, the command prints the report count and file path. It checks every
report and program ID before publishing the file. If a report is unavailable
or invalid, the command leaves no partial export.

Choose a new file in an existing directory you control on a filesystem that
supports hard links. The command rejects existing files and directory links
inside the checkout. On Windows, it uses Windows PowerShell to create a private
staging directory. The export stops if private permissions are unavailable.

The file contains the IDs, title, state and available severity, timestamps,
CVEs and scope metadata. It omits report bodies, reporter identity fields,
attachments and API credentials. **Titles are copied verbatim** and may contain
personal or sensitive information. Review the file before sharing it.

If your import UI supplied a capture ticket before collection, use
`--capture PATH` with a regular UTF-8 file containing just that ticket. The CLI
includes the ticket in the local export for the importer to verify. It does
not upload the file.

### Export findings

To save a completed scan's findings as SARIF, run:

```bash
codex-security export /path/to/scan-results --output results.sarif
```

Replace `/path/to/scan-results` with the results directory printed by `scan`.
The command writes `results.sarif` in the current directory. The output directory
must already exist.

SARIF is the default format, and `./results.sarif` is the default output path.
Use `--export-format` to select `json`, `csv`, `html`, or `servicenow-avit`.
An existing default output file is preserved. Pass `--output FILE` to choose
a filename or explicitly replace it. Use `--output -` to pipe the complete
artifact. Response filters, token controls, and `--full-output` require a
command that returns a formatted response.

Supply a sealed scan directory to verify and pipe its original `findings.json`
bytes to stdout. On Linux, file verification uses `/proc/self/fd`.

```bash
codex-security export /path/to/scan-results --export-format json --output -
```

You can also pipe CSV, HTML, ServiceNow AVIT CSV, or SARIF from the scan directory.
For ServiceNow AVIT, supply `--avit-template FILE`. For SARIF, use
`--source-root` to resolve source files. Exports by ID require verified saved
artifacts. Selecting the latest scan also requires a repository lookup.

To select a saved scan by its ID and export JSON, run:

```bash
codex-security export --scan SCAN_ID --export-format json --output findings.json
```

Replace `SCAN_ID` with the ID printed by `scan`. If you omit both the results
directory and `--scan`, `export` uses the current repository's latest completed
scan.

When a scan records deferred review items, JSON, CSV, HTML, and ServiceNow AVIT
exports print the count to stderr. HTML and SARIF include deferred review
warnings in the report.
For older results, select the saved scan by ID so the exporter can use the
review stored in local history. A copied results directory may lack the count.

For scans created by `cs scan import`, HTML and SARIF warn that no security
analysis was performed and coverage is unknown, even if the file had no findings.

JSON preserves the saved findings. CSV marks them open, omits local triage state,
and retains distinct occurrence IDs. It escapes spreadsheet-formula prefixes and
leading apostrophes; import removes the escape. Use JSON to recover ambiguous
apostrophes from older CSV exports.

For offline review, run `codex-security export --scan SCAN_ID --export-format html`
and open `./findings.html`. This self-contained snapshot includes informational
findings, warnings, and available details of deferred work. Expand a finding
for locations and remediation. Check the workbench for current triage.
If lead review stopped early, HTML and SARIF include a warning even when
the Standard scan completed.

For SARIF, `--source-root` adds source-line fingerprints that help tools match
findings across scans. Before changing the scanned files or applying patches,
run the export from the scanned repository's root:

```bash
codex-security export /path/to/scan-results --source-root . --output results.sarif
```

The `.` selects the current directory as the source root. Its source files must
be unchanged since the scan. `--source-root` is supported only for SARIF.
Locations inside Git or Subversion metadata remain in the report without a
source-line fingerprint. On Windows this also applies to unsafe components such
as stream or reserved device names.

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
marks shortened text. If a finding has multiple attack chains, Technical
details lists each chain's steps before explaining how they connect. If the
field is too short, the CLI directs you to the full scan report.
Other template columns keep their original values.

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

The CLI and SDK can print threat models from results directories.
This includes policy drafts and
historical Markdown. For sealed scans, they verify the indexed artifacts and
render the manifest model even if `threatmodel.md` is missing or stale.

```bash
codex-security export /path/to/scan-results --artifact threat-model --output -
```

To print a policy workflow's saved threat model, pass its results directory and
`--output -`:

```bash
codex-security export /path/to/policy-results --artifact threat-model --output -
```

`--output -` emits only artifact content, with diagnostics on stderr. Markdown,
CSV, and HTML stdout cannot combine with JSON command output. To use an exported
threat model as scan input, pass it with `--knowledge-base` even if you saved
it in the checkout.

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

Use `artifact: "findings"` with `format: "csv" | "html" | "json" | "sarif"` for findings.
Only SARIF exports accept `sourceRoot` to compute source-line fingerprints.
For ServiceNow, use `format: "servicenow-avit"` and set `avitTemplate` to the
path of the application's populated CSV template.
`output: "-"` streams stdout and returns null path/provenance. `signal` cancels the export.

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

JSON scans have no interactive controls. `login` and `logout` reject `--json`.
Use `validate --format json` for a [validation report](validation.md#automate-checks)
or `validate --output-schema FILE` for a [custom JSON assessment](validation.md#use-a-custom-output-schema).
For GitHub Actions setup, see the
[Action guide](https://github.com/openai/codex-security/blob/main/github-action/README.md)
or the [Bedrock workflow](https://github.com/openai/codex-security/blob/main/examples/github-actions/README.md).

### Local pre-commit checks

The generated hook scans the repository root (`--path .`) before the first
commit and uses `--working-tree` once a base commit exists. It blocks the
commit on scan failure or findings at or above its threshold (`high` by
default). The hook checks staged paths for unstaged changes, including missing
files and untracked replacements for staged deletions. If Git reports such a
change, stage or stash the remaining edits to that path and retry. Unstaged
changes to other paths can still be scanned.

The hook checks the index Git prepared for the commit, including `-a`,
`--only` and alternate indexes. It verifies staged files in a private index,
including files marked `assume-unchanged` or `skip-worktree`. The scan uses
the normal working tree and may include edits outside a partial commit.
Rerun `install-hook` to update earlier generated hooks.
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

<a id="validate-and-patch-findings"></a>

## Validate findings, CVEs and packages

Use [`cs validate`](validation.md) in a Git checkout to check a claim against
the current commit. Pass text or a file for your own code, an exact CVE ID
for one advisory, or `--package` for a dependency.

```sh
cs validate findings.json --format md
cs validate CVE-2019-10744
cs validate --package npm:lodash
```

The [validation guide](validation.md#quickstart) covers supplied package
descriptions, [scope and evidence](validation.md#set-the-scope-and-evidence-sources),
[captured stacks](validation.md#captured-stacks) and [reports](validation.md#read-a-report).

<a id="structured-validation-example"></a>

For a caller-defined JSON response, see the
[output schema example](validation.md#use-a-custom-output-schema).
For saved occurrences, use [`validate --scan`](#host-side-validation-providers).
If you run your own agent, use [`validate --records`](validate-records.md)
for first-party findings or [`validate session`](#experimental-dependency-validation-sessions)
for dependencies.

<a id="experimental-hosted-dependency-investigations"></a>

### Experimental dependency validation sessions

Use `cs validate session` to let your agent investigate a dependency one
step at a time. The CLI saves progress in a SQLite file. Give your agent
the bundled instructions with `cs validate session skill`.
Replace `checkout` with your repository path.

```sh
cs validate session skill > SKILL.md
cs validate session init CVE-2019-10744 --repo checkout --state run.sqlite
cs validate session next --state run.sqlite
```

To resume a session, use `next` with the same state file.
The [session guide](validation-session.md)
shows how to record evidence and export a report.

## Patch existing findings

Both `patch` and `verify-fix` accept [a file or literal text](validation.md#pass-text-or-files)
in the current directory. Patching by saved finding or occurrence ID selects
the original repository. Each ID must match an open finding that meets any
`--severity` threshold. If any ID is excluded, `patch` exits with code 2
before editing files. Basic patching also works in ordinary directories
and Git worktrees before their first commit. Directory change tracking
excludes `.git` and `.svn` metadata.

For a checked-in credential, `patch --create-pr` can publish a verified code
change while rotation is pending. Removing the literal leaves earlier copies
intact. Follow the [credential owner steps](#checked-in-credentials) separately.

```bash
codex-security patch OCCURRENCE_ID
codex-security patch --scan SCAN_ID --severity high --json
codex-security patch --scan SCAN_ID --assess-patch-risk --create-pr
```

Pass saved IDs separately from descriptions and files. To use an ID as literal
text, prefix it with `text:`, for example `text:occ_example`. To read a file
named `occ_example`, use `./occ_example`.

If recovery updates a failed scan while `patch` or `verify-fix` reads its
finding pages, the command stops before acting on a mixed set of findings.
Retry the command after recovery finishes.

When the selected provider requires stored OpenAI credentials, the patch worker
checks the account after provider routing and before a standard patch or
multi-pass solver starts. API-key runs skip this check.
If the session expires, run `codex-security login` and retry the same patch
command from that checkout. Failed patches include the worker's diagnostic
when available.

`patch --scan latest` and `verify-fix --scan latest` select the most recent
completed scan in the current worktree. If only another worktree has a
completed scan, `scans show latest` can display it, but patch and verification
stop. Pass `--scan SCAN_ID` to use that scan's saved checkout.

Use `--json` with saved findings, text or files. Standard mode saves a Codex
desktop task per finding. Saved-scan patching and verification use the sealed
evidence and skip findings closed in triage. See [model selection](#choose-a-patch-model).

#### Choose a patch mode

`patch` defaults to `--mode standard`. `scan --patch` always uses standard
mode. Standard mode supports subdirectories of Git checkouts and linked
worktrees. Before staging a snapshot, it checks that Git uses the enclosing
checkout's `.git` metadata. It refuses paths inside Git metadata.
For [multi-pass patching](../../../docs/multi-pass.md), run from a Git
checkout root or select a saved finding targeting one.

```bash
codex-security patch --scan SCAN_ID --mode multi-pass --candidates 2 --max-rounds 2 --json
```

These flags customize `--mode multi-pass` (serial by default).

- `--candidates N` selects parallel routing with N initial solvers, even for `1`.
- `--allow-no-patch` enables judge-confirmed existing fixes. Requires
  `--candidates` and defaults off.
- `--max-rounds N` limits rounds per finding (default `3`).

Counts must be positive integers. Larger values increase model usage.
Validation and sandbox flags require standard mode.

For one multi-pass finding without `--create-pr`, start with a clean checkout
and leave it unchanged during the run. The CLI pins `HEAD` and skips
working-tree snapshots. Candidates start from that commit, excluding local
edits. The CLI checks the winning patch's paths before and after application,
including added and deleted files. Before reporting `already_fixed`, the CLI
checks all tracked files against `HEAD`. Batches and `--create-pr` still take
working-tree snapshots.

Multi-pass snapshots, role checkouts and patch application honor Git's
`core.autocrlf` setting. Changing it starts a new checkpoint.
Publication snapshots and checks for an existing fix use Git LFS pointer
identities for tracked assets when the checkout uses the standard LFS filter.
An unchanged hydrated asset stays on disk. The publication review sees its
pointer. These comparisons do not run checkout filter commands.

For each finding, `--candidates N` creates at most N candidate checkouts
across all rounds. Export, three independent read-only reviews per patch,
and judging reuse those checkouts. A later round reuses the selected
checkout or restores one to the base after rejection. Earlier patches
remain available as diffs.

With `--json`, each entry in `patches` reports one outcome.

- `accepted` applies the best reviewed patch regardless of score and permits
  risk assessment and publication. See the [scoring rubric](../../../plugins/codex-security/multi-pass/prompt/scoring/latest.txt)
  to interpret `score` and `feedback`.
- `already_fixed` gives the judge’s explanation and solver checks without a
  score or edits. If every finding is already fixed, the CLI exits 0 with
  `applied: false` and skips assessment and publication.
- `failed` means no solver proposed a patch and the judge could not confirm
  an existing fix. The CLI continues and exits nonzero.

Each entry lists that step’s files. The total counts net changes. After
the last accepted patch, the CLI rechecks each earlier `accepted` and
`already_fixed` finding on the final tree. If a saved-scan PR omits local
edits present during review, the CLI rechecks every accepted and existing
fix on the tree to publish. Each recheck uses one additional `verify-fix`
turn. A failed or inconclusive check blocks publication, returns a nonzero
exit code and still reports `applied: true`.

#### Coordinate a resumable patch

If you supply the agents, run `cs patch run skill` for the
[workflow and example input](hosted-multi-pass-patch/SKILL.md). The CLI
[exports a reviewed diff](hosted-remediation.md#resumable-patches) without
applying it. To pass `run` as the first literal issue, use `cs patch -- run`.

#### Standard patch

Run standard patches (including `scan --patch`) from a Codex Security
installation outside the checkout, for example a global npm installation.
Keep Codex and the CLI runtime outside any other worker-writable roots,
including temporary directories when enabled. Use independent copies of
installed files if the checkout shares dependencies through hardlinks.
The CLI loads the requested publication verifier and patch-risk helpers
before the first patch turn, but a write through a hardlink still changes
the installation on disk.

For a Git checkout, keep Git and its helper directory outside every
directory the patch worker can write to. If the CLI reports that Git
is unavailable on a trusted `PATH`, add the directory containing a
separate Git installation to `PATH`. Check that links along the path
are also outside the worker's writable directories.

If the CLI rejects the helper directory, unset `GIT_EXEC_PATH` and
run `git --exec-path` with that installation to locate its helpers.
If you need the override, set it to a single absolute directory. Both
the installed helper directory and the override must pass the check.

Standard patches request Codex's built-in workspace-write policy. The
CLI stops if the thread has a different active permission profile,
because the patch policy cannot preserve that profile's restrictions.

Before each turn, the CLI checks the writable directories and passes the
same policy to sandbox preflight and the patch worker. The first finding
sets the maximum write access for the batch. Later findings can use fewer
roots. If a later turn would gain a new root or enable shared `/tmp`
writes, the CLI stops before that turn. Review your settings and start a
new batch if you need more access.

Keep the launching and credential homes and operator configuration files
outside all writable roots, including shared `/tmp` when enabled. This
also applies to links and their targets. Use separate
directories with direct paths. The CLI rejects symlink redirects and
nested workspace grants. Keep paths stable and check mount aliases
separately. When enabled, Unix `/tmp` retains Codex's shared-directory
protections. The CLI omits a temporary grant that contains another
writable directory, such as `/tmp` when patching `/tmp/project`.

Temporary environment variables do not grant additional write access.
On Windows, the patch can write only in its workspace and configured
writable directories. If a tool needs writable temporary storage, create
a dedicated directory and include its absolute path in
`sandbox_workspace_write.writable_roots` in your Codex user configuration.
Even a trusted repository cannot add writable roots or enable shared
`/tmp` writes in its project configuration.
Set `TEMP` and `TMP` on Windows or `TMPDIR` on Unix to that directory.
Managed policies can restrict additional grants.

With a stored login, the worker uses the private credential home's
writable roots. An extra root listed only in the launching user's
`CODEX_HOME/config.toml` is not forwarded. For standalone patches,
configure extra roots in the private home. Scans can rewrite that
configuration.

For `scan --patch`, keep the CLI's temporary directory outside the checkout.
The scan rejects a host temporary directory inside the checkout. If a
validation command needs writable temporary storage, the CLI instructs
the patch worker to create a unique workspace subdirectory, use it only
for the command and clean it up afterward. This requires no extra grant.
For example, the worker can run an authorized Go test on Unix with

```sh
(
  scratch=$(mktemp -d "$PWD/.patch-XXXXXXXX") || exit 1
  trap 'rm -rf -- "$scratch"' EXIT
  TMPDIR="$scratch" go test ./...
)
```

On Windows the worker can use a fresh PowerShell process for the check.

```powershell
$scratch = New-Item -ItemType Directory -Name ([guid]::NewGuid().ToString()) -ErrorAction Stop
try {
  $env:TEMP = $env:TMP = $scratch.FullName
  go test ./...
  exit $LASTEXITCODE
} finally {
  Remove-Item -LiteralPath $scratch.FullName -Recurse -Force
}
```

Standard patches require the native Codex distribution bundled with Codex
Security. A `CODEX_CLI_PATH` override must resolve to that executable,
directly or through its npm launcher. The CLI runs the native executable
for each finding and for subsequent verification. Unset the override if
you use a custom wrapper or a separate Codex installation.

On Windows, patches use the elevated sandbox by default. Standalone patches
with stored logins also honor a backend set only in the private credential
home. Scans rewrite that configuration, so set the backend in your regular
Codex configuration to apply it to `scan --patch` as well.

With `--external-sandbox`, the container must protect the installation,
configuration files and private launch directory and enforce write limits
throughout the batch.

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
For supplied issues in standard mode, the assessment and file list cover
changes under the current directory and use paths relative to the Git root.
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
If a saved finding reports no change after editing files, or reports a verified
patch without naming any files, the command exits with code 2 before assessment
or publication. For local patches, every file listed in a verified result must
have changed during that finding's patch turn. A mismatch also exits with code 2
and leaves the finding unresolved. Inspect the local edits before retrying.

When a later patch edits the same file, the CLI rechecks the earlier finding
against the final checkout. Restoring the original content, failing to report
an overlapping edit, or failing the final check leaves the earlier finding
unresolved and prevents publication.

Patching first checks that its sandbox can start. Failure reports
`SANDBOX_UNAVAILABLE`; no file changes from the task reports `NO_PATCH_APPLIED`.
Results list `applied`, `filesChanged`, and `files`, excluding preexisting edits.
File changes alone do not prove a fix. Saved findings require a verified result.
If a saved-finding patch fails or is interrupted, `patch --scan --json` keeps
completed patches. With `--full-output`, JSON and JSONL keep these results
under `data` alongside `ok: false` and `error`. The final comparison includes
unfinished edits in `files`. If the comparison cannot finish, the result omits
`applied`, `filesChanged`, and `files`. Inspect the working tree before retrying.
For supplied issues, output controls such as `--token-count`, `--full-output`
and `--filter-output` apply to a single result with the model text in `report`.

Pass `--external-sandbox` and `--create-pr` as bare flags or use `=true`
or `=false`. A separate `true` or `false` after either flag is rejected.
Use `text:false` for a literal issue or `./false` for a path named `false`.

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
While editing, Enter saves and Esc discards the edit. Press `q` in the browser to skip patching.
Ctrl+C interrupts review with exit status 130, including while editing, and
keeps the saved scan results. `--create-pr` starts the draft pull or merge request
checkbox checked. Press `r` to toggle it. Enter in the browser applies the
current selection and checkbox state. Selecting none skips patching.
Patch results are `verified`, `no_change`, `blocked`, or
`failed`. Verified/already-fixed findings no longer fail the severity threshold.
A blocked or failed result must explain why. A missing or blank explanation
counts as a failed patch (exit code 2).

### Choose a patch model

Use `--model` to choose a model for the whole run. You can also set the
`model` key with `--codex`. With the built-in OpenAI provider, the default
depends on the patch mode.

- **Standard mode** prefers `gpt-6.2-astra` for `patch` and the patch step
  of `scan --patch`. If the CLI can't confirm access for your login or API
  project, reasoning effort and Cyber access program, it keeps the configured
  model (default `gpt-5.6-sol`). The CLI prints the model, effort and reason
  on stderr and uses that model for the batch and `--assess-patch-risk`.
  Discovery and validation keep their usual settings.
- **Multi-pass mode** defaults to `gpt-6-sol` for every role. Use
  `--solver-model`, `--reviewer-model` and `--judge-model` to override the
  shared model by role. All three reviewers use the same model. Changing a
  role's model starts a new checkpoint.

For **Daybreak Red**, we recommend GPT-6.3 Astra for multi-pass solvers
and GPT-6 Astra for reviewers and judges.

```bash
codex-security patch finding.md --mode multi-pass \
  --solver-model gpt-6.3-astra \
  --reviewer-model gpt-6-astra \
  --judge-model gpt-6-astra
```

With the built-in OpenAI provider, local `patch` commands use their own
credentials and Daybreak settings. When Daybreak is unset, they check the
configured model's catalog for Daybreak Blue before choosing a compatible
patch model. They request Standard if Blue is absent or catalog metadata
is missing. A Red-only model requires explicit opt-in with
`--codex daybreak=true`. Use `--codex daybreak=false` to request Standard.
This applies to issue text, files, URLs, finding IDs, saved scans and Linear
issues in both patch modes, including reviews and risk assessments.
As with scans, API keys require Cyber access program forwarding for automatic
selection. Multi-pass runs with this default start a new checkpoint if the
previous checkpoint used the old Standard default.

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

For `scan --patch`, a model set in the scan's project file or selected profile
also applies to both steps, even when it matches the scan default. Setting
`--effort` alone leaves automatic model selection enabled.

```bash
# Let the CLI choose a model for each step.
codex-security scan . --patch

# Pin the same model for both steps.
codex-security scan . --patch --model gpt-5.6-sol

# Use automatic program selection with saved findings or an issue description.
codex-security patch --scan SCAN_ID
codex-security patch OCCURRENCE_ID
codex-security patch "Bind the title parameter in the public catalog query"

# Request Standard for this patch.
codex-security patch --scan SCAN_ID --codex daybreak=false
```

To use different models for scanning and patching, run the commands
separately. Replace `SCAN_ID` with the completed scan's ID.

```bash
codex-security scan . --model gpt-5.6-sol
codex-security patch --scan SCAN_ID --model gpt-6.2-astra
```

Custom providers, the [SDK](sdk.md#generate-and-verify-a-patch) and the
[multi-pass skill](../../../plugins/codex-security/skills/fix-finding-multipass/SKILL.md#model-setup)
have their own model settings.

### Create or resume a draft pull request

`--create-pr` commits generated patch files and opens a draft GitHub PR with `gh`
or a GitLab merge request with `glab`. Authenticate the appropriate CLI first.
Use a single push URL for `origin`. Publication rejects ambiguous remote URLs
before review lookup. This includes SSH URLs with encoded slashes in the
authority, bracketed logins in SSH and SCP remotes, and HTTPS URLs with
backslashes or multiple literal `@` signs in the authority. SCP paths must
be literal project paths without URL escapes, query strings, fragments, or
dot segments. Bracketed IPv6 hosts are supported. HTTP credentials in the
Git remote stay out of the project arguments passed to `gh` and `glab`.

GitHub lookup and draft creation both use the push host and repository.
The GitHub API host, including any custom HTTPS
port, must match the fetch URL or be explicitly selected with `GH_HOST` or a
host-qualified `GH_REPO`. If you set `GH_HOST`, it must match the push host
and HTTPS port even if `GH_REPO` also specifies a host. Use `github.com` as
the API host for GitHub's `ssh.github.com` SSH endpoint. Push hosts starting
with `www.` are rejected because `gh` removes that prefix.

For GitHub Enterprise Server, if `GH_ENTERPRISE_TOKEN` or
`GITHUB_ENTERPRISE_TOKEN` is set, explicitly select the host with `GH_HOST`
or `GH_REPO=HOST/OWNER/REPO`. This is required even when the fetch and push
hosts match. This token check does not apply to `github.com` or `*.ghe.com`
on the default HTTPS port.

To send a draft from a fork to an upstream repository, configure `origin`
to fetch from the upstream and push to the fork
on the same host. Set `GH_REPO` to the upstream repository. An unrelated
`GH_REPO` stops publication before a push. An open review for the same source
branch at another commit also stops publication.

If GitHub or GitLab returns a full page of 100 reviews for the branch, an
older open review may be missing. The CLI can recover a review for the exact
commit on that page. Otherwise it stops before pushing. Check the remaining
reviews before publishing the saved commit manually.

The `origin` push URL selects GitLab.com, including SSH and subgroup projects.
For self-hosted GitLab, set `GITLAB_HOST` to that host and authenticate with
`glab auth login --hostname HOST`. `GITLAB_URI` and `GL_HOST` are fallback aliases.
GitLab merge requests stay within the origin project; a fork merge request with
the same branch name is not reused. GitLab descriptions display the report in a
blockquote so report text cannot execute quick actions. The report contents,
including code, HTML, and math, retain their original text.

```bash
GITLAB_HOST=gitlab.example.com codex-security patch --scan SCAN_ID --create-pr
```

Both providers return `pullRequest: { branch, url }` and reuse existing
reviews only for the same project and commit. Supplied issues, including
Linear imports, require a clean working tree and index.

Standard mode honors Git commit signing settings. During patch publication,
local Git commands omit named credential environment variables, including
`GOOGLE_APPLICATION_CREDENTIALS` and AWS session credentials. If your signer
needs them, `--create-pr` can stop on the patch branch with the edits available.
Review the working tree, staging, Git configuration, hooks, and filters before
using a trusted environment with signing credentials. Stage any new patch
files, then run
`git commit --only -S -- PATH...` with the reviewed paths. Push the signed commit
and open the draft manually. A failed signing attempt leaves no `--resume-pr`
receipt.

Standard mode publishes only changes verified in the same turn as the saved
finding. If the tree to publish differs from a finding's reviewed tree, the
CLI checks that finding again in an isolated checkout. It rechecks every
finding if ignored files or populated submodules were present at the start
or after any patch turn. These checks include `no_change` findings when the
PR contains other fixes.

The check uses one extra `verify-fix` turn per batch of affected findings.
Installed dependencies and build caches can trigger this cost even when
unrelated to the fix. Submodules remain uninitialized in the checkout.
If the verifier cannot confirm every fix, the CLI keeps the local edits and
stops before creating the commit.

Both patch modes skip Git hooks and filesystem monitors during local snapshots
and commits. Run required checks separately. If Git needs a custom clean
filter, the local operation can fail. Snapshots compare hydrated Git LFS files
without running LFS filters or extensions. If the patch adds or modifies an LFS
file, `--create-pr` stops before creating a branch or commit and keeps the
edits. Review and stage the patch with Git LFS, then commit and push it
manually. Automatic pushes retain normal authentication and pre-push hooks.

Multi-pass commits only accepted changes with `git commit-tree`.

Assessment and publication use the same Git tree. If selected files have
prior edits or change during assessment, the CLI leaves the patch for review.
If concurrent staging prevents an index update, the CLI preserves that staging
and reports the conflict.

Before patching, the CLI records the selected Git checkout for assessment and
publication. For `--create-pr`, it also records the effective `origin` fetch URL,
the push URL, and the GitHub or GitLab host and repository overrides. If those
selections change, the CLI stops and leaves local edits available for review.
Keep the selected directory in place until the command finishes. If the CLI
cannot resolve the publication destination, it leaves the edits on the current
branch without creating a commit or a retry receipt.

After cancellation or failure, run the printed `patch --resume-pr BRANCH` in
the same repository if a receipt was saved. It reuses the commit and rejects
changed branches. New commits save a digest of the checkout and publication
settings in the local branch configuration. Restore those settings before
retrying. If a GitHub receipt was saved without `GH_HOST`, you can add
`GH_HOST` with the original push host and HTTPS port to confirm the destination.
Leave `GH_REPO` and all other publication settings unchanged. Older commits
without a digest use the current settings.

### Patch Linear issues

Repeat `--linear-issue ISSUE` for specific IDs or URLs. By default,
`--linear-project "PROJECT"` skips completed, canceled and duplicate issues.
Set a top-level `state` in the native JSON filter to replace that default.
For example, `--linear-filter '{"state":{"type":{"eq":"duplicate"}}}'`
selects only duplicates.

Use `CODEX_SECURITY_LINEAR_API_KEY` or `LINEAR_API_KEY` for an API key, or
`LINEAR_ACCESS_TOKEN` for OAuth. Prefer environment variables over
`--linear-api-key`. Intake is read-only, includes comments, and keeps Linear
credentials out of the patch subprocess. URLs must match the selected workspace.

## Verify fixes

`verify-fix` checks fixes in a read-only sandbox. It accepts descriptions, saved
finding IDs, `--scan`, and the Linear issue/project selectors above. Explicitly
filter for completed Linear issues to check a finished backlog.

Each saved ID you supply must match an open finding that meets any
`--severity` threshold. Otherwise the command exits with code 2 before
verification starts. With `--scan` alone or a severity filter and no IDs,
an empty selection succeeds without running a check.

Local verification checks the configured model's catalog using the current
sign-in. With the built-in OpenAI provider, it requests Daybreak Blue when
available and Standard when Blue is unavailable or cannot be verified. A
Red-only model requires explicit opt-in. Use `--codex daybreak=false` to
request Standard. Verification keeps its configured model and read-only sandbox.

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

Results include evidence and a `fixed`, `still_vulnerable`, or `inconclusive`
status. Without output options, the CLI prints each finding's verdict and
evidence. Output formats, field selection, and token controls use the structured
result containing `repository`, optional `scanId`, and `results`. Exit codes
are `0` when all findings are fixed, `1` when any remain vulnerable, and `2` for
inconclusive or failed checks.

For a credential exposure, `fixed` can describe the repaired disclosure path.
It does not confirm rotation. When verifying retirement itself, include issuer
or owner confirmation in the finding without including the credential value.
Missing evidence of retirement makes that check `inconclusive`.

With `--json` or `--format jsonl`, authentication and execution failures return
`status: "failed"`, `code: "VERIFICATION_FAILED"`, and `message`. With
`--full-output`, these failures use an `ok: false` error envelope. If a saved
selection exceeds one request, the CLI sends the failure message only to the
structured output. With `--token-count`, `--token-limit`, or `--token-offset`,
stderr also carries the diagnostic so it remains available alongside a count
or a partial result. Other formats report failures on stderr. Interruptions
retain exit codes `130` and `143` without a result.

## Command discovery and integrations

`codex-security --help` lists task groups and shared output and agent options.
Use a command's help for its inputs and supported output formats. `import --help`
also helps you choose between a live collector, a saved scanner report, and a
Codex Security CSV or JSON export.

Use `--llms` for the command manifest, `--llms-full` for argument details, and
`scan --schema --format json` for the scan schema. Both the manifests and shell
completion include `scan import` alongside `scan [repository]`. Generate a
completion script with `completions bash|fish|nushell|zsh`. Add `--json` to return
it as a JSON string. When an omitted command or subcommand displays help, `--json`
returns the menu text, or puts it in `data` with `--full-output`.

`skills add` syncs generated CLI command guidance; it does not install the full
Codex Security plugin. `mcp add` registers the CLI as an MCP server. It exposes
only the read-only `info` tool because the transport cannot cancel scans.
For the plugin's scan, triage, patch, and verification workflows, see the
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
--agent cursor` writes Cursor's project configuration. Resolved configuration
paths must be valid UTF-8. Project links must resolve inside the project.
In user scope, Codex detection and registration use `CODEX_HOME` when set.
Amp supports user registration only.

Call `info` over MCP with `"arguments": {}`. Remove `config` and `c` from existing
calls. The server ignores both keys. To select a project file, set
`CODEX_SECURITY_PROJECT_CONFIG` to the file's absolute path in the server's
environment and restart the server. Check `result.structuredContent.configuration.path`
in the response to confirm the selection. Without that variable, the server
loads no project file. On the command line, `cs info --config FILE` and
`cs info -c FILE` still override the environment setting.

By default, `mcp add` stores absolute paths to the current runtime and CLI
with the argument `--mcp`. Clients use that installation regardless of their
working directory. Use a persistent installation for long-lived registrations.
A temporary installation such as an `npx` cache may be removed.

To update an earlier registration, run `mcp add` again with the same scope and
client selection. Repeat this if the runtime or CLI moves. Review any custom
settings on that server entry before replacing it. Codex and Amp settings
files must be valid UTF-8. JSON settings must have unique keys in each object.
For project registration in Claude Code or Copilot CLI, put existing servers
under `mcpServers` before running the command. For Codex, an unchanged
launcher leaves the file untouched. A new launcher keeps enablement, tool
preferences, and timeouts. Reapply any environment or HTTP settings the new
launcher needs. Registration preserves unrelated entries and comments when
editing Codex TOML or an existing JSONC server map. If the Codex server
is inside a TOML layout that cannot be edited safely, move it to its own
`[mcp_servers.codex-security]` table and retry.

Project configurations with absolute paths are specific to the machine
where you created them.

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

## Optimize a container image

Run `codex-security optimize-container --skill` to print the workflow. One Codex agent proposes a Dockerfile and tests. A trusted operator or harness reviews and builds the recipes. The CLI compares those builds and selects a winner. It does not start a model, edit your application, deploy to production or scan for vulnerabilities.

To try the synthetic orders example on a disposable Linux Docker daemon, run `codex-security optimize-container --demo`. Docker may download the pinned base image. To compare trusted images, run `codex-security optimize-container --plan plan.json`. Both commands use your active Docker context and return a JSON report on stdout. Review the context, images, probes and plan before running.

The default plan tests a service. Use `"mode": "command"` for short-lived CLI or batch workloads. Set an expected `exitCode` (default 0). The probe receives command output and exit status as JSON on stdin and can check artifacts on read-only state volumes under `/run/optimizer-state`. Command targets must specify a non-root numeric `USER uid:gid`. Only services have live PID samples.

Both app and dev run the workload with matching non-root numeric user and primary group IDs. Each named `checks` result must be boolean true. Move deterministic strings to `observations`. Stateful plans require `stateRead` and `stateWrite` checks. Review the full plan examples and probe contract with `--skill`.

For independent final checks, add a `validation` array to the plan. For example, a second command workload can use `"validation": [{"probe":"sha256:…","args":["es"],"checks":["greeting"]}]`. Each workload needs a probe and checks. It can override args, env and command exit code. Observations default to an empty list. The original and each qualifying app/dev pair must pass all workloads on the same image IDs with independent volumes. A trusted reviewer should reserve cases until the candidate is frozen.

To separate a proposal from its evaluation, replace a service's inline `candidates` with `"proposal": "proposal.json"` and include at least one `validation` workload. Save only the array of approved local IDs, for example `[{"app":"sha256:…","dev":"sha256:…"}]`, in that regular file beside the resolved plan. Use a filename without directory components or symlinks. Only `app`, `dev` and optional `updatedApp` are accepted per pair. The reviewer controls the plan, including probes, original IDs, rebuilds and host assumptions. Keep the plan and reserved workloads outside the proposer's control. The CLI cannot establish the independence of the tests or the provenance of a build.

Reports distinguish `compatible` from `selected`. Default selection requires a smaller app and no increase in either the combined app/dev footprint (shared layers counted once against one original) or production bytes including one update. Both costs must be known. Among pairs within 1,024 bytes of the best lower saving, the CLI prefers higher production savings after one update, then higher combined savings. See `savings.blockers` on compatible pairs and the tie rules in `--skill`. A failed baseline or no qualifying pair returns status 1.

By default the CLI estimates one update from the last nonempty layer. To measure it, rebuild the original and every app with the same representative change. Set `updatedSource` and each `updatedApp` to full local image IDs. Measured plans require one `updateValidation` workload per service, for example `"updateValidation": {"probe":"sha256:…","checks":["weekend_schedule"]}`. The workload accepts the same fields as a `validation` entry. Choose a check that fails on the old release. A passing generic health check cannot establish the intended change.

The CLI runs the rebuilt original and production apps fresh and on replacement. On stateful workloads it also seeds volumes with each previous build and the main probe, then runs that build's update with the release probe. Check both data continuity and intended migrations. Unchanged IDs fail. Review `source.updateValidation.verified`, each candidate's `updateValidation`, `updateMode` and `layerCosts.update`. For a verified rebuild, `sourceUpdateBytes` gives the local update cost of keeping the original even if every candidate is rejected. A null value means the cost is unknown. The CLI reuses successful tests of identical images in the same role and workload within a service. The `reused` list identifies shared evidence. Early exits can include a bounded tail of service output in `startupLogs`. Review diagnostics before sharing.

To test how much the choice depends on the release, run separate measured plans for an ordinary edit and a dependency refresh. Start each from the same original and app/dev pairs. Keep the candidate order, validation workloads and placement fixed. Change only the rebuilt IDs and `updateValidation`. Compare the top-level selection and update bytes in each report. A change in the winner means the release mix matters. The [benchmark runner](../../../evals/optimize-container/README.md#compare-representative-releases) in the source checkout automates this comparison.

When host placement is known, use top-level `"hosts": {"app": 10, "dev": 1, "shared": 2}`. Each nonnegative integer counts hosts installing only apps, only dev images or both. Omitted counts default to zero and at least one host is required. Each host has its own cache. Production updates run on app and shared hosts. Review `layerCosts.fleet`. This policy requires a smaller compatible production build and no increase in fleet storage or total cost after one update. It maximizes fleet savings after that update, then initial fleet savings.

Local costs use uncompressed layer chains. When Docker history cannot distinguish a zero-byte filesystem layer from image metadata, the CLI streams a local `docker image save` for the affected images. It checks the configuration digest, ordered layer IDs and history against Docker's measurements. An export can require temporary disk space even without a transfer estimate. If the cost remains unknown, check `layerCosts.warnings` and `savings.blockers`.

Add top-level `"transfer": "gzip"` to estimate compressed bytes from local Docker image exports. Each distinct layer blob is counted once per cache, even under different parents. This can be expensive. Unsupported exports yield a warning. See `transfer` for the gzip level 6 estimates. They exclude registry metadata and do not affect selection.

To compare storage on a host that already has other images, set the optional plan field `coInstalled` to their full local image IDs (default `[]`). The CLI reads their image data without running them. Layers they already supply are excluded from both sides of the storage comparison. Production update estimates still assume a cold install.

For services deployed together, put the plans in a top-level `services` array. List combinations to compare in `configurations` with one zero-based candidate index per service or `null` to keep that original. For two services, `"configurations": [[0,0],[1,1],[0,null]]` compares three choices. Supply `coInstalled`, `hosts` and `transfer` only at the top level and rebuilds for all services or none. Review the top-level `selected.indexes`, shared `pairBytes` and `rollbackBytes` including the originals. The CLI executes workloads separately and ranks the requested combinations by their total costs. Test interactions between services separately.

Docker must be installed outside the current checkout and plan directory. Both actions use the CLI’s trusted executable resolver and filter repository-controlled PATH entries before starting Docker.
