<!-- release-version: 0.13.0 -->

<!-- release-section: highlights:start -->

## Highlights

<details>
<summary>Changes to review for highlights</summary>

- split duplicate comparison on model input length errors ([#2862](https://github.com/openai/codex-security/pull/2862))
- match PyPI packages and explain rejected assessments ([#2930](https://github.com/openai/codex-security/pull/2930))
- show the pinned caller and guide hosted assessments ([#2932](https://github.com/openai/codex-security/pull/2932))
- remove upfront registration file counts ([#2948](https://github.com/openai/codex-security/pull/2948))
- correct GPT-5.6 Sol scan prices and the GPT-6 Cyber cost range ([#2949](https://github.com/openai/codex-security/pull/2949))
- prevent false --max-cost failures when Deep Scan compares large findings ([#2951](https://github.com/openai/codex-security/pull/2951))
- keep dependency traces running after PDF extraction in Bun ([#2926](https://github.com/openai/codex-security/pull/2926))
- scope cancellation and telemetry to the active operation ([#2952](https://github.com/openai/codex-security/pull/2952))
- roll back only captures created by rejected scan completion ([#2953](https://github.com/openai/codex-security/pull/2953))
- share live tag checks and authenticate provenance before recovery ([#2955](https://github.com/openai/codex-security/pull/2955))
- compare staged and installed files with the same selection rules ([#2956](https://github.com/openai/codex-security/pull/2956))
- share protected Git path discovery across scan workflows ([#2959](https://github.com/openai/codex-security/pull/2959))
- share checkout matching and validate saved scanner pages ([#2960](https://github.com/openai/codex-security/pull/2960))
- retire unused registration file counters ([#2962](https://github.com/openai/codex-security/pull/2962))
- share finding identity, transaction and number handling ([#2963](https://github.com/openai/codex-security/pull/2963))
- verify replacement handoffs against the planned issue ([#2964](https://github.com/openai/codex-security/pull/2964))
- share threat model route validation and view resolution ([#2967](https://github.com/openai/codex-security/pull/2967))
- share target and repository identity repair logic ([#2968](https://github.com/openai/codex-security/pull/2968))
- share remediation transitions and compare claim leases by instant ([#2969](https://github.com/openai/codex-security/pull/2969))
- select and verify required checks by workflow job ID ([#2970](https://github.com/openai/codex-security/pull/2970))
- share selection and reference checks when recovering scan results ([#2971](https://github.com/openai/codex-security/pull/2971))
- share receipt ranking and build rollout fixtures from thread metadata ([#2974](https://github.com/openai/codex-security/pull/2974))
- resolve finding scopes from a single Git checkout ([#2975](https://github.com/openai/codex-security/pull/2975))
- share command preparation and resolve nested option errors ([#2976](https://github.com/openai/codex-security/pull/2976))
- reuse prepared paths and findings across planning batches ([#2977](https://github.com/openai/codex-security/pull/2977))
- derive dependency report views from reviewed evidence ([#2978](https://github.com/openai/codex-security/pull/2978))
- share scanner evidence checks across capture and replay ([#2979](https://github.com/openai/codex-security/pull/2979))
- share scoped requests in GitHub and Continuum adapters ([#2980](https://github.com/openai/codex-security/pull/2980))
- bump cross-spawn from 7.0.6 to 7.1.2 in /sdk/mutation ([#3012](https://github.com/openai/codex-security/pull/3012))
- bump hono and node-server in MCP app ([#3014](https://github.com/openai/codex-security/pull/3014))
- bump hono and node-server in triage evals ([#3013](https://github.com/openai/codex-security/pull/3013))
- price GPT-6 Daybreak scans on Mantle ([#2916](https://github.com/openai/codex-security/pull/2916))
- update Codex to 0.174.0 ([#3015](https://github.com/openai/codex-security/pull/3015))
- ship fast-xml-parser 5.12.1 in the GitHub Action ([#2929](https://github.com/openai/codex-security/pull/2929))
- update backports.zstd to 1.8.1 for plugin tests ([#2933](https://github.com/openai/codex-security/pull/2933))
- bump ruff from 0.17.5 to 0.17.6 in /plugins/codex-security ([#2863](https://github.com/openai/codex-security/pull/2863))
- refresh the Node 26.13 Docker image digest ([#2911](https://github.com/openai/codex-security/pull/2911))
- bump pyyaml from 6.0.3 to 6.0.4 in /plugins/codex-security ([#2870](https://github.com/openai/codex-security/pull/2870))
- bump packaging from 26.3 to 26.4 in /plugins/codex-security ([#2897](https://github.com/openai/codex-security/pull/2897))
- update taiki-e/install-action to v2.90.11 ([#2859](https://github.com/openai/codex-security/pull/2859))
- update Incur and eight other SDK dependencies ([#2913](https://github.com/openai/codex-security/pull/2913))

</details>

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

<!-- Replace each candidate with the affected users and the action they need to take. -->

- simplify investigations and unify the report format ([#2927](https://github.com/openai/codex-security/pull/2927))

<!-- release-section: upgrades:end -->
