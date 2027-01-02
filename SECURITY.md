# Security policy

Report vulnerabilities privately through
[OpenAI's Bugcrowd program](https://bugcrowd.com/engagements/openai).
The **Codex** section defines the scope, supported configurations, and reward
eligibility. That policy takes precedence over this summary. Keep vulnerability
details out of public issues and pull requests.

## What qualifies

A report must demonstrate a software flaw that lets a less-privileged attacker
bypass an enforced security restriction in a current, supported release and
configuration. Examples include filesystem and network restrictions, required
approvals, and administrator-enforced controls.

Prompt injection or a model misusing access it already has does not qualify
by itself, even if it leaks data or performs an unwanted action. Model-behavior
reports may qualify under the separate
[Safety Bug Bounty](https://bugcrowd.com/engagements/openai-safety).

Missed findings, false positives, incorrect scan results, and performance issues
are ordinary bugs unless they demonstrate a security restriction bypass. Report
ordinary bugs through [GitHub issues](https://github.com/openai/codex-security/issues)
with a synthetic example that can be shared publicly.

## Scan permissions

Codex Security runs under your local account. Scan only repositories you trust
and have permission to assess.

On Windows, the CLI and SDK trust the local machine and its storage. Files and
folders created through Node inherit their parent's permissions, including login
credentials, staged plugin code, reports, and publication checkpoints. Treat that
access as trusted: anyone with read access may be able to read stored tokens and
findings, and anyone with write access may be able to replace plugin code or
modify saved results.

Deep Scan keeps the target and scan results read-only to worker commands.
Discovery workers can write to separate scratch directories when the parent
permits it. This does not isolate workers from each other or the host. They
must stay within the parent session's permissions, which may allow network
access and the use of inherited MCP servers. To report a bypass involving an
inherited tool, show which enforced restriction on the tool or operation failed.

Maintainers can [check Deep Scan worker permissions on Linux](plugins/codex-security/mcp-app/TESTING.md#check-deep-scan-worker-permissions-on-linux)
before login using synthetic files and loopback listeners.

## What to report

Include the product version, operating system, active configuration, attacker's
starting permissions, control that fails, and steps that reproduce the security
impact. Remove credentials and unrelated private data from examples and logs.

For vulnerabilities found in a repository you scan, follow that project's
security policy.
