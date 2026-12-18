# Try a real Splunk search

This opt-in lab runs Splunk Enterprise with five synthetic events for
CVE-2019-10744. It tests something a mock cannot establish. Does a completed
search tell the analyst when a role hid part of the evidence?

| Search role | WAF records | Handler records | What the analyst can conclude |
| --- | ---: | ---: | --- |
| lab_full | 3 of 3 | 2 of 2 | r2 reached orders-a. r1 was blocked. r3 reached orders-b. |
| lab_edge | 3 of 3 | 0 of 2 | Partial. r1 was blocked. Neither allowed request can be assigned to a build. |
| lab_handler | 0 of 3 | 2 of 2 | Partial. No visible request can be attributed to the detector. |

All three jobs completed without warnings on Enterprise 9.4.2. The last
role formerly produced **No matches**. The check now compares distinct event
IDs per source with counts from the original fixture. It detects a
discrepancy without assuming its cause. Real deployments need
[independent coverage checks](SEARCH.md#prepare-the-records).

We also indexed a sixth event that reused a handler record ID and
disputed r2's build. Splunk returned all six. The live reader rejected
the malformed event but retained its conflict keys. The live result and
the complete export both kept r1 and r3, marked r2 unresolved and
reported partial coverage. The normal five-event lab below runs without
this extra event. The automated reader tests cover the conflict.

## Start a disposable instance

Use an unprivileged Linux x86-64 account and private local storage outside
Git. Use an isolated machine with no public listeners. The lab pins an
older build for repeatability. Never point it at an existing installation.
Requirements include Node 24.2+, Git, OpenSSL and permission to use a
Splunk Enterprise license or trial with role-based access. Build the
[SDK](README.md#setup-and-tests) for the Codex handoff.

Obtain the Splunk Enterprise 9.4.2 Linux tarball from
[Splunk](https://www.splunk.com/en_us/download/previous-releases.html).
Verify its SHA-512 checksum against the one Splunk publishes. Set
`ARCHIVE` to that file. Run the following from the Codex Security checkout.

```sh
umask 077
LAB=$(mktemp -d)
tar -xzf "$ARCHIVE" -C "$LAB"
node examples/splunk-activity/enterprise-lab.mjs init "$LAB"
"$LAB/splunk/bin/splunk" start
```

Read the license terms and proceed only if authorized. The lab binds to
loopback, disables Splunk Web and uses a local certificate. Keep the
same terminal and network namespace. Allow about 90 seconds for indexing
and the KV Store. On a cold start the full role briefly saw just three
events. The lab retries a short full-role result for up to six more searches.
If Splunk rejects the filesystem, use supported storage.

```sh
INPUT="$LAB/inputs"
NODE_EXTRA_CA_CERTS="$INPUT/cert.pem" \
  node examples/splunk-activity/enterprise-lab.mjs test "$LAB"
```

The test creates three users with access to the activity index. Two roles
have a search filter on the indexed `source` field. It dispatches jobs over
verified HTTPS, checks the table above and saves normalized results.
The private directory also contains an admin password, TLS key and one-hour
REST tokens. Never share it with the agent.

## Take the result into Codex

In the analyst terminal choose a role. Review the search and type the
displayed origin to dispatch it.

```sh
ROLE=lab_full
NODE_EXTRA_CA_CERTS="$INPUT/cert.pem" SPLUNK_TOKEN="$(cat "$INPUT/$ROLE.token")" \
  node examples/splunk-activity/hunt.mjs CVE-2019-10744 \
    --repo "$INPUT/repo" --inventory "$INPUT/inventory.json" \
    --profile "$INPUT/profile.json"
```

Repeat with `ROLE=lab_edge` and `ROLE=lab_handler`. Inspect each case's
`index.html` and job ID. Copy only the clean Git checkout to a separate
developer workspace. Stop Splunk, then dispose of the private lab directory.

```sh
"$LAB/splunk/bin/splunk" stop
```

Keep the case at its original path for MCP. In the copied checkout,
[launch Codex with that case](README.md#inspect-the-evidence-from-codex).
Ask the installed skill to review it.

> $check-for-activity Check CVE-2019-10744 on orders-a. Which requests
> can we attribute to this build? Review the code and propose a tested diff
> after independent review. Leave the checkout unchanged.

## Use the CLI with an existing agent

An agent can follow [cs validate session](../../sdk/typescript/docs/validation-session.md)
and import `receipt.json` directly instead of calling MCP. Use the frozen
advisory from the skill's catalog for this sample, or allow advisory lookup.
Keep the report's native `not_reviewed` marker and record the separate
review. Hosts that enforce workspace isolation can delegate the code-only
finding through [cs patch --host and cs verify-fix --host](../../sdk/typescript/docs/hosted-remediation.md).
These commands use the host's executor over JSON-RPC and require a separate
read-only checkout for verification. They are distinct from unattended
`--review --propose`, which requires provider credentials.

## What passed

Codex queried the pinned case through MCP. The CLI session cited
`app.cjs:4` at `f82e561` and assessed this build as potentially
exploitable. A second agent reviewed the finding against the full hunt.
The hosted patch upgraded the pin and added a regression. An independent
read-only verifier matched the diff digest before and after testing.
The regression failed on Lodash 4.17.11. Both tests passed on 4.18.1.
Check the loaded version too. A failed dependency install can leave
the old code on disk even when the manifest shows the new pin.

Follow the [preview contract](../../plugins/codex-security/skills/check-for-activity/inputs.md)
to attach the exact reviewed candidate. Local records cannot prove who
wrote them. Keep them private and recheck the digest before applying.

## Retry unattended review

Before removing the lab, save only `inputs/lab_full.json` and
`inputs/inventory.json` alongside a separate clean checkout. Set `EXPORT`,
`INVENTORY` and `REPO` to their paths. Sign in to the model provider
and allow public advisory lookup. Run only on trusted code with permission
to send the case to the model and execute tests in disposable checkouts.

On a headless host, check `cs login status`. If your workspace permits
device sign-in, run `cs login --device-auth` and approve the code in
your browser. Keep the same private `CODEX_HOME` and
`CODEX_SECURITY_STATE_DIR` for sign-in and review. The SDK can retain
credentials in its own state directory. For a one-off trial, keep both
outside the repository and dispose of both after the run. Never include
them in the case. A saved login can still fail when the token refreshes.

```sh
node examples/splunk-activity/hunt.mjs CVE-2019-10744 \
  --repo "$REPO" --inventory "$INVENTORY" --export "$EXPORT" --review --propose
```

The export reuses the original search job and window. No Splunk token or
new search is needed. On failure, inspect the CLI diagnostic and the
case's `index.html`. Retry against the same pinned commit. A successful
run saves `proposal.diff` and `verification.json` in a new case. Check
which tests ran and compare the saved digest before applying the patch.

In the trial, the live search succeeded. A runtime ownership check
blocked investigation in the lab sandbox. On retry with the saved
export, the local model login had expired and the CLI withheld the
patch. With scripted model responses and the same role's real export,
the CLI completed validation, patching and verification. That replay
tests the CLI handoffs only. Automated review with a live model,
production traffic, image contents and rollout remain unverified.
