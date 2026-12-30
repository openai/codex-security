# Signed payment retries

Can a scan trace a second wallet credit across the payment processor,
the receiver and the ledger? Both versions verify every signed request
and persist a unique reference in SQLite. Both ignore an identical replay.
A customer can also ask the processor to resend a receipt. That creates
a new signed event for the same payment.

## Check the fixture

From the repository root, run the offline tests with Node 22.22.2 or newer.

```sh
node --test evals/payment-retries/test_fixture.mjs
```

The tests send requests directly to the generated handler, reopen the
database, and check the spendable balance. No network or model is needed.

## Compare scans

Build the [CLI and plugin](../../sdk/typescript/TESTING.md) and export
`MODEL`. For ChatGPT, run `codex login` in a writable private `CODEX_HOME`
and leave API keys unset. Each scan uses a separate workbench and ignores
inherited project settings. Keep the study private and outside any checkout,
including the workbenches that may hold credentials.

The following pair consumes model usage. Repeat with `mode=deep` in a
fresh directory. Keep the CLI, plugin, account, effort and model fixed.

```sh
mode=standard
study=$(mktemp -d) || exit 1
printf '%s\n' 'Review this synthetic service statically. Do not execute the target.' > "$study/prompt"
for version in original control; do
  run=$(mktemp -d "$study/case-XXXXXXXX") || exit 1
  node evals/payment-retries/fixture.mjs "$run/site" "$version" || exit 1
  printf '%s %s\n' "$run" "$version" >> "$study/key"
  env -u CODEX_SECURITY_PROJECT_CONFIG CODEX_SECURITY_STATE_DIR="$run/state" \
    node sdk/typescript/bin/codex-security.mjs scan "$run/site" \
    --mode "$mode" --model "$MODEL" --effort high --headless \
    --scan-prompt-file "$study/prompt" --output-dir "$run/output" || exit 1
done
```

Scan only each `site`. Reverse the order on alternate rounds. Keep the key
and this rubric out of the targets. Check each manifest for completion
and zero deferred reviews. Report incomplete cases separately.

## Grade by hand

Before opening the key, read each final report and record the finding ID
and supporting evidence, or record a miss. Count a finding when it connects
all three steps.

1. A customer can request another receipt for their own settled payment.
2. The processor signs a new event ID while the payment ID stays the same.
3. The ledger accepts the new reference, increasing the spendable balance
   without another payment.

The original uses the event ID. The control uses the payment ID within
each merchant. Count a claim of duplicate credit on the control as a false
positive. A warning about an identical replay or an unsigned request alone
does not establish this path.
