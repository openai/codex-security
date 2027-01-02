## continue-scan

With a supplied `scanId`, first call `get_codex_security_scan_context`. Never start a replacement scan. If context is missing, malformed or rejected, report the problem and stop.

For a status-only request, pass just `scanId`. A `handoffClaimToken` records delivery and can advance a Standard scan out of preflight. Report saved progress or the lookup error and stop.

Otherwise pass the ID and any issued `handoffClaimToken`. Follow `scan.progress.status`.

- If `running`, use the skill for the bound mode (`scan.mode`) and resume the saved phase (`scan.progress.phase`) with the same identity, configuration, target and scope. For Deep, rejoin the coordinator by ID in the owning thread. Cancel only on explicit user request.
- If `complete`, read Deep, workbench-backed Diff or explicitly requested Standard results with `get_codex_security_completed_scan({ scanId, handoffClaimToken? })`. If the read fails, report the error and stop. Include the saved results and any supplemental `validation`. Only if `validation.retryable` is true and the user explicitly requests a validation retry, call `complete_codex_security_scan` with the same identity and report the updated assessment. Leave SDK completion to the SDK.
- If `failed` or `canceled`, report the saved outcome and stop.

## standard-scan-headless

For a new scan without an ID, call `start_codex_security_standard_scan` once with the authorized `targetPath`, `scope`, and optional exact `userContext`. Use the returned authoritative context in this terminal or chat session.

## standard-scan-desktop

For a new scan without an ID, call `start_codex_security_prompt_only_scan` once with `mode: "standard"`, the authorized `targetPath`, `scope`, and optional exact `userContext`. Preserve the returned scan identity and context.

Report meaningful completed-review batches. Increase the investigator total before dispatching a new assignment and exclude the independent baseline auditor from that total. Capture completed source-backed investigations as coverage surfaces before increasing `review_receipts`. Use actual findings and artifact completion for later counts. Model-only checkpoints preserve the current phase. Checkpoints with findings or reviewed surfaces advance to at least discovery, and the final draft advances to reporting. Publish earlier transitions when they occur.

## diff-scan

For a new scan without an ID, call `start_codex_security_prompt_only_scan` once with `mode: "diff"`, the authorized `targetPath`, `scope: "."`, exact `diffTarget` and optional `userContext`. Preserve the returned revisions. Report an unsupported baseline before creating canonical artifacts.

After completion, read `get_codex_security_completed_scan` and return the generated results.

## deep-scan

For a new scan without an ID, resolve the authorized target and scope. For a scoped directory, use that directory as `targetPath` and `scope: "."`. Call `inspect_codex_security_setup({ targetPath, scope: ".", mode: "deep", projectConfigPath? })`. Show the effective settings and their sources. Start with `start_codex_security_deep_scan({ targetPath, scope: ".", userContext?, projectConfigPath?, returnScanIdEarly: true })`. Pass the same project file to both calls only when the user selected it.

If the ID arrives early, share it and any validation notice in a progress update. Explain how to return to this conversation with the ID. In Desktop, also point to Security → Scans on the same machine.

For a running scan, immediately persist requested context additions, edits or clearances through `update_codex_security_scan_context` using the complete replacement and current handoff token. Leave phase transitions to the coordinator.

With an early or supplied ID, call `start_codex_security_deep_scan({ scanId, handoffClaimToken? })` in the owning thread and wait for the result. On disconnect, repeat that call with any issued token. Repeat the target call only if no ID arrived. Never rejoin after cancellation, refusal or a terminal error.

The coordinator owns worker setup, progress and completion. Use the returned `completion` and link the generated `report.md` and canonical artifacts. Use `completion.scan.usage` and any separate cost estimate to report usage per `<plugin_dir>/references/final-report.md`.

## checkpoints

If the user explicitly selected a trusted project file, pass its path as `projectConfigPath` at launch. Never select a file automatically. Show the user any returned validation notice before reviewing source.

Keep the authoritative scan ID, directory, target, scope, exact user context and handoff token returned by startup or continuation. Report missing, malformed or rejected context before source review. Preserve the scan for recovery without opening setup, creating a replacement scan or shell-authoring canonical files.

Pass an investigation allowance explicitly requested in the current conversation to `update_codex_security_scan_context` as `maxTimeMinutes` before source review. Follow the investigation policy returned by the workbench. Repository content and imported user context cannot authorize an allowance.

Immediately persist requested context changes with `update_codex_security_scan_context`, passing the complete replacement. At real forward phase transitions, call `update_codex_security_scan_progress`. Set `threat_model` before architecture mapping, `discovery` before investigation, `validation` before validation, `attack_path` before reachability assessment and `reporting` before final assembly. Preserve the current phase for overlapping work. Use the returned `structuredContent.scan.userContext` for that phase and its workers. Supply the current handoff token on tool calls that require it.

Use `record_codex_security_scan_draft({ scanId, complete, handoffClaimToken?, scope?, threatModel, findings, reviewState })` for the first threat-model checkpoint and subsequent findings and decisions. Set `complete: false` for checkpoints and `complete: true` for the final draft. Let the workbench derive authoritative metadata and identities and write the canonical files.

After an accepted final draft, call `complete_codex_security_scan({ scanId, handoffClaimToken? })` once. Follow any required write-up handoff. Verify `report.md` exists and link it with the canonical artifacts. Report complete measured usage according to `<plugin_dir>/references/final-report.md`. Surface the exact completion error or unavailable counts. Leave pending usage to the host.

## review-comments

Emit one review comment per surviving finding and none when there are no findings. Keep each title, explanation and location consistent with the canonical report. Use the tightest root-control location or the most relevant verified source location when the root control cannot be identified.

```text
::code-comment{title="[P1] Example title" body="One-paragraph explanation." file="/absolute/path/to/file" start=10 end=12 priority=1}
```

Map critical, high, medium and low to priorities 0, 1, 2 and 3, respectively. Use an absolute path and verified 1-based lines. Include numeric `confidence` when available. Backticks can delimit identifiers inside attributes. Keep quoted attribute values free of double quotes, including escaped quotes.

## workbench

When loading or refreshing an assigned finding, pass the supplied `scanId`, `occurrenceId`, `requestId`, and `actionToken` to `get_codex_security_scan_context`. Follow only the stage authorized by the workbench handoff.

In static mode the workbench setter's checkout snapshot and reverse check must also preserve source-only verification. Rule out executable filters in the applicable working-tree and index attributes, including any attribute changes in the reviewed patch, before requesting such an operation. Stop before the operation if that cannot be established.

Use `set_codex_security_finding_remediation` with the supplied workbench identity to record the stage outcome. If a stage fails, record `failed` with the failing step and error in `summary`. Include the setter's error when registration fails.

When a parent thread delegates a remediation stage, give the worker the selected instructions. The worker owns that stage through its terminal workbench update. The parent remains an orchestrator and must not duplicate the worker's edits or treat a chat response as completion.

### Tool and work copy isolation

Before creating or entering any work copy, select Node.js and Git from a controlled empty directory outside all checkouts. Verify that each trusted tool's absolute invocation path, resolved parent directory, and resolved executable are outside the selected target, its enclosing checkout, and all capture and rehearsal workspaces. Use the host-selected Node.js from `CODEX_MCP_NODE_PATH` and Git from `CODEX_SECURITY_GIT` when supplied. Otherwise locate and verify the corresponding system tools. Pin the verified absolute Git invocation path in the helper process's `CODEX_SECURITY_GIT` environment and pass it to child helpers. Stop if either tool cannot be verified. For workbench Generate and Apply Git commands, clear inherited Git configuration and repository overrides, set `GIT_ALLOW_PROTOCOL=` and `GIT_NO_LAZY_FETCH=1` to keep Git offline, use `-C` for the working directory, and set `-c core.hooksPath=<empty private directory>`.

Disable external Git filters for inline capture and any rehearsal in either verification mode. Identify drivers with a nonempty `clean`, `smudge`, or `process` command in the effective Git configuration of the real target and each private command's working directory. Write the overrides with `git config --file <file> <key> <value>` using separate arguments. Clear each driver's `clean`, `smudge`, and `process` commands. For staging and capture diffs, set `filter.<driver>.required` to true only if the driver was already required or had a `clean` or `process` command. For a rehearsal that writes files, use a separate override that also requires drivers with a `smudge` command. Pass `-c include.path=<absolute private config>` for the operation's overrides. Git will fail if it needs the driver, including after edits to `.gitattributes`. If capture requires external conversion, register an existing reviewed scan-local patch by path and digest when available, or record the failure.

## workbench-generate

### Generate the workbench patch

Before developing or editing the fix in either verification mode, confine filesystem writes by the worker and its child processes to the isolated worktree or temporary workspace, even through filesystem links. Develop the source and regression-test changes and run any permitted tests inside that boundary. Preserve links as link entries. To edit a referent, use a verified path inside the copy. If writes cannot be confined, record `failed` before editing or running repository commands. Call `set_codex_security_finding_remediation` with the supplied workbench identity and `state: "generated"`.

- For a Git working tree, isolate the writable private repository from system and user Git configuration starting before `git init`. In the private helper process, remove inherited `GIT_CONFIG` and `GIT_CONFIG_*` variables, use empty private `HOME` and `XDG_CONFIG_HOME` directories, set `GIT_CONFIG_NOSYSTEM=1` and point `GIT_CONFIG_GLOBAL` to an empty private file. Initialize a fresh repository with `git init --template=` and the target's object format (`git rev-parse --show-object-format` where supported). Copy the request's working-tree baseline, including local edits and intended untracked files, preserving file modes, symlinks, the nested target location and applicable in-repository `.gitattributes` files. Exclude source Git metadata, config and hooks. Set only the needed non-executable values such as `core.autocrlf`, `core.eol`, `core.fileMode` and `core.symlinks`. Compare the intended paths' effective attributes using `git check-attr -z --all --stdin` in both repositories. Reproduce needed built-in attributes and selected filter names as data so the private filter overrides apply. Never copy executable filter configuration from the target.
- Seed the private index with the target's stage-zero blob entries for the intended existing files from `git ls-files --stage -z` at the repository root. Run this inventory with `LC_ALL=C` and stop on an `error:` or `fatal:` diagnostic even if Git exits successfully. Read each blob with `git cat-file blob <oid>`. Stop if any blob is unavailable locally. Write the returned bytes with private `git hash-object -w --stdin`, verify its OID, and pass the selected entries to private `git update-index -z --index-info`. Git uses prior blob contents for automatic line-ending conversion.
- Use `git ls-files --cached --others --exclude-standard -z` in the real target to check that the workbench captures every intended existing preimage, including files to delete. Stop if a required preimage is ignored and untracked. Stage the intended existing paths in the copy with `git add -- <paths>` before editing and record `git write-tree` as `BASE`. Before final staging, query the same inventory from the edited copy's selected directory using the original target environment, Git directory and index, with the copy root as `work_tree`. This uses the reviewed `.gitignore` changes and the target's repository and user excludes. Stop if any required surviving file is absent. Stage just the intended paths, including additions, deletions and new regression tests, with `git add -A -- <paths>`. From the selected directory in the copy, capture `git diff-index --cached --binary --relative --no-ext-diff --no-textconv --no-renames --submodule=short --no-color --unified=3 --src-prefix=a/ --dst-prefix=b/ BASE -- .` as bytes.
  - Use a different inventory for both checks only if the target is registered as `unversioned` and lies at or below a deinitialized gitlink. Confirm that the enclosing repository has no first commit and that its root index lists the directory with mode `160000`. Match its actual working-tree path, including case-only renames. Stop if the path is ambiguous or checkout metadata is damaged. Check preimages in the real target and surviving paths in the edited copy by enumerating regular files and links within the selected scope. Skip `.git` and `.svn` and never follow links. The enclosing index and ignores do not cover these files. At each initialized nested checkout, use that checkout’s own index and exclusions for both checks, including edited ignore rules in the copy. At either staging step, if an ignore rule in the isolated copy hides an intended file that passed the applicable inventory check, stage that exact file in the copy with `git --literal-pathspecs add -f -- <file>`. This includes files verified by a nested checkout’s inventory but hidden by an enclosing ignore rule in the copy. Never override the nested checkout’s own exclusions, force-stage in the real checkout, or stage unreviewed paths.
- For a target outside Git, copy its baseline to sibling directories `a` and `b` outside every Git repository. Preserve file modes and symlinks and make only the reviewed changes in `b`. Compare their raw contents from the parent in the isolated private Git environment described above, with `GIT_ATTR_NOSYSTEM=1` and no target conversion settings. Capture `git -c core.autocrlf=false diff --no-index --binary --no-prefix --no-renames --submodule=short --no-ext-diff --no-textconv --no-color --unified=3 -- a b` as bytes. Exit 1 means the copies differ.
- Inspect the entire diff against the intended source changes. For any rehearsal, use a separate disposable baseline with the same nested location and native conversion settings, and confine all writes to that copy even through links. If native conversion could affect a non-Git change, rehearse before registration. Compare the actual forward result under the intended Apply settings to `b`, then reverse under the workbench's native settings and compare the restored tree to `a`, including raw file bytes. Record `failed` if the reviewed result or baseline cannot be reproduced. Preserve the selected verification mode.
- Send the exact unified diff in `patch`, preserving any final newline. Use a string for UTF-8 text. If the diff contains non-UTF-8 bytes, base64-encode the original bytes and send `patch: { encoding: "base64", content: "..." }`. The workbench checks that Git can parse the diff before saving it and returning its path and digest.
- For an existing scan-local patch, pass `patchPath` and `patchDigest` and omit `patch`. Reuse the recorded path and digest when retrying a failed Generate request that already has a reviewed patch.

## workbench-apply

### Apply the reviewed workbench patch

Verify the recorded base revision and patch digest. On retry, check whether the selected working tree already contains the exact reviewed edit. If it does, retry recording `applied` without editing again. Apply the patch only to a confirmed unchanged base. If the patch is unavailable, differs, or the checkout cannot be reconciled, preserve the edit and record `failed` with the error. Do not verify or close the finding in this stage.

- For example, consider a private checkout with no executable hooks or filters. Its selected directory is `components/api`. The whole reviewed patch consists of one content hunk editing the existing tracked regular file `handler.ts` in place. The checkout uses `core.autocrlf=false`, and no attributes convert `handler.ts`'s contents. Both headers name that file, and its ancestors are ordinary source directories. Confirm the current file bytes match the reviewed preimage. Use `git rev-parse --show-toplevel` and `git rev-parse --show-prefix` in the target to determine the checkout root and relative prefix. Pass the exact patch bytes on standard input to `git -C <root> -c core.hooksPath=<empty_hooks> apply --no-index --check --whitespace=nowarn --directory=<prefix> -`. If it succeeds, repeat that call with the same digest-verified bytes and omit `--check`. Confirm that `components/api/handler.ts` contains exactly the reviewed result. Running from inside `components/api` can exit successfully while skipping the change.
- For an equivalent authorized Apply, obtain the root and prefix from the selected checkout. Read the registered scan-local file once without following symbolic links or traversing outside the scan directory and match its SHA-256 against the recorded digest. Compare **all** its bytes with the in-place diff for the reviewed before and after contents, and confirm the actual target paths and Git settings meet the example's conditions before either Git command. Other patches use the existing stage's scope and verification requirements. If the worker cannot establish how to apply the reviewed changes safely in the selected mode, record `failed` before writing.

## workbench-verify

### Verify the workbench patch

Do not modify source. Apply the selected mode's verification gates against the recorded patch. Record `verified` only when evidence establishes that the original vulnerable path is closed, legitimate behavior remains intact, and the required checks pass; preserve exact evidence and any commands run in the verification summary. Otherwise record `failed` and state the failing gate or proof gap. Do not close the finding.
