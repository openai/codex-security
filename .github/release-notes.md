<!-- release-version: 0.15.1 -->

<!-- release-section: highlights:start -->

## Highlights

The [Fix Security Finding (Multipass) skill](https://github.com/openai/codex-security/blob/npm-v0.15.1/docs/multi-pass.md#propose-a-patch-in-the-plugin) can now propose a fix on hosts where it previously stopped because it couldn’t confirm isolation between Codex subagents. It returns a reviewed diff and leaves your checkout unchanged.

- **Patch reviews.** When all subagent slots are busy, the skill queues work. It keeps the requested number of candidates and waits for three reviews of each patch before choosing a fix.
- **Dependencies.** This release updates the libraries for interactive bulk scans, CSV imports and archive handling in the GitHub Action. It also updates system packages in the Wolfi image.

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

**Subagent isolation.** Each solver, reviewer and judge gets a fresh conversation and a separate working copy. On shared hosts, the skill relies on instructions to keep agents within their assignments. If you require enforced isolation, confirm that your host blocks access to other agents’ sessions and files before running the skill.

This change applies only to the plugin skill. The CLI workflow for `cs patch --mode multi-pass` is unchanged.

<!-- release-section: upgrades:end -->
