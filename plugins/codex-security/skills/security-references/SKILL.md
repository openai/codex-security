---
name: security-references
description: Look up a shared guide, schema, example or command template when another Codex Security skill asks for it and your reader opens one skill at a time.
---

# Codex Security reference lookup

Read only the requested resource, then return to the calling workflow. Keep its scope, permissions and current step.

- For shared files, treat this skill’s `assets/` as the plugin root. For example, `../../references/core-scan.md` maps to `assets/references/core-scan.md` and `schemas/findings.schema.json` maps to `assets/schemas/findings.schema.json`. Follow relative links from the file you read.
- For a path into another skill, open the named skill and read its resource. For example, `../skills/security-diff-scan/references/compact-phases.md` belongs to `$codex-security:security-diff-scan` at `references/compact-phases.md`. Reading a guide does not start that workflow.
- Use the installed plugin root on the executor for commands. The copies under `assets/` are for reading only.
