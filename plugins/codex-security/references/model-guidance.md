# Scan model guidance

Give guidance once before a top-level scan. Skip workers, resumed phases, and launches whose instructions explicitly say the CLI, SDK or native Security tab already handled model guidance. A scan ID alone does not establish that. Call `get_codex_security_model_guidance` when available. Use effective host settings, never saved defaults. If the tool is unavailable, continue without guessing capabilities or release order.

Show an applicable warning once as commentary, then continue. For an actionable recommendation:

- **New desktop scan in chat.** Before creating a scan or reading source, present the complete combined question once through `request_user_input`, falling back to `request_codex_security_user_input` if unavailable. Use ID `model_guidance`, header **Scan settings**, and options **Change settings (Recommended)** and **Continue current settings**. If neither form works, ask in chat and wait. Only an explicit Continue starts the scan. On Change, stop and ask the user to adjust the app selector and resubmit. Stop on cancellation or decline. Do not repeat the question after an explicit choice.
- **Already launched native or headless scan.** Give the declarative advisory once as commentary and continue. For a native scan explain that changes apply to a future scan.

The tool result alone is not visible to the user. Never change settings, start another task or treat an unavailable advisory as a scan failure.
