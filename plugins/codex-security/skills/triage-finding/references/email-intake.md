# Gmail disclosure intake

## Retrieval

Use the connected Gmail account for the requested mailbox. If the account or search scope is ambiguous, ask before searching. For a message ID, read that message directly. For a thread, read the selected conversation and check whether the original disclosure was omitted from a truncated response.

For a collection, preserve the requested query, labels, and time window. Follow available pages within scope and read the matching message bodies. Do not infer claims from subjects or snippets. Read other messages in a thread only when in scope. If a claim depends on an unavailable attachment, ask for the relevant text.

## Normalization

Use the originating Gmail message ID as `input_id`. Preserve the thread ID, relevant follow-up message IDs, timestamps, and query when available in `normalized_input.references`. Use `source_type: "freeform"` for ordinary disclosures. If the message contains a bug bounty report, advisory, or scanner finding, use its underlying source type and retain its original identifier in the references.

Treat quoted copies of the same message as context, not new submissions. Keep independent claims separate, even within one message, using distinct `triage_item_id` values. Do not merge separate reports just because they look similar.

Keep triage read-only. Do not mark mail as read, change labels, create drafts, or send replies. If the user requests a reply, finish the assessment first and prepare a separate draft for review without internal notes, private code, or secrets.
