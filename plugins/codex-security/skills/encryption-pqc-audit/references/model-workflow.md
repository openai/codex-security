# Start with the user's work

If the current project or selected evidence is authorized, begin there. Otherwise ask which application, repository or saved configuration to review. Do not require a fictional walkthrough, special manifest or custom engine. The first answer should identify what was reviewed, the most useful supported decision, and the next missing fact. Expand into architecture, policy or a leadership artifact when the user needs it.

Use the strongest appropriate model actually visible and approved in the intended host. Use the host’s capability discovery and current [model guidance](https://developers.openai.com/api/docs/guides/latest-model); resolve availability at execution time. Use a supported higher reasoning setting for difficult configuration, code-path and architecture judgments. Record the actual model and settings when comparing runs. The [Daybreak access documentation](https://help.openai.com/en/articles/20001258-openai-daybreak-trusted-access) separates model availability from request safeguards. Do not select hidden models, change access, assume reduced refusals, or imply that another person's approved access transfers to a customer. The customer runs through their own approved deployment. Model selection is not a runtime dependency of any existing deterministic helper.

Useful user requests include:

- “Review this application for classical public-key dependencies and encryption misconfigurations. Keep deployment facts separate from source observations.”
- “Which backend connections skip certificate or hostname verification, and does configuration inheritance change the answer?”
- “What evidence shows each TLS version was accepted or rejected? Which versions could our test client not exercise?”
- “Did rotating this key also migrate retained data and prove recovery before retirement?”
- “Map the evidence to our selected policy and show the requirements still needing an owner decision.”
- “Give leadership the decisions, accountable owners, migration sequence, and proof needed to close each item.”

Use progressive disclosure. Read the source playbook for code/configuration, the import guide for saved exports, the key-management guide for operational coverage, and the migration/standards guides only when relevant. Ordinary read-only search and inspection are sufficient to start. Do not invent successful tool use or stop an otherwise useful review merely because an optional helper is unavailable.
