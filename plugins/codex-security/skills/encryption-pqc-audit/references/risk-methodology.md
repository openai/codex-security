# Evidence-backed risk

Use [NIST SP 800-30 Rev. 1](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-30r1.pdf#page=86), final 2012-09-17. Transcribed from the official NIST publication as retrieved by web on 2026-12-03. Direct local PDF retrieval returned HTTP 403; no PDF-byte hash is asserted.

For each material scenario, establish the affected asset/data, confidentiality or integrity requirement, threat event and actor, required access, trust boundary, affected path, assessment period, plausible harm and applicable controls. Distinguish configured, supported, offered, negotiated, authenticated and contextual evidence. Cite source location, observation time and digest where available. An internal hostname is not evidence of low exposure; a control on a frontend is not automatically a control on the backend.

For each rated scenario document the Appendix G likelihood inputs, Appendix H impact, rationale and confidence. Apply G-5 first, then I-2. A calculator can check arithmetic only. Preserve the NIST result. Standalone display may map Very Low and Low to Low, Moderate to Medium, High to High and Very High to Critical. Never transfer this to host severity. Without decisive same-path evidence and all required facts, leave severity unset, request evidence and avoid an overall rating. Urgency supplies neither likelihood nor impact.

For harvest-now-decrypt-later, also establish capture access, ciphertext retention, the period the information must stay private and the relevant key establishment. Do not call a future quantum threat an observed present compromise. Preserve applicable migration dates even when current operational risk is low or unassessed. Record what would change the judgment and the smallest useful next check.

G-5. Read across from initiation or occurrence to likelihood of adverse impact.

| Initiation | Very Low | Low | Moderate | High | Very High |
| --- | --- | --- | --- | --- | --- |
| Very Low | Very Low | Very Low | Low | Low | Low |
| Low | Very Low | Low | Low | Moderate | Moderate |
| Moderate | Low | Low | Moderate | Moderate | High |
| High | Low | Moderate | Moderate | High | Very High |
| Very High | Low | Moderate | High | Very High | Very High |

I-2. Read across from overall likelihood to impact.

| Likelihood | Very Low | Low | Moderate | High | Very High |
| --- | --- | --- | --- | --- | --- |
| Very Low | Very Low | Very Low | Very Low | Low | Low |
| Low | Very Low | Low | Low | Low | Moderate |
| Moderate | Very Low | Low | Moderate | Moderate | High |
| High | Very Low | Low | Moderate | High | Very High |
| Very High | Very Low | Low | Moderate | High | Very High |
