# Key-management and operational coverage

An algorithm or configuration review cannot establish the security of the whole key lifecycle. For each relevant system, identify the key's purpose, owner, stable identifier and version, provider or module, data and trust boundary, and the scope and age of the evidence. Use already supplied records; request only the missing metadata or status evidence that changes a decision. Never request private keys, plaintext secrets, recovery keys, credentials or unnecessary customer records.

Cover all ten areas below. In a short answer, group the remaining areas explicitly as unknown or unassessed. For retained ciphertext, establish how long it must stay confidential independently of the retention period.

| Domain ID | Review question |
| --- | --- |
| `inventory-ownership` | Which keys and certificates serve which data paths, and who is accountable? |
| `generation-custody` | How are keys generated, stored, protected, exported and held by a provider, HSM or custodian? |
| `access-separation` | Who can administer, use, export, recover or delete them? What do effective permissions and separation of duties establish? |
| `key-use-binding` | Which exact key/version do writers, readers, validators and dependent services use? |
| `rotation-adoption` | Did rotation complete, did dependents adopt the new version, and how are rollout and rollback handled? |
| `historical-data` | What protects existing ciphertext, backups, replicas, snapshots and archives? Has required rewrapping or re-encryption actually completed? |
| `backup-recovery` | What recovery custody and scoped restore-test evidence exists? |
| `revocation-retirement` | Can old material still be used? Are dependencies, retention, revocation and approved retirement documented? |
| `monitoring-response` | Are key uses and privileged changes logged, monitored and covered by compromise-response procedures? |
| `policy-validation` | Which policy, cryptoperiod, validation requirement and approved exception applies to this exact use? |

Use four evidence states: **observed** for a bounded source fact; **owner-attested** for a named owner's dated statement; **unknown** when reviewed evidence cannot answer the question; and **not-assessed** when the area was not reviewed. A statement can contain a known gap or weakness while its evidence state is observed. These states are not security ratings. Do not infer destruction from a changed key ID, successful recovery from escrow, historical-data migration from rotation, or module validation from the presence of an approved algorithm. Explain contradictory evidence and keep the scope of each statement narrow.

Use NIST SP 800-57 Part 1 Rev. 5 (final, May 4, 2020) for key-lifecycle guidance; keep the Part 1 Rev. 6 initial public draft separate. NIST SP 800-130 (final, August 15, 2013) covers key-management-system design, and SP 800-152 (final, October 28, 2015) adds a federal profile whose applicability must be established. Consult the current publisher record and the approved agency or organizational baseline before treating any statement as binding. These sources do not replace owner knowledge or operating evidence.

- [SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [SP 800-57 Part 1 Rev. 6 draft](https://csrc.nist.gov/pubs/sp/800/57/pt1/r6/ipd)
- [SP 800-130](https://csrc.nist.gov/pubs/sp/800/130/final)
- [SP 800-152](https://csrc.nist.gov/pubs/sp/800/152/final)
