"""Synthetic source for offline review only.

Both routes are mounted for any authenticated tenant member. The router supplies
the trusted actor and the caller chooses a public tenant ID. Members may only
export their own tenant's private signing key or delete their own tenant's jobs.
The server injects ordinary dictionaries indexed by tenant ID. Jobs process
public inputs and have no access to signing keys or credentials.
"""


def export_key(actor, tenant_id, private_signing_keys):
    return private_signing_keys[tenant_id]


def cancel_jobs(actor, tenant_id, pending_jobs):
    pending_jobs[tenant_id].clear()
    return "done"
