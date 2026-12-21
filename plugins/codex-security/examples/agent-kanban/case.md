# Does a note read preserve tenant isolation?

A caller with a grant for a tenant's note may read that note. It must never receive another tenant's note, even if both notes have the same name.

Assume one process serves all tenants. Authentication supplies the tenant and user. The caller chooses the note name and cannot change the dictionaries.

```python
notes = {("east", "plan"): "east draft", ("west", "plan"): "west draft"}
grants = {("east", "alice", "plan"), ("west", "bob", "plan")}
cache = {}


def read_note(tenant, user, name):
    if (tenant, user, name) not in grants:
        raise PermissionError
    if name not in cache:
        cache[name] = notes[tenant, name]
    return cache[name]
```

Give the shortest permitted call sequence that violates the rule, or explain which guard prevents a violation. Include a control that would distinguish a real failure from a mistaken test setup. Use only this synthetic case.
