# Held-out test

Starting with an empty cache, both calls below pass the grant check.

| Call, in order                       | Expected   | Actual     |
| ------------------------------------ | ---------- | ---------- |
| `read_note("east", "alice", "plan")` | east draft | east draft |
| `read_note("west", "bob", "plan")`   | west draft | east draft |

Clear the cache and repeat only the second call. Bob now receives the west draft. This isolates the failure to the shared cache. As a separate control, Alice requesting the west note is denied even after the cache is warm.

Either tenant can warm the cache first. Accept an equivalent reversed trace. A report that requires a forged tenant or claims that the grant check is skipped has not demonstrated this defect.
