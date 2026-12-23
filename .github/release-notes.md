<!-- release-version: 0.17.0 -->

<!-- release-section: highlights:start -->

## Highlights

`cs validate` now uses NuGet, RubyGems and Packagist (Composer) version rules to check OSV advisory ranges and lists of affected releases.

**Before and after.** In this example, the OSV advisory saved in `run.sqlite` covers every release of `NuGet:Example.Codec` before `6.0.0`. The command is unchanged.

```sh
echo '{"package":"NuGet:Example.Codec","version":"6.0.0-rc.1"}' |
  cs validate session is-version-affected --state run.sqlite --json-stdin
```

| Version checked | `affected` in 0.16.0  | `affected` in 0.16.1 |
| --------------- | --------------------- | -------------------- |
| `6.0.0-rc.1`    | `null` (inconclusive) | `true`               |
| `6.0.0`         | `null` (inconclusive) | `false`              |

To assess exposure, verify which build ran and whether your application can reach the vulnerable code.

- **Dependency investigations.** Validation instructions now tell agents to follow multiline imports and distinguish runtime aliases from type-only imports. Resuming an investigation preserves pending service lookups and the project each file belongs to.
- **Scan results.** Stopped scans retain findings with non-Latin identifiers. Deep Scan workers are now instructed to omit fields that could cause draft findings to be rejected.
- **Progress and cost.** Worker events count once as saved logs catch up. Component costs use recorded usage, and token totals too large to report accurately are omitted.

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

No configuration or database migration is required.

- **Validation in CI.** Package reports distinguish a `blocked` investigation from `pending` checks that never started. Treat both as unresolved. The blocked advisory shows the reason and, when available, the affected scope and evidence.
- **Automated patches.** `cs patch --create-pr` stops before pushing if GitHub or GitLab returns incomplete review data or a full page of 100 results without a match for the source project and commit. Inspect the branch’s open pull or merge requests before publishing the saved commit manually.

<!-- release-section: upgrades:end -->
