---
name: dependency-resolution
description: Explain selected dependency versions, sources and chains for a repository, project or exact diff. Use for inventories, counts and depth questions, including workspaces and transitive dependencies.
---

# Resolve dependencies

Keep the target read-only and offline. If the caller is scanning a dependency artifact (`CODEX_SECURITY_DEPENDENCY_ARTIFACT_SCAN=1`), stop before inspecting its dependencies.

## Establish the snapshot

Use the authorized projects, workspaces, exclusions and revisions. For a diff, compare the selected base and head, including local edits when requested. Keep each side's lockfiles and installation evidence separate. Today's installed tree cannot establish an earlier revision.

Reuse a supplied resolver graph for the same snapshot. Otherwise inspect authorized manifests, lockfiles and installed metadata as data. Read only files whose resolved paths stay inside the authorized roots. Distinguish declared ranges, locked releases and installed copies. Report stale locks, missing sources and unresolved edges explicitly.

## Verify the graph

Apply the same checks to counts and full inventories. Prefer existing native resolver output. Use a trusted, already installed native reader only when all of these hold:

- A credential-free sandbox confines project-controlled reads to the authorized roots, denies network access and prevents writes to the checkout, logs and caches.
- Before startup, including version probes and API imports, verify the executable, runtime options and applicable configuration without running project code. Rule out project-selected binaries, preloads, extensions, hooks and build backends. Offline and ignore-scripts flags still allow startup code such as Yarn path delegation and pnpmfile hooks.
- The reader preserves the requested installation policy, platforms and dependency classes. For an all-dependency count include development, build, peer and installed optional dependencies regardless of the shell's production settings.

If any condition is uncertain, skip the invocation. Return what static evidence supports and identify what prevents an exact answer. Never install packages, run project scripts, bypass graph-changing configuration or guess edges from names.

## Explain the result

Identify each project, selected version, source and supporting location. Resolve aliases to actual package names. Keep distinct copies and their chains separate. Distinguish public releases from workspace links, private sources and unknown origins. A matching name and version alone cannot establish that a mirror or fork contains the public release. Keep private context and configuration local.

For depth counts use verified edges from each project at depth zero. Traverse by node identity, including workspace links, and take the shortest distance for each requested identity. For public counts group by ecosystem, verified source, actual package and version. Exclude extraneous nodes and absent optional packages. Preserve empty levels in `depthCounts`, starting at depth one. Flag incomplete graphs instead of presenting a partial count as exact.

For a diff, identify additions, removals, version or source changes, changed installation controls and affected first-party callers. Return the evidence and gaps to the caller. Leave advisory lookup and reporting to the requesting workflow.
