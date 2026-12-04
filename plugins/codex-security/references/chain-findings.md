# Construct vulnerability chains

Before grouping the leads, look for a defect that supplies another defect’s prerequisite. **“Given X”** is a question. Which call gives this caller X? **“Could lead to Y”** is a question too. Which call actually does Y? Search the other leads, including blocked ones, and ordinary code. Repeat until you can walk from a realistic caller to a protected effect.

Check every handoff in current source. Show what each call returns or changes and why the next check accepts it. Verify the object, identity, scope, and timing. State the exact condition for a configuration-dependent link. Leave unexplained matches as questions. Drop contradicted links.

When combining defects increases harm or lowers required access, write a finding for the complete attack. Its title names the starting caller and final effect. Its attack path describes every call in order, including steps reported elsewhere. Extend a candidate that already covers this route. Keep distinct sequences through different broken controls, even when they reach the same effect. Grade the supported harm once from the original access under the scan’s rubric. It can warrant a higher severity than every component. Preserve other independently fixable findings at their standalone impact.
