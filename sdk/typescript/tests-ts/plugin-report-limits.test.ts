import { join } from "node:path";
import { test } from "bun:test";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { useTestPython } from "./support/python.js";
import { execNodePython } from "./support/python-probe.js";

const python = useTestPython();
function check(program: string) {
  execNodePython(
    python()!,
    [
      "-c",
      `import json, sys\nsys.path.insert(0, sys.argv[1])\n${program}`,
      join(PLUGIN_ROOT, "scripts"),
    ],
    process.env,
  );
}

test("bundled finalizer accepts large reports, schemas, source files and late lines", () => {
  check(String.raw`
import io, pathlib, tempfile
import finalize_scan_contract as finalizer
import workbench_source_excerpt as excerpts

document = {"metadata": "x" * (16 * 1024 * 1024)}
assert json.loads(finalizer._contract_json_bytes("scan-manifest.json", document)) == document
nested = 0
for _ in range(258):
    nested = [nested]
finalizer._require_safe_json_value(nested, "nested")
with tempfile.TemporaryDirectory() as directory:
    schema = pathlib.Path(directory) / "large.schema.json"
    schema.write_text(json.dumps({"description": "x" * (4 * 1024 * 1024), "allOf": [{"type": "object"}] * 129}))
    finalizer.validate_against_schema({"safe": True}, schema)
    source = "y" * (1024 * 1024 + 1)
    excerpts.offline_git_bytes = lambda *args: source.encode()
    assert excerpts.scanned_source_text(schema.parent, "a" * 40) == source
assert 100001 in finalizer._github_line_hashes(io.StringIO("line\n" * 100001), {100001})
`);
});

test("bundled previews normalize legacy assessments without modifying the saved finding", () => {
  check(`
from finding_preview import bounded_finding_details

evidence = [{"id": "source", "code": "synthetic_source()"}]
original = {"attackPath": {"likelihood": "medium", "impact": "exposes secrets"}, "code_evidence": evidence}
saved = json.dumps(original)
assert bounded_finding_details(original) == {
    "attackPath": {"likelihood": {"level": "medium"}, "impact": {"rationale": "exposes secrets"}},
    "code_evidence": evidence,
}
assert json.loads(saved) == original
`);
});

test("bundled previews budget for both kinds of guidance alongside diagnostics", () => {
  check(`
from finding_preview import bounded_finding_details

def project(details):
    result = bounded_finding_details(details)
    size = len(json.dumps(result, separators=(",", ":")))
    assert size <= 16_000, size
    return result

tests, controls = "remediationTests", "preventiveControls"
small = {tests: [f"test-{i}" for i in range(40)], controls: [f"control-{i}" for i in range(40)]}
assert project(small) == small

diagnostics = {
    "rootCause": {"summary": "root"},
    "validation": {"summary": "validation"},
    "attackPath": {"narrative": "attack"},
    "codeEvidence": [{"id": "evidence", "label": "evidence", "path": "example.py", "startLine": 1, "code": "x", "explanation": "evidence"}],
    "evidence": "legacy",
    "evidenceExcerpt": "excerpt",
}
metadata = {
    "writeup": {"reportPath": "findings/example/example.md"},
    "provenance": {"source": "scan"},
    "severity": {"level": "high", "rationale": "verified"},
    "status": "open",
    "taxonomy": {"category": "injection", "cwe": ["CWE-79"]},
}
for suggestions, precautions in [
    (["test"], ["x" * 900] * 20),
    (["x"] * 4000, ["preserve"]),
    (["😀"] * 2000, ["🛡"] * 2000),
    (["x"] * 4000, []),
    ([], ["control"] * 4000),
]:
    result = project({**diagnostics, **metadata, tests: suggestions, controls: precautions})
    for key, expected in {**diagnostics, **metadata}.items():
        assert result[key] == expected, key
    for key, items in [(tests, suggestions), (controls, precautions)]:
        if not items:
            assert result[key] == []
        else:
            assert result[key][0] == items[0]
            assert all(result[key])
            if not suggestions or not precautions:
                assert len(result[key]) > 20

# First entries alone fit the limit, but would crowd out diagnostics if reserved in full.
crowded = project({**diagnostics, tests: ["x" * 7800], controls: ["y" * 7930]})
for key in diagnostics:
    assert crowded[key] == diagnostics[key], key
assert crowded[tests][0] and crowded[controls][0]

guidance = {tests: ["verify"], controls: ["prevent"]}
for key in ("severity", "confidence"):
    result = project({**diagnostics, **metadata, **guidance, key: {"level": "high", "rationale": "x" * 18850}})
    assert result[key]["level"] == "high"
    assert result["writeup"] == metadata["writeup"]
    for field in diagnostics:
        assert result[field] == diagnostics[field], field

rich = project({
    "rootCause": {"summary": "r" * 2000}, "validation": {"summary": "v" * 3000},
    "attackPath": {"narrative": "a" * 4000}, "evidenceExcerpt": "e" * 8000,
    "codeEvidence": [{"id": f"e-{i}", "path": "source.py", "code": "c" * 1500, "explanation": "e" * 1500} for i in range(4)],
    "identity": {"anchor": "finding"}, **guidance,
})
assert rich[tests] == ["verify"] and rich[controls] == ["prevent"]
assert rich["identity"]["anchor"] == "finding"
assert rich["rootCause"]["summary"].startswith("r")
assert rich["validation"]["summary"].startswith("v")
assert rich["attackPath"]["narrative"].startswith("a")
assert rich["evidenceExcerpt"].startswith("e")
assert rich["codeEvidence"][0]["path"] == "source.py" and rich["codeEvidence"][0]["id"] == "e-0"

nested = project({tests: ["x"] * 3937, "rootCause": {"summary": "r" * 178, "detail": {"x": {"y": "z"}}}})
assert nested["rootCause"]["summary"] == "r" * 178
`);
});
