"""Check assessment citations, route topology, and output handling for the explorer."""

import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest
from explorer_scripts import ExplorerScripts

SCRIPT = Path(__file__).parents[1] / "skills/threat-model-visualize/scripts/build_explorer.py"
spec = importlib.util.spec_from_file_location("builder", SCRIPT)
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
QUOTE = "policy denies this caller"


def edge(pair):
    return {
        "id": pair,
        "from": pair[0],
        "to": pair[1],
        "points": [[0, 0], [10, 0]],
        "labelX": 0,
        "labelY": 0,
    }


def step(pair):
    return {"edge": pair, "from": pair[0], "to": pair[1]}


def route(name, *edges):
    return {"id": name, "label": name, "edges": list(edges), "evidence": ["ev"]}


def source(name, **fields):
    return {
        "id": name,
        "node": "a",
        "kind": "adversary",
        "basis": "scenario-assumption",
        "label": name,
        "description": "Attempted request",
        "authority": "Valid session",
        "evidence": ["ev"],
        **fields,
    }


@pytest.fixture
def control():
    return {
        "id": "policy",
        "kind": "existing",
        "evidence": ["ev"],
        "effect": {
            "outcome": "blocks",
            "basis": "declared",
            "step": 1,
            "edge": "ab",
            "label": "Caller denied",
            "reason": "Policy denies caller",
            "conditions": "If enforced",
            "residual": "Other callers permitted",
            "marker": {"at": 0.5, "x": 0, "y": 0, "w": 240},
        },
    }


@pytest.fixture
def scenario(control):
    return {"id": "H1", "steps": [step("ab"), step("bc")], "controls": [control]}


@pytest.fixture
def model(scenario):
    return {
        "canvas": {"width": 800, "height": 500},
        "nodes": [
            {"id": name, "title": name, "x": i * 200, "y": 100, "w": 100, "h": 60}
            for i, name in enumerate("abcd")
        ],
        "edges": [edge("ab"), edge("bc")],
        "evidence": [{"id": "ev", "quote": QUOTE}],
        "scenarios": [scenario],
    }


def validate(model):
    builder.validate(model, QUOTE.encode())


def reject(model, message):
    with pytest.raises(ValueError, match=message):
        validate(model)


@pytest.mark.parametrize("field", ["nodes", "edges", "scenarios", "evidence"])
def test_graph_arrays_are_required_even_in_an_empty_view(model, field):
    model.update(edges=[], scenarios=[], evidence=[])
    validate(model)
    del model[field]
    reject(model, f"{field} must be a list")


def test_duplicate_ids_are_rejected(model):
    model["edges"].append(edge("ab"))
    reject(model, "edges: duplicate IDs")


def test_legacy_captions_and_controls_are_optional(model, control):
    model["nodes"][0]["subtitle"] = None
    model["edges"][0]["label"] = None
    model["overviewEdges"] = []
    del control["effect"]
    validate(model)


@pytest.mark.parametrize(
    ("record", "field", "value", "message"),
    [
        ("model", "metadata", [{"label": "Scope", "value": 1}], "string label and value"),
        ("model", "metadata", [None], "string label and value"),
        (
            "model",
            "regions",
            [{"id": "boundary", "x": 0, "y": 0, "w": 10, "h": 10}],
            "boundary.title",
        ),
        ("model", "overviewEdges", ["ab", "ab"], "overviewEdges"),
        ("model", "overviewEdges", ["missing"], "overviewEdges"),
        ("model", "overviewEdges", "ab", "overviewEdges"),
        ("node", "title", None, "a.title"),
        ("node", "subtitle", {}, "a.subtitle"),
        ("edge", "label", {}, "ab.label"),
        ("node", "evidence", {"ev": True}, "evidence must be an array"),
        ("scenario", "evidence", {"ev": True}, "evidence must be an array"),
        ("control", "evidence", {"ev": True}, "evidence must be an array"),
        ("scenario", "affectedNodes", "ab", "affectedNodes"),
        ("scenario", "affectedEdges", {"ab": True}, "affectedEdges"),
        ("control", "nodes", "ab", "nodes must be an array"),
        ("control", "edges", ["ab", None], "edges must be an array"),
        ("control", "evidence", [], "require assessment evidence"),
        ("quote", "quote", "policy allows this caller", "quotation is not exact"),
        ("quote", "quote", "\ud800", "quotation is not exact"),
        ("quote", "paths", "policy", "paths must be an array"),
        ("quote", "paths", ["policy", None], "paths must be an array"),
        ("quote", "paths", ["policy", "other"], "cited path not present"),
        ("step", "to", "c", "step edge does not connect"),
    ],
)
def test_malformed_graph_reports_offending_field(
    model, scenario, control, record, field, value, message
):
    records = {
        "model": model,
        "node": model["nodes"][0],
        "edge": model["edges"][0],
        "scenario": scenario,
        "control": control,
        "step": scenario["steps"][0],
        "quote": model["evidence"][0],
    }
    records[record][field] = value
    reject(model, message)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"marker": None}, "blocking needs a step and marker"),
        ({"marker": []}, "marker must be an object"),
        ({"step": 2}, "must match"),
        ({"edge": "missing"}, "unresolved effect edge"),
        ({"basis": "unverified"}, "unverified effect cannot block"),
        ({"arrival": "yes"}, "arrival must be a boolean"),
        ({"arrival": True, "traffic": "continues"}, "arrival must be a boolean"),
        ({"traffic": "maybe"}, "traffic must be stops or continues"),
        ({"traffic": "continues", "outcome": "limits"}, "traffic must be stops or continues"),
    ],
)
def test_invalid_effects(model, control, change, message):
    control["effect"].update(change)
    reject(model, message)


def test_proposed_control_cannot_claim_verified_prevention(model, control):
    control.update(kind="proposed")
    control["effect"]["basis"] = "verified"
    reject(model, "hypothetical")


@pytest.mark.parametrize(
    ("outcome", "extra"),
    [
        ("unknown", {"basis": "unverified"}),
        ("detects", {"marker": None}),
        ("blocks", {"traffic": "continues"}),
    ],
)
def test_nonstopping_effect_needs_no_sequence(model, scenario, control, outcome, extra):
    scenario["steps"] = []
    for key in ("step", "edge", "marker"):
        del control["effect"][key]
    control["effect"].update(outcome=outcome, **extra)
    validate(model)


def test_marker_fits_at_canvas_boundaries(model, control):
    marker = control["effect"]["marker"]
    # A 240 × 72 marker fits exactly at either corner of the 800 × 500 canvas.
    for x, y in ((0, 0), (560, 428)):
        marker.update(x=x, y=y)
        validate(model)
    for x, y in ((-1, 0), (0, -1), (561, 0), (0, 429)):
        marker.update(x=x, y=y)
        reject(model, "marker label must fit")


def test_route_bridges_disconnected_steps_but_cannot_reuse_a_step_edge(model, scenario):
    model["edges"].extend([edge("ba"), edge("ac")])
    scenario["steps"] = [step("ab"), step("ba"), step("ab")]
    reject(model, "cannot reuse an edge")
    scenario["steps"] = [step("ab"), step("ac")]
    reject(model, "continuous ordered path")
    scenario.update(routes=[route("r", "ab", "ba", "ac")], focusNodes=[])
    validate(model)


@pytest.fixture
def path(scenario):
    path = route("r", "ab", "bc")
    scenario.update(routes=[path], focusNodes=["c"])
    return path


def test_route_requires_explicit_focus(model, scenario, path):
    del scenario["focusNodes"]
    reject(model, "explicit focusNodes")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"edges": ["bc", "ab"]}, "disconnected route"),
        ({"edges": ["bc"]}, "steps in order"),
        ({"evidence": []}, "route requires assessment evidence"),
        ({"branches": [{"edges": ["da"], "evidence": ["ev"]}]}, "unattached"),
        (
            {"branches": [{"edges": ["cd"], "evidence": ["ev"], "beforeStep": 1}]},
            "at or before its decision",
        ),
    ],
)
def test_invalid_routes(model, path, change, message):
    model["edges"].extend([edge("da"), edge("cd")])
    path.update(change)
    reject(model, message)


@pytest.mark.parametrize("field", ["beforeStep", "afterStep"])
def test_branch_names_one_existing_step(model, path, field):
    model["edges"].append(edge("bd"))
    branch = {"edges": ["bd"], "evidence": ["ev"], field: 2}
    path["branches"] = [branch]
    validate(model)
    for value in (0, 3, True, "1"):
        branch[field] = value
        reject(model, f"{field} must be a one-based")
    branch.update(beforeStep=1, afterStep=2)
    reject(model, "cannot have both")


@pytest.mark.parametrize(
    ("kind", "basis"), [("existing", "declared"), ("proposed", "hypothetical")]
)
def test_revisited_decision_still_requires_receipt(model, scenario, path, control, kind, basis):
    model["edges"].extend([edge("cb"), edge("bd")])
    scenario["steps"] = [step("bc"), step("cb")]
    path.update(
        edges=["ab", "bc", "cb"], branches=[{"edges": ["bd"], "evidence": ["ev"], "beforeStep": 2}]
    )
    control["kind"] = kind
    effect = control["effect"]
    effect.update(basis=basis, edge="bc")
    validate(model)
    effect.update(edge="cb", step=2, arrival=False)
    reject(model, "destination requires arrival:true")
    effect["arrival"] = True
    validate(model)


@pytest.fixture
def alternatives(scenario, path):
    other = route("other", "ab", "bc")
    scenario["routes"].append(other)
    scenario.update(
        sourceMode="alternatives",
        sources=[source("first", routeIds=["r"]), source("second", routeIds=["other"])],
    )
    return other


def test_control_ids_are_unique_nonempty_strings(model, scenario, control):
    scenario["controls"] = [None]
    reject(model, "controls must be a list of objects")
    scenario["controls"] = [control]
    for invalid in (None, "", 7, []):
        control["id"] = invalid
        reject(model, "controls: nonempty string IDs")
    control["id"] = "7"
    validate(model)
    scenario["controls"].append(control.copy())
    reject(model, "controls: duplicate IDs")


def test_control_must_apply_to_at_least_one_route(model, alternatives, control):
    control.update(sourceIds=["second"], routeIds=["r"])
    reject(model, "sourceIds and routeIds must share a route")
    del control["effect"]
    reject(model, "sourceIds and routeIds must share a route")
    control["routeIds"].append("other")
    validate(model)


def test_arrival_check_applies_only_to_reachable_decisions(model, alternatives, control):
    model["edges"].append(edge("bd"))
    alternatives["branches"] = [{"edges": ["bd"], "evidence": ["ev"], "beforeStep": 1}]
    control["sourceIds"] = ["first"]
    validate(model)
    control["sourceIds"] = ["second"]
    reject(model, "destination requires arrival:true")
    control.update(sourceIds=["first", "second"], routeIds=["r"])
    validate(model)


def test_effect_edge_must_exist_on_every_applicable_route(model, scenario, control, alternatives):
    alternatives["edges"] = ["bc"]
    scenario["steps"] = []
    effect = control["effect"]
    del effect["step"]
    effect["traffic"] = "continues"
    reject(model, "each applicable route")
    control.update(sourceIds=["first"], routeIds=["r", "other"])
    validate(model)
    control["sourceIds"].append("second")
    reject(model, "each applicable route")
    control["routeIds"] = ["r"]
    validate(model)
    control["sourceIds"] = ["first"]
    del control["routeIds"], scenario["sources"][0]["routeIds"]
    reject(model, "each applicable route")
    del effect["traffic"]
    effect["outcome"] = "detects"
    reject(model, "each applicable route")
    control["routeIds"] = ["r"]
    validate(model)


def test_control_scopes_require_resolved_ids_and_alternative_sources(
    model, scenario, control, alternatives
):
    for field, valid in (("sourceIds", "first"), ("routeIds", "r")):
        for invalid in ([], ["missing"], [valid, valid], valid):
            control[field] = invalid
            reject(model, f"{field} must contain nonempty unique resolved")
        control[field] = [valid]
    validate(model)
    scenario["sourceMode"] = "combined"
    reject(model, "combined semantics")
    del control["sourceIds"]
    validate(model)


@pytest.mark.parametrize(
    ("field", "invalid", "message"),
    [
        ("node", "unknown", "source node"),
        ("evidence", [], "requires assessment evidence"),
        ("authority", "", "requires authority"),
        ("basis", "inferred-safe", "explicit basis"),
        ("kind", "authenticated", "invalid source role"),
        ("routeIds", ["missing"], "source routeIds"),
    ],
)
def test_invalid_sources(model, scenario, path, field, invalid, message):
    scenario["sources"] = [source("sender", **{field: invalid})]
    reject(model, message)


def test_distinguishes_unmapped_source_from_authorized_actor(model, scenario):
    scenario["sources"] = [source("outside", node=None)]
    model["participants"] = [source("normal", node="b", kind="authorized-user")]
    reject(model, "authorized user needs an actor")
    model["nodes"][1]["kind"] = "actor"
    validate(model)


def test_source_relationships_require_unordered_alternatives(model, scenario):
    origin = source("first")
    scenario["sources"] = [origin, source("second")]
    reject(model, "explicit sourceMode")
    scenario["sourceMode"] = "alternatives"
    origin.update(relatedNodes=[], relatedEdges=[])
    reject(model, "unordered views")
    scenario.update(steps=[], controls=[])
    validate(model)
    for field, value in (
        ("relatedNodes", ["missing"]),
        ("relatedNodes", ["a", "a"]),
        ("relatedEdges", ["missing"]),
    ):
        origin[field] = value
        reject(model, "unique resolved")
        origin[field] = []
    scenario["sourceMode"] = "combined"
    reject(model, "unordered views")
    scenario.update(sourceMode="alternatives", routes=[route("r", "ab")], focusNodes=[])
    reject(model, "without routes")


def test_effect_edge_honors_overrides_for_every_source_in_scope(model, scenario, control):
    second = source("second")
    scenario.update(
        steps=[], sourceMode="alternatives", sources=[source("first"), second], affectedEdges=["ab"]
    )
    effect = control["effect"]
    del effect["step"]
    effect["traffic"] = "continues"
    validate(model)
    second["relatedEdges"] = []
    reject(model, "outside source second")
    second["relatedEdges"] = ["bc"]
    reject(model, "outside source second")
    del effect["traffic"]
    effect.update(outcome="detects", edge="bc")
    reject(model, "outside source first")
    control["sourceIds"] = ["second"]
    validate(model)


def test_connector_warnings_identify_bent_legs_and_node_interiors(model):
    ab, bc = model["edges"]
    ab["points"] = [[100, 130], [100, 130], [150, 127], [150, 150], [200, 152]]
    bc["points"] = [[300, 130], [380, 130], [420, 130], [420, 160]]
    warnings = list(builder.connector_warnings(model))
    for issue in ("ab: diagonal source leg", "ab: diagonal destination leg", "bc: enters node c"):
        assert any(issue in warning for warning in warnings)
    ab["points"] = [[100, 100], [200, 160]]
    model["nodes"][2].update(x=0, y=200)
    bc["points"] = [[200, 100], [100, 200]]
    assert not list(builder.connector_warnings(model))


def test_assessment_citations_use_exact_byte_lines_and_digest(model):
    separators = "\v\f\x1c\x1d\x1e\x85\u2028\u2029"
    quote = f"{QUOTE}\rDetails: 日本語\nEnd"
    data = f"Context: café{separators}continued\r\n{quote}".encode()
    citation = model["evidence"][0]
    citation.update(quote=quote, startLine=2, endLine=4, paths=["policy", "日本語"])
    model["assessmentSha256"] = hashlib.sha256(data).hexdigest()
    builder.validate(model, data)
    with pytest.raises(ValueError, match="Assessment SHA256 mismatch"):
        builder.validate(model, data.replace(b"\r\n", b"\n"))
    citation["endLine"] = 3
    with pytest.raises(ValueError, match="quotation outside stated range"):
        builder.validate(model, data)
    for start, end in ((10, 12), (True, 4), (1, True)):
        citation.update(startLine=start, endLine=end)
        with pytest.raises(ValueError, match="invalid assessment line range"):
            builder.validate(model, data)


def inputs(tmp_path, model, assessment=None):
    base = tmp_path / "model.json"
    source = tmp_path / "assessment.md"
    base.write_text(json.dumps(model, ensure_ascii=False), encoding="utf-8-sig")
    source.write_bytes(QUOTE.encode() if assessment is None else assessment)
    return base, source


def build(model, source, output, error=None):
    before = model.read_bytes(), source.read_bytes()
    result = subprocess.run(
        [sys.executable, SCRIPT, model, "--assessment", source, "--output", output],
        text=True,
        capture_output=True,
    )
    assert (model.read_bytes(), source.read_bytes()) == before
    if error:
        assert result.returncode == 2
        assert error in result.stderr
    else:
        assert result.returncode == 0, result.stderr


def test_standalone_html_preserves_literal_inputs_and_embeds_styles(model, tmp_path):
    tokens = "/* embed model.json */ /* embed assessment.json */ /* embed explorer.js */"
    assessment = f"\ufeffContext: café\r\n{tokens}\r</script><script>unsafe()</script> & 日本語\n"
    model["title"] = tokens
    model["evidence"][0]["quote"] = assessment
    model["assessmentSha256"] = hashlib.sha256(assessment.encode()).hexdigest()
    model["metadata"] = [{"label": "Scope", "value": "Quoted tokens"}]
    model["overviewEdges"] = ["ab"]
    output = tmp_path / "explorer.html"
    build(*inputs(tmp_path, model, assessment.encode()), output)
    html = output.read_text(encoding="utf-8")
    scripts = ExplorerScripts(html)
    assert json.loads(scripts.data["model-data"]) == model
    assert json.loads(scripts.data["assessment-data"]) == assessment
    assert "<script>unsafe()" not in html
    css = SCRIPT.parents[1] / "assets" / "explorer.css"
    assert css.read_text(encoding="utf-8").strip() in html


def test_failed_build_preserves_previous_explorer(model, tmp_path):
    model["metadata"] = {"fidelity": "simple"}
    output = tmp_path / "explorer.html"
    output.write_bytes(b"previous")
    build(*inputs(tmp_path, model), output, "metadata must be an array")
    assert output.read_bytes() == b"previous"


def test_unpaired_surrogate_preserves_previous_explorer(model, tmp_path):
    base, source = inputs(tmp_path, model)
    model["title"] = "\ud800"
    base.write_text(json.dumps(model), encoding="utf-8")
    output = tmp_path / "explorer.html"
    output.write_bytes(b"previous")
    build(base, source, output, "surrogates not allowed")
    assert output.read_bytes() == b"previous"


def test_replacing_checked_output_with_input_link_cannot_truncate_input(
    model, tmp_path, monkeypatch
):
    base, source = inputs(tmp_path, model)
    target = tmp_path / "explorer.html"
    target.write_bytes(b"previous")
    before = source.read_bytes()
    check = builder.check_file

    def replace_output(path, *, output=False):
        info = check(path, output=output)
        if output:
            target.unlink()
            target.hardlink_to(source)
        return info

    monkeypatch.setattr(builder, "check_file", replace_output)
    monkeypatch.setattr(
        sys, "argv", [str(SCRIPT), str(base), "--assessment", str(source), "--output", str(target)]
    )
    with pytest.raises(SystemExit) as error:
        builder.main()
    assert error.value.code == 2
    assert source.read_bytes() == before


def test_invalid_utf8_fails_before_quote_validation(model, tmp_path):
    output = tmp_path / "explorer.html"
    build(*inputs(tmp_path, model, b"x" * 8192 + b"\xff"), output, "byte 0xff in position 8192")
    assert not output.exists()


def symlink(link, source):
    try:
        link.symlink_to(source, target_is_directory=source.is_dir())
    except OSError as exc:
        pytest.skip(f"creating a symbolic link requires host support: {exc}")


@pytest.mark.parametrize("alias", ["direct", "symlink", "hardlink"])
def test_build_does_not_overwrite_inputs(model, tmp_path, alias):
    base, source = inputs(tmp_path, model)
    output = tmp_path / "explorer.html"
    if alias == "direct":
        output = base
    elif alias == "symlink":
        symlink(output, source)
    else:
        output.hardlink_to(source)
    build(base, source, output, "output must not overwrite" if alias == "direct" else "links")


def test_build_can_rebuild_from_hard_linked_inputs(model, tmp_path):
    base, source = inputs(tmp_path, model)
    (tmp_path / "other.md").hardlink_to(source)
    output = tmp_path / "new" / "explorer.html"
    build(base, source, output)
    output.write_bytes(b"previous")
    build(base, source, output)
    assert QUOTE in output.read_text(encoding="utf-8")


@pytest.mark.parametrize("link", ["symlink", "hardlink", "dangling"])
def test_build_leaves_linked_output_alone(model, tmp_path, link):
    base, source = inputs(tmp_path, model)
    output = tmp_path / "explorer.html"
    previous = tmp_path / "previous.html"
    if link != "dangling":
        previous.write_bytes(b"previous")
    if link == "hardlink":
        output.hardlink_to(previous)
    else:
        symlink(output, previous)
    build(base, source, output, "links")
    if link == "dangling":
        assert not previous.exists()
    else:
        assert previous.read_bytes() == b"previous"


@pytest.mark.parametrize("path", ["model", "assessment", "directory"])
def test_build_rejects_linked_paths(model, tmp_path, path):
    base, source = inputs(tmp_path, model)
    output = tmp_path / "new" / "explorer.html"
    link = tmp_path / "link"
    if path == "directory":
        symlink(link, tmp_path)
        output = link / "new" / "explorer.html"
    elif path == "model":
        symlink(link, base)
        base = link
    else:
        symlink(link, source)
        source = link
    build(base, source, output, "link")
    assert not output.parent.exists()
