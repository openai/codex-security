#!/usr/bin/env python3
"""Build a portable evidence-backed explorer. Python 3.12+, standard library only."""

import argparse
import hashlib
import json
import math
import os
import re
import stat
import sys
from itertools import pairwise
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate(model, assessment_bytes: bytes):
    """Check the explorer graph and its citations against the assessment before rendering.

    Args:
        model (dict): Parsed explorer JSON containing the graph, scenarios, and evidence.
        assessment_bytes (bytes): Original UTF-8 bytes used to match quotations, line ranges,
            and the optional assessment digest. Preserve the original line endings.

    Raises:
        ValueError: A graph relationship, layout value, or evidence check fails.
        KeyError: A required field is missing when accessed by name.
    """

    def indexed(items, key):
        """Index a model collection by its unique, nonempty string IDs."""
        require(
            isinstance(items, list) and all(isinstance(item, dict) for item in items),
            f"{key} must be a list of objects",
        )
        ids = [item.get("id") for item in items]
        require(all(isinstance(i, str) and i for i in ids), f"{key}: nonempty string IDs required")
        require(len(ids) == len(set(ids)), f"{key}: duplicate IDs")
        return dict(zip(ids, items))

    nodes, edges, scenarios, evidence = (
        indexed(model.get(k), k) for k in ("nodes", "edges", "scenarios", "evidence")
    )
    regions = indexed(model.get("regions", []), "regions")
    require(nodes, "At least one node is required")
    if "metadata" in model:
        metadata = model["metadata"]
        require(isinstance(metadata, list), "metadata must be an array of {label, value} objects")
        for i, item in enumerate(metadata):
            require(
                isinstance(item, dict)
                and all(isinstance(item.get(k), str) for k in ("label", "value")),
                f"metadata[{i}] must have string label and value",
            )

    def number(v, label):
        require(
            isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v),
            f"{label}: finite number required",
        )

    for axis in ("width", "height"):
        v = model["canvas"][axis]
        number(v, f"canvas.{axis}")
        require(v > 0, f"canvas.{axis} must be positive")
    for item in [*nodes.values(), *regions.values()]:
        for k in ("x", "y", "w", "h"):
            number(item[k], f"{item['id']}.{k}")
        require(item["w"] > 0 and item["h"] > 0, f"{item['id']}: dimensions must be positive")
        require(isinstance(item.get("title"), str), f"{item['id']}.title must be a string")
    for e in edges.values():
        require(
            e.get("label") is None or isinstance(e["label"], str),
            f"{e['id']}.label must be a string when supplied",
        )
        require(e["from"] in nodes and e["to"] in nodes, f"{e['id']}: unresolved endpoint")
        require(len(e["points"]) >= 2, f"{e['id']}: at least two route points required")
        for point in e["points"]:
            require(len(point) == 2, f"{e['id']}: point needs x,y")
            for v in point:
                number(v, e["id"])
        for k in ("labelX", "labelY"):
            number(e[k], f"{e['id']}.{k}")

    def unique_resolved_ids(values, resolved):
        return (
            isinstance(values, list)
            and all(isinstance(i, str) and i in resolved for i in values)
            and len(values) == len(set(values))
        )

    if "overviewEdges" in model:
        require(
            unique_resolved_ids(model["overviewEdges"], edges),
            "overviewEdges must contain unique resolved edge IDs (may be empty)",
        )

    def id_array(item, field):
        values = item.get(field, [])
        require(
            isinstance(values, list) and all(isinstance(ref, str) for ref in values),
            f"{item['id']}: {field} must be an array of string IDs",
        )
        return values

    def refs(item):
        for ref in id_array(item, "evidence"):
            require(ref in evidence, f"{item['id']}: unresolved evidence {ref}")

    for n in nodes.values():
        require(
            n.get("subtitle") is None or isinstance(n["subtitle"], str),
            f"{n['id']}.subtitle must be a string when supplied",
        )
        refs(n)

    def source_roles(items, label, participant=False, routes=()):
        roles = indexed(items, f"{label}: source roles")
        for item in roles.values():
            node = item.get("node")
            require(
                "node" in item and (node in nodes or (node is None and not participant)),
                f"{label}: source node must resolve or explicitly be null",
            )
            kinds = (
                {"authorized-user"}
                if participant
                else {"adversary", "compromised-component", "untrusted-input", "unknown"}
            )
            require(item.get("kind") in kinds, f"{label}: invalid source role kind")
            if participant:
                require(
                    nodes[node].get("kind") == "actor",
                    f"{label}: authorized user needs an actor node, not its receiving component",
                )
            for key in (
                ("label", "description") if participant else ("label", "description", "authority")
            ):
                require(
                    isinstance(item.get(key), str) and item[key].strip(),
                    f"{label}: source role requires {key}",
                )
            require(
                isinstance(item.get("evidence"), list) and item["evidence"],
                f"{label}: source role requires assessment evidence",
            )
            refs(item)
            if not participant:
                require(
                    item.get("basis") in {"scenario-assumption", "assessment-observed", "unknown"},
                    f"{label}: source role requires explicit basis",
                )
                if "routeIds" in item:
                    require(
                        isinstance(item["routeIds"], list)
                        and item["routeIds"]
                        and len(set(item["routeIds"])) == len(item["routeIds"])
                        and all(r in routes for r in item["routeIds"]),
                        f"{label}: source routeIds must resolve to scenario routes",
                    )

        return roles

    source_roles(model.get("participants", []), "participants", participant=True)

    def chain(item, scenario_id, route_id):
        """Return the edge IDs of a connected route after checking its assessment references."""
        ids = item.get("edges", [])
        require(
            isinstance(ids, list) and ids and all(i in edges for i in ids),
            f"{scenario_id}: route needs resolved edges",
        )
        require(len(ids) == len(set(ids)), f"{scenario_id}: route cannot repeat an edge")
        require(
            all(edges[a]["to"] == edges[b]["from"] for a, b in pairwise(ids)),
            f"{scenario_id}: disconnected route",
        )
        require(item.get("evidence"), f"{scenario_id}: route requires assessment evidence")
        refs(dict(item, id=route_id))
        return ids

    def applicable_routes(control, route_ids, sources):
        """Return route IDs selected by both the control and any sources it targets."""
        selected = control.get("routeIds", route_ids)
        if "sourceIds" in control:
            scopes = [sources[key].get("routeIds") for key in control["sourceIds"]]
            if None not in scopes:
                return set(selected).intersection(
                    route_id for scope in scopes for route_id in scope
                )
        return selected

    def step_number(step, steps, label):
        require(
            type(step) is int and 1 <= step <= len(steps),
            f"{label} must be a one-based scenario step",
        )
        return step

    for s in scenarios.values():
        refs(s)
        require(isinstance(s.get("steps"), list), f"{s['id']}: steps array required (may be empty)")
        require(
            all(i in nodes for i in id_array(s, "affectedNodes")),
            f"{s['id']}: unresolved affected node",
        )
        require(
            all(i in edges for i in id_array(s, "affectedEdges")),
            f"{s['id']}: unresolved affected edge",
        )
        if "focusNodes" in s:
            require(
                isinstance(s["focusNodes"], list) and all(i in nodes for i in s["focusNodes"]),
                f"{s['id']}: unresolved focus node",
            )
        routes = s.get("routes", [])
        require(isinstance(routes, list), f"{s['id']}: routes must be an array")
        route_edges = {r["id"]: set() for r in routes}
        require(len(route_edges) == len(routes), f"{s['id']}: duplicate route ID")
        sources = source_roles(s.get("sources", []), s["id"], routes=route_edges)
        unordered_alternatives = (
            s.get("sourceMode") == "alternatives" and not s["steps"] and not routes
        )
        if len(sources) > 1 or "sourceMode" in s:
            require(
                s.get("sourceMode") in {"alternatives", "combined"},
                f"{s['id']}: multiple sources need explicit sourceMode",
            )
        for source in sources.values():
            for field, resolved in (("relatedNodes", nodes), ("relatedEdges", edges)):
                if field in source:
                    require(
                        unordered_alternatives,
                        f"{source['id']}: source relationships require alternative unordered views without routes",
                    )
                    require(
                        unique_resolved_ids(source[field], resolved),
                        f"{source['id']}: {field} must contain unique resolved IDs (may be empty)",
                    )
        required_arrivals = set()
        for route in routes:
            require(
                isinstance(route.get("id"), str) and route["id"] and route.get("label"),
                f"{s['id']}: route ID and label required",
            )
            require(
                "focusNodes" in s, f"{s['id']}: routes require explicit focusNodes (may be empty)"
            )
            ids = chain(route, s["id"], route["id"])
            main_positions = {key: index for index, key in enumerate(ids)}
            route_edges[route["id"]].update(main_positions)
            # One iterator ensures each step matches a later main edge.
            remaining = iter(ids)
            step_ids = [t["edge"] for t in s["steps"]]
            require(
                all(edge in remaining for edge in step_ids),
                f"{s['id']}: route must contain the scenario steps in order",
            )
            first_visit = {edges[ids[0]]["from"]: -1}
            for key, index in main_positions.items():
                first_visit.setdefault(edges[key]["to"], index)
            attached = set(first_visit)
            for branch in route.get("branches", []):
                branch_ids = chain(branch, s["id"], route["id"])
                origin = edges[branch_ids[0]]["from"]
                require(origin in attached, f"{s['id']}: unattached route branch")
                require(
                    main_positions.keys().isdisjoint(branch_ids),
                    f"{s['id']}: branch repeats a main route edge",
                )
                require(
                    not ("beforeStep" in branch and "afterStep" in branch),
                    f"{s['id']}: branch cannot have both beforeStep and afterStep",
                )
                if "afterStep" in branch:
                    step_number(branch["afterStep"], s["steps"], f"{s['id']}: afterStep")
                if "beforeStep" in branch:
                    step = step_number(branch["beforeStep"], s["steps"], f"{s['id']}: beforeStep")
                    decision = step_ids[step - 1]
                    require(
                        origin in first_visit and first_visit[origin] <= main_positions[decision],
                        f"{s['id']}: beforeStep branch must start on the route at or before its decision",
                    )
                    if origin == edges[decision]["to"]:
                        required_arrivals.add((route["id"], step))
                attached.update(edges[key]["to"] for key in branch_ids)
                route_edges[route["id"]].update(branch_ids)
        for step in s["steps"]:
            require(
                step["from"] in nodes and step["to"] in nodes, f"{s['id']}: unresolved step node"
            )
            require(step.get("edge") in edges, f"{s['id']}: unresolved step edge")
            edge = edges[step["edge"]]
            require(
                (edge["from"], edge["to"]) == (step["from"], step["to"]),
                f"{s['id']}: step edge does not connect stated nodes",
            )
        step_edges = {step["edge"] for step in s["steps"]}
        scenario_edges = step_edges.union(s.get("affectedEdges", []), *route_edges.values())
        continuous = bool(routes) or all(a["to"] == b["from"] for a, b in pairwise(s["steps"]))
        controls = indexed(s.get("controls", []), f"{s['id']}: controls")
        for c in controls.values():
            require(c["kind"] in ("existing", "proposed"), f"{c['id']}: invalid control kind")
            refs(c)
            require(
                all(i in nodes for i in id_array(c, "nodes")), f"{c['id']}: unresolved control node"
            )
            require(
                all(i in edges for i in id_array(c, "edges")), f"{c['id']}: unresolved control edge"
            )
            for field, resolved in (("sourceIds", sources), ("routeIds", route_edges)):
                if field in c:
                    require(
                        c[field] and unique_resolved_ids(c[field], resolved),
                        f"{c['id']}: {field} must contain nonempty unique resolved IDs",
                    )
                    if field == "sourceIds":
                        require(
                            s.get("sourceMode") == "alternatives",
                            f"{c['id']}: source-scoped controls require alternative sources; combined semantics are not inferred",
                        )
            applicable_ids = applicable_routes(c, route_edges, sources)
            require(
                not route_edges or applicable_ids,
                f"{c['id']}: sourceIds and routeIds must share a route",
            )
            effect = c.get("effect")
            if effect is None:
                continue  # Legacy descriptive overlays never acquire blocking semantics.
            require(isinstance(effect, dict), f"{c['id']}: effect must be an object")
            require(
                effect.get("outcome")
                in ("blocks", "limits", "detects", "does-not-block", "unknown"),
                f"{c['id']}: invalid control outcome",
            )
            require(
                effect.get("basis") in ("declared", "verified", "hypothetical", "unverified"),
                f"{c['id']}: invalid effect basis",
            )
            require(
                (c["kind"] == "proposed") == (effect["basis"] == "hypothetical"),
                f"{c['id']}: proposals require hypothetical basis; existing controls cannot use it",
            )
            require(c.get("evidence"), f"{c['id']}: effects require assessment evidence")
            for field in ("label", "reason", "conditions", "residual"):
                require(
                    isinstance(effect.get(field), str) and effect[field].strip(),
                    f"{c['id']}: effect.{field} is required",
                )
            if "traffic" in effect:
                require(
                    effect["outcome"] == "blocks" and effect["traffic"] in ("stops", "continues"),
                    f"{c['id']}: traffic must be stops or continues on a blocking effect",
                )
            stopping = effect["outcome"] == "blocks" and effect.get("traffic", "stops") == "stops"
            if "arrival" in effect:
                require(
                    stopping and isinstance(effect["arrival"], bool),
                    f"{c['id']}: arrival must be a boolean on a traffic-stopping block",
                )
            if "edge" in effect:
                require(effect["edge"] in edges, f"{c['id']}: unresolved effect edge")
                if sources and unordered_alternatives:
                    for source in sources.values():
                        if c.get("sourceIds") and source["id"] not in c["sourceIds"]:
                            continue
                        source_edges = source.get("relatedEdges", s.get("affectedEdges", []))
                        require(
                            effect["edge"] in source_edges,
                            f"{c['id']}: effect edge is outside source {source['id']}",
                        )
                else:
                    require(
                        effect["edge"] in scenario_edges,
                        f"{c['id']}: effect edge is outside this scenario",
                    )
                require(
                    all(effect["edge"] in route_edges[key] for key in applicable_ids),
                    f"{c['id']}: effect edge must occur in each applicable route",
                )
            if "step" in effect:
                step = step_number(effect["step"], s["steps"], f"{c['id']}: effect.step")
                require(
                    s["steps"][step - 1]["edge"] == effect.get("edge"),
                    f"{c['id']}: effect edge must match its scenario step",
                )
            if effect["outcome"] == "blocks":
                require(
                    effect["basis"] != "unverified", f"{c['id']}: unverified effect cannot block"
                )
            marker = effect.get("marker")
            if stopping:
                require(
                    "step" in effect and marker is not None,
                    f"{c['id']}: blocking needs a step and marker",
                )
                require(
                    continuous,
                    f"{c['id']}: blocking needs a continuous ordered path; separate independent branches",
                )
                require(
                    len(s["steps"]) == len(step_edges),
                    f"{c['id']}: blocking cannot reuse an edge; separate repeated traversals",
                )
                require(
                    effect.get("arrival")
                    or all(
                        (key, effect["step"]) not in required_arrivals for key in applicable_ids
                    ),
                    f"{c['id']}: beforeStep branch at the stopping decision destination requires arrival:true",
                )
            if marker is not None:
                require(isinstance(marker, dict), f"{c['id']}: marker must be an object")
                require("edge" in effect, f"{c['id']}: marker needs an effect edge")
                for field in ("at", "x", "y", "w"):
                    number(marker.get(field), f"{c['id']}.marker.{field}")
                require(0 < marker["at"] < 1, f"{c['id']}: marker.at must be inside the edge")
                require(marker["w"] >= 180, f"{c['id']}: marker width must be at least 180")
                require(
                    0 <= marker["x"] <= model["canvas"]["width"] - marker["w"]
                    and 0 <= marker["y"] <= model["canvas"]["height"] - 72,
                    f"{c['id']}: marker label must fit the canvas (height 72)",
                )
                points = edges[effect["edge"]]["points"]
                require(
                    any(a != b for a, b in pairwise(points)),
                    f"{c['id']}: marker edge must have nonzero length",
                )
    # Byte lines keep CR, LF and CRLF intact and leave Unicode separators inside the line.
    lines = assessment_bytes.splitlines(keepends=True)
    for e in evidence.values():
        require(
            isinstance(e.get("quote"), str) and e["quote"].strip(), f"{e['id']}: quotation required"
        )
        # A lone surrogate in a JSON quote cannot match strictly decoded UTF-8 input.
        quote_bytes = e["quote"].encode("utf-8", errors="surrogatepass")
        require(
            quote_bytes in assessment_bytes, f"{e['id']}: quotation is not exact assessment text"
        )
        if "startLine" in e or "endLine" in e:
            a, b = e.get("startLine"), e.get("endLine")
            require(
                type(a) is int and type(b) is int and 1 <= a <= b <= len(lines),
                f"{e['id']}: invalid assessment line range",
            )
            require(
                quote_bytes in b"".join(lines[a - 1 : b]),
                f"{e['id']}: quotation outside stated range",
            )
        paths = e.get("paths", [])
        require(
            isinstance(paths, list) and all(isinstance(path, str) for path in paths),
            f"{e['id']}: paths must be an array of strings",
        )
        for path in paths:
            require(path in e["quote"], f"{e['id']}: cited path not present in quotation: {path}")
    if model.get("assessmentSha256"):
        require(
            hashlib.sha256(assessment_bytes).hexdigest() == model["assessmentSha256"],
            "Assessment SHA256 mismatch",
        )


def embedded(value):
    """Encode a value as JSON for an HTML script element, escaping HTML delimiters."""
    return (
        json.dumps(value, ensure_ascii=False, allow_nan=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def enters_node(start, end, node):
    """Return whether the segment between two (x, y) points enters the open node rectangle.

    Contact with an edge or corner alone is allowed when routing a connector.
    """
    enter, leave = 0, 1
    for a, b, low, size in zip(start, end, (node["x"], node["y"]), (node["w"], node["h"])):
        high = low + size
        if a == b:
            if not low < a < high:
                return False
        else:
            first, last = sorted(((low - a) / (b - a), (high - a) / (b - a)))
            enter, leave = max(enter, first), min(leave, last)
    return enter < leave


def connector_warnings(model):
    """Yield layout warnings for diagonal end bends and connectors that enter node interiors."""
    for edge in model["edges"]:
        segments = [(a, b) for a, b in pairwise(edge["points"]) if a != b]
        diagonal = [a[0] != b[0] and a[1] != b[1] for a, b in segments]
        if len(segments) > 1:
            for index, neighbor, port in ((0, 1, "source"), (-1, -2, "destination")):
                if diagonal[index] and not diagonal[neighbor]:
                    yield f"{edge['id']}: diagonal {port} leg meets an axis-aligned segment. Check the adjacent bend."
        for node in model["nodes"]:
            if any(enters_node(a, b, node) for a, b in segments):
                yield f"{edge['id']}: enters node {node['id']}. Route outside its box."


def check_file(path: Path, *, output=False) -> os.stat_result | None:
    """Check parents before using them, including when creating a new output tree."""
    for parent in reversed(path.parents):
        try:
            info = parent.lstat()
        except FileNotFoundError:
            if not output:
                raise
            parent.mkdir()
            continue
        # macOS exposes its temporary directories through these system aliases.
        if (
            sys.platform == "darwin"
            and parent in (Path("/tmp"), Path("/var"))
            and parent.resolve() == Path("/private", parent.name)
        ):
            continue
        junction = os.name == "nt" and info.st_reparse_tag == stat.IO_REPARSE_TAG_MOUNT_POINT
        require(
            stat.S_ISDIR(info.st_mode) and not junction, f"Expected unlinked directory: {parent}"
        )
    try:
        info = path.lstat()
    except FileNotFoundError:
        if output:
            return None
        raise
    require(stat.S_ISREG(info.st_mode), f"Expected regular file without symbolic links: {path}")
    if output:
        require(info.st_nlink == 1, f"Output must not have hard links: {path}")
    return info


def write_explorer(path: Path, contents: bytes, sources):
    """Check the opened file before truncating it, even if a path changed during the build."""
    expected = check_file(path, output=True)
    flags = os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if expected is None:
        flags |= os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0), 0o666), "wb") as stream:
        current = [check_file(source) for source in sources]
        named = check_file(path)
        opened = os.fstat(stream.fileno())
        require(
            os.path.samestat(opened, named)
            and (expected is None or os.path.samestat(opened, expected)),
            "output changed during the build",
        )
        require(
            not any(os.path.samestat(opened, source) for source in (*sources.values(), *current)),
            "output must not overwrite the model or assessment input",
        )
        require(opened.st_nlink == 1, f"Output must not have hard links: {path}")
        stream.truncate(0)
        stream.write(contents)


def main():
    """Validate the assessment and model, write a self-contained HTML file, and print layout warnings."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path)
    parser.add_argument("--assessment", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        sources = {path: check_file(path) for path in (args.model, args.assessment)}
        model = json.loads(args.model.read_text(encoding="utf-8-sig"))
        assessment_bytes = args.assessment.read_bytes()
        assessment = assessment_bytes.decode("utf-8")
        validate(model, assessment_bytes)
        assets = Path(__file__).resolve().parents[1] / "assets"
        template = (assets / "explorer.html").read_text(encoding="utf-8")
        inputs = {"model.json": embedded(model), "assessment.json": embedded(assessment)}

        def replace(match):
            filename = match.group(1)
            if filename in inputs:
                return inputs[filename]
            return (assets / filename).read_text(encoding="utf-8")

        # Replace only template tokens, never token-like text in inserted source data.
        result = re.sub(r"/\* embed ([a-z0-9-]+\.[a-z]+) \*/", replace, template)
        contents = result.replace("\n", os.linesep).encode("utf-8")
        write_explorer(args.output, contents, sources)
        print(
            f"Built {args.output} ({len(model['nodes'])} nodes, {len(model['scenarios'])} scenarios)"
        )
        for warning in connector_warnings(model):
            print(f"Connector warning: {warning}")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(2, f"Build error: {exc}\n")


if __name__ == "__main__":
    main()
