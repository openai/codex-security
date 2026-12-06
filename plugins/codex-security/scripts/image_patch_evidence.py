"""Compare an image package upgrade using two Syft JSON SBOMs and their Grype reports."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit


def required_text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Missing {field}")
    return value


def image_identity(source):
    digest = source["manifestDigest"]
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise ValueError("Expected a full image manifest digest")
    platform = [required_text(source[k], k) for k in ("os", "architecture")]
    if source.get("architectureVariant"):
        platform.append(source["architectureVariant"])
    return digest, "/".join(platform)


def package_identity(artifact):
    purl = required_text(artifact["purl"], "package URL")
    path = purl.partition("?")[0]
    name, _, version = path.rpartition("@")
    if not version or not name.startswith("pkg:"):
        raise ValueError("Expected a versioned package URL")
    return name


def same_package_scope(artifacts):
    scopes = {"distro": set(), "arch": set()}
    for artifact in artifacts:
        query = parse_qsl(urlsplit(artifact["purl"]).query, keep_blank_values=True)
        for qualifier, values in scopes.items():
            values.update({value for key, value in query if key.lower() == qualifier} or {None})
    return all(len(values) == 1 for values in scopes.values())


def advisory_ids(match):
    return {match["vulnerability"]["id"]} | {
        v["id"] for v in match.get("relatedVulnerabilities", [])
    }


def related_advisories(matches, selected):
    # Records from different namespaces can describe the same advisory under different IDs.
    neighbors = {}
    for match in matches:
        primary = match["vulnerability"]["id"]
        for related in match.get("relatedVulnerabilities", []):
            alias = related["id"]
            neighbors.setdefault(primary, set()).add(alias)
            neighbors.setdefault(alias, set()).add(primary)
    ids = set(selected)
    pending = list(ids)
    while pending:
        for alias in neighbors.get(pending.pop(), ()):
            if alias not in ids:
                pending.append(alias)
                ids.add(alias)
    return ids


def image_snapshot(sbom, scan, advisories, package, package_type, identity_key=None):
    if sbom["source"]["type"] != "image" or scan["source"]["type"] != "image":
        raise ValueError("Expected image reports")
    identity = image_identity(sbom["source"]["metadata"])
    if identity != image_identity(scan["source"]["target"]):
        raise ValueError("SBOM and scanner report identify different images")
    if sbom["descriptor"]["configuration"]["search"]["scope"] != "squashed":
        raise ValueError("Use a squashed SBOM covering the final image filesystem")

    def selected_package(artifact, identity):
        return (
            artifact["name"] == package
            and artifact["type"] == package_type
            and (identity is None or package_identity(artifact) == identity)
        )

    def selected(match, identity):
        return not advisory_ids(match).isdisjoint(advisories) and selected_package(
            match["artifact"], identity
        )

    matches = scan["matches"]
    if identity_key is None:
        keys = {package_identity(m["artifact"]) for m in matches if selected(m, None)}
        if len(keys) != 1:
            raise ValueError("Select one baseline advisory and package identity")
        identity_key = keys.pop()
        advisories = related_advisories(
            (m for m in matches if selected_package(m["artifact"], identity_key)), advisories
        )
    active = [m for m in matches if selected(m, identity_key)]
    installed = [a for a in sbom["artifacts"] if selected_package(a, identity_key)]
    versions = sorted({required_text(a["version"], "installed version") for a in installed})
    summary = {
        "manifest_digest": identity[0],
        "platform": identity[1],
        "package_identity": identity_key,
        "installed_versions": versions,
        "selected_matches": len(active),
        "selected_ignored_matches": sum(
            selected(m, identity_key) for m in scan.get("ignoredMatches", [])
        ),
        "total_matches": len(matches),
        "distinct_advisories": len({m["vulnerability"]["id"] for m in matches}),
    }
    return summary, active, installed


def database_identity(scan):
    db = scan["descriptor"]["db"]
    status = db["status"]
    if status["valid"] is not True:
        raise ValueError("Invalid Grype database")
    return {
        "built": required_text(status["built"], "Grype DB built"),
        "schemaVersion": required_text(status["schemaVersion"], "Grype DB schemaVersion"),
        "from": status.get("from"),
        "providers": db["providers"],
    }


def fingerprint(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode()).hexdigest()


def tool_identity(report, tool):
    descriptor = report["descriptor"]
    if descriptor["name"] != tool:
        raise ValueError(f"Expected a {tool} report")
    return {
        "version": required_text(descriptor["version"], f"{tool} version"),
        "configuration_sha256": fingerprint(descriptor["configuration"]),
    }


def reported_fixes(match):
    fix = match["vulnerability"].get("fix") or {}
    versions = fix.get("versions") if fix.get("state") == "fixed" else []
    if not isinstance(versions, list):
        raise ValueError("Expected a list of reported fixed versions")
    return {required_text(v, "fixed version") for v in versions}


def compare(before_sbom, before_scan, after_sbom, after_scan, advisory, package, package_type):
    tools = {}
    for before, after, tool in [
        (before_sbom, after_sbom, "syft"),
        (before_scan, after_scan, "grype"),
    ]:
        tools[tool] = tool_identity(before, tool)
        if tools[tool] != tool_identity(after, tool):
            raise ValueError(f"Incomparable {tool} version or configuration")
    database = database_identity(before_scan)
    if database != database_identity(after_scan):
        raise ValueError("Incomparable Grype databases")

    before, active, before_packages = image_snapshot(
        before_sbom, before_scan, {advisory}, package, package_type
    )
    advisories = set.union(*(advisory_ids(match) for match in active))
    after, _, after_packages = image_snapshot(
        after_sbom, after_scan, advisories, package, package_type, before["package_identity"]
    )
    if before["platform"] != after["platform"]:
        raise ValueError("Image platforms differ")
    if any(m["artifact"]["version"] not in before["installed_versions"] for m in active):
        raise ValueError("Selected match must be present in the baseline report and inventory")

    def version_key(version):
        return version.removeprefix("0:") if package_type == "rpm" else version

    fix_sets = [reported_fixes(match) for match in active]
    fixes = set.intersection(*(set(map(version_key, versions)) for versions in fix_sets))
    installed = set(map(version_key, after["installed_versions"]))
    if after["selected_matches"]:
        outcome = "still_reported"
    elif (
        installed
        and installed <= fixes
        and set(map(version_key, before["installed_versions"])) != installed
        and before["manifest_digest"] != after["manifest_digest"]
        and not after["selected_ignored_matches"]
        and same_package_scope(before_packages + after_packages + [m["artifact"] for m in active])
    ):
        outcome = "reported_fix_present"
    else:
        outcome = "inconclusive"
    return {
        "advisory": advisory,
        "package": package,
        "package_type": package_type,
        "scanner_evidence": outcome,
        "reported_fixed_versions": sorted(
            {v for versions in fix_sets for v in versions if version_key(v) in fixes}
        ),
        "database_built": database["built"],
        "database_schema_version": database["schemaVersion"],
        "database_providers": sorted(database["providers"] or {}),
        "database_identity_sha256": fingerprint(database),
        "tools": tools,
        "before": before,
        "after": after,
        "deployment": "unverified",
    }


def scan_sbom(path):
    contents = path.read_bytes()
    sbom = json.loads(contents)
    scan = subprocess.run(
        ["grype", "--file", "", "-o", "json"], input=contents, stdout=subprocess.PIPE, check=False
    )
    # Grype exits with 2 when completed findings exceed the configured severity threshold.
    if scan.returncode not in (0, 2):
        scan.check_returncode()
    return (sbom, json.loads(scan.stdout)), hashlib.sha256(contents).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("before-sbom", "after-sbom"):
        parser.add_argument(f"--{key}", required=True, type=Path)
    for key in ("advisory", "package", "package-type"):
        parser.add_argument(f"--{key}", required=True)
    args = parser.parse_args()
    try:
        before, before_hash = scan_sbom(args.before_sbom)
        after, after_hash = scan_sbom(args.after_sbom)
        result = compare(*before, *after, args.advisory, args.package, args.package_type)
        result["before"]["sbom_sha256"] = before_hash
        result["after"]["sbom_sha256"] = after_hash
        print(json.dumps(result, indent=2))
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        subprocess.CalledProcessError,
    ) as error:
        parser.exit(2, f"Could not compare image evidence: {error}\n")


if __name__ == "__main__":
    main()
