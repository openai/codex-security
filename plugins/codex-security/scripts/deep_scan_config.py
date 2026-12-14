"""Resolve per-user Codex Security Deep Scan orchestration settings."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from workbench.runtime_toml import tomllib

DEFAULTS = json.loads(
    Path(__file__).with_name("deep_scan_defaults.json").read_text(encoding="utf-8")
)
MAX_SAFE_INTEGER = 2**53 - 1
MAX_TIME_HOURS = 96
COUNT_FIELDS = {
    "workers": "workers",
    "subagents": "subagents",
    "stopAfterNoNew": "stop_after_no_new",
    "stopAfterConsecutiveErrors": "stop_after_consecutive_errors",
    "maxDiscoveryRuns": "max_discovery_runs",
}
CONFIG_FIELDS = {**COUNT_FIELDS, "maxTimeHours": "max_time_hours"}
CONFIG_KEYS = set(CONFIG_FIELDS.values())


def codex_home() -> Path:
    """Expand CODEX_HOME, falling back to ~/.codex when the setting is empty or whitespace."""
    return Path(
        os.environ["CODEX_HOME"] if os.environ.get("CODEX_HOME", "").strip() else "~/.codex"
    ).expanduser()


def config_path() -> Path:
    """Return the configured TOML path or the per-user config.toml under the Codex home."""
    configured = os.environ.get("CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH", "").strip()
    if configured:
        return Path(configured).expanduser()
    return codex_home() / "codex-security" / "config.toml"


def resolve_deep_scan_config(available_parallelism: int) -> dict[str, int | float]:
    """Return the numeric deep scan settings for a launch with no project overrides."""
    return resolve_deep_scan_setup(available_parallelism)["settings"]


def resolve_deep_scan_setup(
    available_parallelism: int = 1, project_json: str | None = None, *, snapshot: str | None = None
) -> dict[str, Any]:
    """Check both frozen and newly resolved counts before registration."""
    if isinstance(available_parallelism, bool) or available_parallelism < 1:
        raise SystemExit("Available parallelism must be a positive integer.")
    setup = json.loads(snapshot) if snapshot is not None else _load_setup(project_json)
    settings = setup["settings"]
    for name, key in COUNT_FIELDS.items():
        settings[name] = require_count(settings.get(name), key)
    return setup


def _load_setup(project_json: str | None) -> dict[str, Any]:
    """Resolve project overrides, user TOML and bundled defaults in that order."""
    project = json.loads(project_json) if project_json is not None else None
    overrides = project["settings"] if project is not None else {}
    unknown = sorted(overrides.keys() - CONFIG_FIELDS.keys())
    if unknown:
        raise SystemExit(f"Unknown Deep Scan project settings: {', '.join(unknown)}.")
    path = config_path()
    configured: dict[str, Any] = {}
    exists = path.exists()
    if exists and overrides.keys() != CONFIG_FIELDS.keys():
        try:
            with path.open("rb") as source:
                document: object = tomllib.load(source)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise SystemExit(f"Cannot read Codex Security configuration at {path}: {exc}") from exc
        if not isinstance(document, dict):
            raise SystemExit(f"Codex Security configuration at {path} must be a TOML table.")
        deep_scan: object = document.get("deep_scan", {})
        if not isinstance(deep_scan, dict):
            raise SystemExit(
                f"Codex Security configuration [deep_scan] at {path} must be a TOML table."
            )
        unknown = sorted(set(deep_scan) - CONFIG_KEYS)
        if unknown:
            raise SystemExit(
                f"Unknown Codex Security Deep Scan configuration {', '.join(unknown)} in {path}."
            )
        configured = deep_scan

    settings: dict[str, Any] = {}
    sources: dict[str, str] = {}
    for name, key in CONFIG_FIELDS.items():
        settings[name] = overrides.get(name, configured.get(key, DEFAULTS[name]))
        sources[name] = (
            "project" if name in overrides else "legacy" if key in configured else "default"
        )
    if settings["workers"] == "auto":
        settings["workers"] = DEFAULTS["workers"]
    hours = settings["maxTimeHours"]
    if type(hours) not in (int, float) or not 0 < hours <= MAX_TIME_HOURS:
        raise SystemExit(
            f"deep_scan.max_time_hours must be a positive finite number no greater than {MAX_TIME_HOURS}."
        )
    setup: dict[str, Any] = {"settings": settings, "sources": sources}
    if exists:
        setup["legacyConfigPath"] = str(path)
    if project is not None:
        setup["projectConfigPath"] = project["path"]
        if "validation" in project:
            setup["validation"] = project["validation"]
    return setup


def require_count(value: object, key: str) -> int:
    """Accept integral TOML floats and counts the SDK can represent exactly."""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    minimum = 0 if key == "subagents" else 1
    if type(value) is not int or value < minimum:
        qualifier = "non-negative" if minimum == 0 else "positive"
        raise SystemExit(f"deep_scan.{key} must be a {qualifier} integer.")
    if value > MAX_SAFE_INTEGER:
        raise SystemExit(f"deep_scan.{key} must be no greater than {MAX_SAFE_INTEGER}.")
    return value


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--available-parallelism", type=int, required=True)
    args = parser.parse_args()
    print(json.dumps(resolve_deep_scan_config(args.available_parallelism), sort_keys=True))


if __name__ == "__main__":
    main()
