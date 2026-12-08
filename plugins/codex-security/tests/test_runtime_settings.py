"""Check Python settings against SDK conventions for home paths and TOML numbers."""

from __future__ import annotations

import sys

import pytest
from workbench_test_support import load_script

deep = load_script("deep_scan_config")
storage = load_script("workbench/storage")


def test_toml_backport_parses_settings_without_stdlib_parser(monkeypatch):
    monkeypatch.setitem(sys.modules, "tomli", deep.tomllib)
    monkeypatch.setitem(sys.modules, "tomllib", None)
    parser = load_script("workbench/runtime_toml").tomllib
    assert parser.loads("[deep_scan]\nworkers = 4") == {"deep_scan": {"workers": 4}}


@pytest.mark.parametrize("configured", [None, "  "])
def test_config_and_state_share_blank_home_semantics(tmp_path, monkeypatch, configured):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("CODEX_SECURITY_STATE_DIR", raising=False)
    monkeypatch.delenv("CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH", raising=False)
    if configured is None:
        monkeypatch.delenv("CODEX_HOME", raising=False)
    else:
        monkeypatch.setenv("CODEX_HOME", configured)
    assert deep.config_path() == tmp_path / ".codex" / "codex-security" / "config.toml"
    assert storage.state_dir() == tmp_path / ".codex" / "state" / "plugins" / "codex-security"


def test_integral_toml_counts_match_sdk_values(tmp_path, monkeypatch):
    config = tmp_path / "config.toml"
    config.write_text(
        "[deep_scan]\nworkers=4.0\nsubagents=2.0\nstop_after_no_new=3.0\n"
        "stop_after_consecutive_errors=5.0\nmax_discovery_runs=8.0\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH", str(config))
    values = deep.resolve_deep_scan_config(8)
    values.pop("maxTimeHours")
    assert values == {
        "workers": 4,
        "subagents": 2,
        "stopAfterNoNew": 3,
        "stopAfterConsecutiveErrors": 5,
        "maxDiscoveryRuns": 8,
    }
    assert all(type(value) is int for value in values.values())


def assert_invalid_setting(tmp_path, monkeypatch, key, value, requirement):
    config = tmp_path / "config.toml"
    config.write_text(f"[deep_scan]\n{key} = {value}\n")
    monkeypatch.setenv("CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH", str(config))
    with pytest.raises(SystemExit, match=f"deep_scan[.]{key} must be {requirement}"):
        deep.resolve_deep_scan_config(8)


@pytest.mark.parametrize("value", ["true", "1.5", "nan", '"4"', "0"])
def test_invalid_error_threshold(tmp_path, monkeypatch, value):
    assert_invalid_setting(
        tmp_path, monkeypatch, "stop_after_consecutive_errors", value, "a positive integer"
    )


@pytest.mark.parametrize("value", ["true", '"2"', "nan", "0", "96.5", "9" * 400])
def test_invalid_time_limit(tmp_path, monkeypatch, value):
    assert_invalid_setting(
        tmp_path,
        monkeypatch,
        "max_time_hours",
        value,
        "a positive finite number no greater than 96",
    )


@pytest.mark.parametrize("absolute", [False, True])
def test_config_and_storage_preserve_literal_home_spaces(tmp_path, monkeypatch, absolute):
    monkeypatch.chdir(tmp_path)
    home = tmp_path / (" selected home" if sys.platform == "win32" else " selected home ")
    (home / "codex-security").mkdir(parents=True)
    (home / "codex-security" / "config.toml").write_text(
        "[deep_scan]\nworkers = 7\nmax_time_hours = 0.25\n", encoding="utf-8"
    )
    monkeypatch.setenv("CODEX_HOME", str(home) if absolute else home.name)
    monkeypatch.delenv("CODEX_SECURITY_STATE_DIR", raising=False)
    monkeypatch.delenv("CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH", raising=False)
    assert deep.config_path().resolve() == home / "codex-security" / "config.toml"
    settings = deep.resolve_deep_scan_config(8)
    assert settings["workers"] == 7
    assert settings["maxTimeHours"] == 0.25
    assert storage.state_dir() == home / "state" / "plugins" / "codex-security"
