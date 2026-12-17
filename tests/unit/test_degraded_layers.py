"""
hm-#1058: ZugaShield must report optional layers that are enabled but did not load.

Two silent failures existed before this change:
- an enabled layer whose dependencies are not installed (_HAS_* False) was
  skipped with no log line at all;
- an enabled layer whose constructor raised was only logged as a warning.

Neither showed up in get_version_state(). Now both are listed in
``degraded_layers``, ``ready`` is False, and ``strict_layers`` turns either
case into a startup error.
"""

import logging

import pytest

import zugashield
from zugashield import ZugaShield
from zugashield.config import ShieldConfig


def _boom(*args, **kwargs):
    raise RuntimeError("simulated init failure")


def test_healthy_shield_reports_ready():
    state = ZugaShield(ShieldConfig()).get_version_state()
    assert state["degraded_layers"] == []
    assert state["ready"] is True
    assert state["config"]["strict_layers"] is False


def test_enabled_but_not_installed_is_degraded(monkeypatch, caplog):
    monkeypatch.setattr(zugashield, "_HAS_CODE_SCANNER", False)
    with caplog.at_level(logging.WARNING, logger="zugashield"):
        shield = ZugaShield(ShieldConfig(code_scanner_enabled=True))
    state = shield.get_version_state()
    assert "code_scanner" in state["degraded_layers"]
    assert "code_scanner" not in state["enabled_layers"]
    assert state["ready"] is False
    # It used to be skipped silently; it must now be logged.
    assert any("code_scanner is enabled but not installed" in r.message for r in caplog.records)


def test_init_failure_is_degraded(monkeypatch):
    monkeypatch.setattr(zugashield, "CoTAuditorLayer", _boom)
    state = ZugaShield(ShieldConfig(cot_auditor_enabled=True)).get_version_state()
    assert state["degraded_layers"] == ["cot_auditor"]
    assert "cot_auditor" not in state["enabled_layers"]
    assert state["ready"] is False


def test_disabled_layer_is_not_degraded(monkeypatch):
    # Turned off in config and not installed: that is a choice, not a failure.
    monkeypatch.setattr(zugashield, "_HAS_MCP_GUARD", False)
    monkeypatch.setattr(zugashield, "MLDetectorLayer", _boom)
    state = ZugaShield(
        ShieldConfig(mcp_guard_enabled=False, ml_detector_enabled=False)
    ).get_version_state()
    assert state["degraded_layers"] == []
    assert state["ready"] is True


def test_several_degraded_layers_are_all_listed(monkeypatch):
    monkeypatch.setattr(zugashield, "_HAS_MCP_GUARD", False)
    monkeypatch.setattr(zugashield, "CodeScannerLayer", _boom)
    state = ZugaShield(ShieldConfig()).get_version_state()
    assert sorted(state["degraded_layers"]) == ["code_scanner", "mcp_guard"]


def test_version_state_returns_a_copy(monkeypatch):
    monkeypatch.setattr(zugashield, "_HAS_MCP_GUARD", False)
    shield = ZugaShield(ShieldConfig())
    shield.get_version_state()["degraded_layers"].clear()
    assert shield.get_version_state()["degraded_layers"] == ["mcp_guard"]


@pytest.mark.parametrize(
    "attr, value",
    [("_HAS_CODE_SCANNER", False), ("CodeScannerLayer", _boom)],
    ids=["not-installed", "init-failure"],
)
def test_strict_layers_refuses_to_start(monkeypatch, attr, value):
    monkeypatch.setattr(zugashield, attr, value)
    with pytest.raises(RuntimeError, match="code_scanner"):
        ZugaShield(ShieldConfig(strict_layers=True))


def test_strict_layers_starts_when_nothing_is_degraded():
    shield = ZugaShield(ShieldConfig(strict_layers=True))
    assert shield.get_version_state()["ready"] is True


def test_strict_layers_from_env_and_builder(monkeypatch):
    monkeypatch.setenv("ZUGASHIELD_STRICT_LAYERS", "true")
    assert ShieldConfig.from_env().strict_layers is True
    monkeypatch.delenv("ZUGASHIELD_STRICT_LAYERS")
    assert ShieldConfig.from_env().strict_layers is False
    assert ShieldConfig.builder().strict_layers().build().strict_layers is True
