"""``flawed new-rule`` scaffolds a loadable, runnable starter rule module."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from flawed._cli.app import cli
from flawed._cli.rules import (
    discover_rule_files,
    iter_detector_findings,
    load_configured_detectors,
)
from flawed._config.schema import ResolvedConfig, RuleConfig
from tests.helpers.artifact_fixtures import load_fixture

_RULE_ID = "my-demo-rule"
_FIXTURE = "semantic/flask_self_service_writes"


def _config_for(rules_dir: Path) -> ResolvedConfig:
    return ResolvedConfig(rules=RuleConfig(paths=(str(rules_dir),)))


def _loaded_ids(rules_dir: Path) -> set[str]:
    config = _config_for(rules_dir)
    detectors = load_configured_detectors(config, discover_rule_files(config))
    return {d.rule_id for d in detectors}


def test_new_rule_scaffolds_loadable_runnable_rule() -> None:
    runner = CliRunner()
    with runner.isolated_filesystem():
        rules_dir = Path("rules")
        result = runner.invoke(cli, ["new-rule", _RULE_ID, "--dir", str(rules_dir)])
        assert result.exit_code == 0, result.output

        rule_path = rules_dir / "my_demo_rule.py"
        assert rule_path.is_file()

        assert _RULE_ID in _loaded_ids(rules_dir)

        config = _config_for(rules_dir)
        detectors = load_configured_detectors(config, discover_rule_files(config))
        detector = next(d for d in detectors if d.rule_id == _RULE_ID)

        kb = load_fixture(_FIXTURE)
        findings = list(iter_detector_findings(kb, detector))
        assert findings, "starter rule should flag mutating routes on the fixture"


def test_new_rule_refuses_overwrite() -> None:
    runner = CliRunner()
    with runner.isolated_filesystem():
        rules_dir = Path("rules")
        first = runner.invoke(cli, ["new-rule", _RULE_ID, "--dir", str(rules_dir)])
        assert first.exit_code == 0

        rule_path = rules_dir / "my_demo_rule.py"
        original = rule_path.read_text(encoding="utf-8")
        mtime_before = rule_path.stat().st_mtime_ns

        second = runner.invoke(cli, ["new-rule", _RULE_ID, "--dir", str(rules_dir)])
        assert second.exit_code != 0
        assert "refusing to overwrite" in second.output.lower()

        assert rule_path.read_text(encoding="utf-8") == original
        assert rule_path.stat().st_mtime_ns == mtime_before


def test_new_rule_rejects_invalid_id() -> None:
    runner = CliRunner()
    with runner.isolated_filesystem():
        rules_dir = Path("rules")
        result = runner.invoke(cli, ["new-rule", "123 bad", "--dir", str(rules_dir)])
        assert result.exit_code != 0
        assert not rules_dir.exists() or not any(rules_dir.iterdir())
