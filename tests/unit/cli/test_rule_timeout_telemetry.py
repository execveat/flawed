"""Deadline-exception identity and warm-run timeout telemetry (FLAW-379).

A rule that hits its wall-clock budget must be *attributed* as a timeout, mark the
scan incomplete, and — crucially — not re-run to the cap on every warm scan. The
bug this covers: ``iter_detector_findings`` caught bare ``Exception`` and re-wrapped
the ``SIGALRM``-raised ``RuleTimeoutError`` as a generic ``RuleExecutionError``, so
the pipeline's timeout arm was bypassed (``timed_out_rules=[]``, ``incomplete=false``)
and the slow rule burned its whole budget every run because nothing recorded it.

These tests simulate the deadline by raising ``RuleTimeoutError`` directly (the
exact exception ``SIGALRM`` would raise mid-iteration), so they are deterministic
and never actually wait on a timer.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from flawed._cli import pipeline
from flawed._cli._observability import (
    DeadlineExceededError,
    RuleTimeoutError,
    ScanMetrics,
)
from flawed._cli.result_cache import ResultCache
from flawed._cli.rules import (
    RuleDetector,
    RuleExecutionError,
    RuleFinding,
    iter_detector_findings,
)
from flawed._config.paths import RepoIdentity
from flawed._config.schema import ResolvedConfig, RuleConfig
from flawed.evidence import Finding

if TYPE_CHECKING:
    from collections.abc import Iterator


# ── Part A: deadline exceptions keep their identity through the boundary ──


def _detector(fn: object, rule_id: str = "slow", path: Path = Path("slow.py")) -> RuleDetector:
    return RuleDetector(rule_id=rule_id, path=path, function=fn)  # type: ignore[arg-type]


def test_deadline_in_iterator_propagates_unwrapped() -> None:
    # SIGALRM fires inside the detector's finding iterator (the common path).
    def _gen(_repo: object) -> Iterator[Finding]:
        yield from ()
        raise RuleTimeoutError("slow", 60)

    with pytest.raises(RuleTimeoutError):
        list(iter_detector_findings(object(), _detector(_gen)))  # type: ignore[arg-type]


def test_deadline_in_initial_call_propagates_unwrapped() -> None:
    # A deadline can also fire during the detect(repo) call itself.
    def _raise(_repo: object) -> Iterator[Finding]:
        raise RuleTimeoutError("slow", 60)

    with pytest.raises(DeadlineExceededError):
        list(iter_detector_findings(object(), _detector(_raise)))  # type: ignore[arg-type]


def test_plain_exception_is_still_wrapped_as_rule_error() -> None:
    # Regression guard: a genuine rule bug must still surface as a RuleExecutionError,
    # not be mistaken for a deadline.
    def _gen(_repo: object) -> Iterator[Finding]:
        yield from ()
        raise ValueError("boom")

    with pytest.raises(RuleExecutionError):
        list(iter_detector_findings(object(), _detector(_gen)))  # type: ignore[arg-type]


# ── Parts A/C/D: pipeline attributes, marks incomplete, and caches the timeout ──


class _Console:
    """Minimal console: records warnings, ignores the rest."""

    def __init__(self) -> None:
        self.warnings: list[str] = []

    def status(self, _message: str) -> None:
        pass

    def warn(self, message: str) -> None:
        self.warnings.append(message)

    def success(self, _message: str) -> None:
        pass


@pytest.fixture
def target_dir(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")
    return target


def _cache(tmp_path: Path, target: Path) -> ResultCache:
    config = dataclasses.replace(ResolvedConfig(), data_dir=tmp_path / "data")
    return ResultCache.create(config=config, identity=RepoIdentity.from_path(target))


def _run(
    *,
    detectors: tuple[RuleDetector, ...],
    metrics: ScanMetrics,
    cache: ResultCache,
    console: _Console,
    budget: int | None,
) -> tuple[RuleFinding, ...]:
    return pipeline._run_l3_rules(
        object(),  # type: ignore[arg-type]
        config=ResolvedConfig(rules=RuleConfig(paths=(Path("rules"),))),
        console=console,  # type: ignore[arg-type]
        rule_timeout_seconds=budget,
        metrics=metrics,
        rule_files=(),
        detectors=detectors,
        result_cache=cache,
    )


def test_rule_timeout_is_attributed_and_marks_incomplete(tmp_path: Path, target_dir: Path) -> None:
    rule = tmp_path / "slow.py"
    rule.write_text("def detect(repo):\n    return ()\n", encoding="utf-8")

    def _gen(_repo: object) -> Iterator[Finding]:
        yield from ()
        raise RuleTimeoutError("slow", 60)

    det = _detector(_gen, path=rule)
    cache = _cache(tmp_path, target_dir)
    metrics = ScanMetrics()

    _run(detectors=(det,), metrics=metrics, cache=cache, console=_Console(), budget=60)

    assert metrics.timed_out_rules == ["slow"]
    assert metrics.incomplete is True
    assert metrics.rules_skipped == 1
    assert metrics.rules_executed == 0
    # An incomplete detector caches no findings, but a timeout MARKER is written so
    # the next warm run can skip it.
    assert cache.get(det) is None
    assert cache.get_timeout(det) == 60.0


def test_warm_run_skips_timed_out_rule_via_marker(tmp_path: Path, target_dir: Path) -> None:
    rule = tmp_path / "slow.py"
    rule.write_text("def detect(repo):\n    return ()\n", encoding="utf-8")

    calls = {"n": 0}

    def _spy(_repo: object) -> Iterator[Finding]:
        calls["n"] += 1
        raise AssertionError("timed-out rule must NOT be executed on a warm run")
        yield  # pragma: no cover - unreachable; keeps this a generator

    det = _detector(_spy, path=rule)
    cache = _cache(tmp_path, target_dir)
    cache.put_timeout(det, 60.0)  # pretend an earlier run timed out at 60s
    metrics = ScanMetrics()

    _run(detectors=(det,), metrics=metrics, cache=cache, console=_Console(), budget=60)

    assert calls["n"] == 0  # short-circuited by the marker — no 60s re-burn
    assert metrics.timed_out_rules == ["slow"]
    assert metrics.incomplete is True
    assert metrics.rules_skipped == 1
    assert metrics.rules_executed == 0


def test_raised_budget_retries_a_previously_timed_out_rule(
    tmp_path: Path, target_dir: Path
) -> None:
    rule = tmp_path / "slow.py"
    rule.write_text("def detect(repo):\n    return ()\n", encoding="utf-8")

    calls = {"n": 0}

    def _now_fast(_repo: object) -> Iterator[Finding]:
        calls["n"] += 1
        yield Finding(route_endpoint="e", summary="ok")

    det = _detector(_now_fast, path=rule)
    cache = _cache(tmp_path, target_dir)
    cache.put_timeout(det, 60.0)
    metrics = ScanMetrics()

    # Budget raised above the recorded timeout -> the rule gets a fresh attempt.
    findings = _run(detectors=(det,), metrics=metrics, cache=cache, console=_Console(), budget=120)

    assert calls["n"] == 1
    assert metrics.rules_executed == 1
    assert metrics.timed_out_rules == []
    assert [f.finding.summary for f in findings] == ["ok"]


def test_metadata_accounts_for_every_detector(tmp_path: Path, target_dir: Path) -> None:
    # executed + cache-hit + skipped must sum to the detector count, and all three
    # counts must be visible in the JSON metadata (the telemetry that read as
    # self-contradictory before FLAW-379).
    ran = tmp_path / "ran.py"
    ran.write_text("def detect(repo):\n    return ()\n", encoding="utf-8")
    cached_rule = tmp_path / "cached.py"
    cached_rule.write_text("def detect(repo):\n    return ()\n", encoding="utf-8")
    slow = tmp_path / "slow.py"
    slow.write_text("def detect(repo):\n    return ()\n", encoding="utf-8")

    def _ran(_repo: object) -> Iterator[Finding]:
        yield Finding(route_endpoint="e", summary="fresh")

    def _timeout(_repo: object) -> Iterator[Finding]:
        yield from ()
        raise RuleTimeoutError("slow", 60)

    det_ran = _detector(_ran, rule_id="ran", path=ran)
    det_cached = _detector(lambda _repo: (), rule_id="cached", path=cached_rule)
    det_slow = _detector(_timeout, rule_id="slow", path=slow)

    cache = _cache(tmp_path, target_dir)
    cache.put(
        det_cached,
        (
            RuleFinding(
                rule_id="cached",
                rule_path=cached_rule,
                finding=Finding(route_endpoint="e", summary="warm"),
            ),
        ),
    )
    metrics = ScanMetrics()

    _run(
        detectors=(det_ran, det_cached, det_slow),
        metrics=metrics,
        cache=cache,
        console=_Console(),
        budget=60,
    )

    assert metrics.rules_executed == 1
    assert metrics.rules_cache_hit == 1
    assert metrics.rules_skipped == 1
    assert metrics.rules_executed + metrics.rules_cache_hit + metrics.rules_skipped == 3

    meta = metrics.to_metadata_dict()
    assert meta["rules_executed"] == 1
    assert meta["rules_cache_hit"] == 1
    assert meta["rules_skipped"] == 1
    assert meta["timed_out_rules"] == ["slow"]
    assert meta["incomplete"] is True
