"""Unit tests for ``flawed shell`` session assembly (FLAW-381).

The interactive launch (IPython / a TTY) is deliberately untested; everything
below it — resolve config, load a ``--rules-dir`` rule, run it, and build the
bound namespace + banner — is pure/injectable and is what these tests pin. The
live model is injected from committed L1 artifacts (``load_fixture``), so no test
here calls ``build_index`` (the test-suite convention).
"""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from typing import TYPE_CHECKING, cast

from flawed._cli.shell import (
    ShellSession,
    _launch,
    build_namespace,
    collection_from_rule_findings,
    open_shell_session,
)
from flawed.findings import FindingCollection, load_findings
from tests.helpers.artifact_fixtures import load_fixture

if TYPE_CHECKING:
    from collections.abc import Callable

    import pytest

    from flawed._cli.rules import RuleDetector

_FIXTURE = "flask_basic"

_CUSTOM_RULE = """
from flawed import detector
from flawed.evidence import Finding


@detector("shell-probe")
def detect(repo):
    yield Finding(route_endpoint="probe", summary="shell probe fired")
""".strip()

_EXPECTED_NAMES = frozenset(
    {
        "repo",
        "findings",
        "rules",
        "run",
        "show",
        "flawed",
        "Severity",
        "open_repo",
        "load_findings",
        "FindingCollection",
        "inputs",
        "effects",
        "checks",
        "route",
    }
)


def _rules_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "rules"
    directory.mkdir()
    (directory / "probe_rule.py").write_text(f"{_CUSTOM_RULE}\n")
    return directory


def _rule_ids(session: ShellSession) -> list[str]:
    detectors = cast("tuple[RuleDetector, ...]", session.namespace["rules"])
    return [d.rule_id for d in detectors]


def _findings(session: ShellSession) -> FindingCollection:
    return cast("FindingCollection", session.namespace["findings"])


def test_launch_falls_back_to_stdlib_repl_when_ipython_import_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, dict[str, object], str]] = []

    monkeypatch.setitem(
        sys.modules,
        "IPython.terminal.interactiveshell",
        types.ModuleType("IPython.terminal.interactiveshell"),
    )

    def fake_interact(*, banner: str, local: dict[str, object], exitmsg: str) -> None:
        calls.append((banner, dict(local), exitmsg))

    monkeypatch.setattr("code.interact", fake_interact)

    _launch(ShellSession(namespace={"hello": "world"}, banner="launch-banner"))

    assert calls == [
        ("(install IPython for tab-completion, highlighting & %rerun)\n", {"hello": "world"}, "")
    ]


def test_session_binds_custom_rule_and_its_findings(tmp_path: Path) -> None:
    repo = load_fixture(_FIXTURE)
    session = open_shell_session(tmp_path, [_rules_dir(tmp_path)], repo_view=repo)

    assert set(session.namespace) >= _EXPECTED_NAMES
    assert session.namespace["repo"] is repo
    # --rules-dir replaces the built-ins, so only the custom rule loads.
    assert _rule_ids(session) == ["shell-probe"]

    findings = _findings(session)
    assert isinstance(findings, FindingCollection)
    assert len(findings) == 1
    assert findings[0].rule_id == "shell-probe"


def test_run_callable_reevaluates_against_the_live_model(tmp_path: Path) -> None:
    repo = load_fixture(_FIXTURE)
    session = open_shell_session(tmp_path, [_rules_dir(tmp_path)], repo_view=repo)

    run = cast("Callable[[], FindingCollection]", session.namespace["run"])
    rerun = run()
    assert isinstance(rerun, FindingCollection)
    assert len(rerun) == 1
    assert rerun[0].rule_id == "shell-probe"


def test_no_run_reaches_the_prompt_without_evaluating(tmp_path: Path) -> None:
    repo = load_fixture(_FIXTURE)
    session = open_shell_session(tmp_path, [_rules_dir(tmp_path)], repo_view=repo, run_rules=False)
    assert len(_findings(session)) == 0
    assert "run not yet evaluated" in session.banner
    # The rules are still loaded — only their evaluation is deferred.
    assert _rule_ids(session) == ["shell-probe"]


def test_findings_are_the_same_collection_type_as_explore(tmp_path: Path) -> None:
    # The consistency guarantee (dream-step 7): shell's `findings` is the exact
    # FindingCollection `flawed explore` binds, produced by round-tripping live
    # RuleFindings through the CLI's own --json encoder + the public loader.
    repo = load_fixture(_FIXTURE)
    session = open_shell_session(tmp_path, [_rules_dir(tmp_path)], repo_view=repo)
    findings = _findings(session)
    # A FindingCollection verb works on the shell's findings unchanged.
    assert findings.count_by("rule_id").get("shell-probe") == 1


def test_empty_rule_findings_produce_an_empty_collection() -> None:
    empty = collection_from_rule_findings([])
    assert isinstance(empty, FindingCollection)
    assert len(empty) == 0


def test_banner_is_scannable_and_reports_timing() -> None:
    repo = load_fixture(_FIXTURE)
    session = build_namespace(
        repo,
        (),
        FindingCollection(()),
        target=Path("/somewhere/myapp"),
        rules_dirs=[],
        open_seconds=1.24,
        run_seconds=0.31,
    )
    banner = session.banner
    assert "flawed shell — myapp" in banner
    assert "model opened in 1.2s" in banner
    # Each bound handle a rule author reaches for is documented in the banner.
    for handle in ("repo", "findings", "rules", "run()", "show(", "Severity"):
        assert handle in banner


def test_show_helper_renders_source_context(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """FLAW-386: the shell binds ``show`` — a source-context listing over any
    ``FindingCollection``, resolved against the target repo, reusing explore's
    renderer. This is the shell half of "explore/shell listing shows N context
    lines"; the explore half already lands in ``test_explore_source_context``.
    """
    root = tmp_path / "repo"
    src = root / "app" / "views.py"
    src.parent.mkdir(parents=True)
    src.write_text("import x\n\npw = request.form['p']\nreturn pw\n", encoding="utf-8")
    doc = tmp_path / "s.json"
    doc.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "rule_id": "r",
                        "rule_path": "/rules/r.py",
                        "fingerprint": "fp",
                        "severity": "high",
                        "route_endpoint": "e",
                        "summary": "s",
                        "location": {"file": "app/views.py", "line": 3},
                        "evidence": [],
                        "gaps": [],
                        "suppressed": False,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    coll = load_findings(doc)
    session = build_namespace(
        load_fixture(_FIXTURE),
        (),
        coll,
        target=root,
        rules_dirs=[],
        open_seconds=1.0,
        run_seconds=0.1,
    )
    assert "show" in session.namespace
    show = cast("Callable[..., None]", session.namespace["show"])
    show(coll, context=1)
    out = capsys.readouterr().out
    assert "pw = request.form" in out  # source rendered against the target repo
    assert ">" in out  # finding-line marker


def _probe_rule(rule_id: str) -> str:
    """A minimal always-firing detector, parameterized by rule id."""
    return (
        "from flawed import detector\n"
        "from flawed.evidence import Finding\n\n\n"
        f'@detector("{rule_id}")\n'
        "def detect(repo):\n"
        f'    yield Finding(route_endpoint="probe", summary="{rule_id} fired")\n'
    )


def _collection_ids(collection: FindingCollection) -> set[str]:
    return {record.rule_id for record in collection}


def test_rerun_reloads_edits_adds_new_and_preserves_unchanged(tmp_path: Path) -> None:
    repo = load_fixture(_FIXTURE)
    rules = tmp_path / "rules"
    rules.mkdir()
    file_a = rules / "rule_a.py"
    (rules / "rule_b.py").write_text(_probe_rule("probe-b"))
    file_a.write_text(_probe_rule("probe-a"))

    session = open_shell_session(tmp_path, [rules], repo_view=repo)
    engine = session.rerun
    assert engine is not None
    assert {"probe-a", "probe-b"} <= _collection_ids(_findings(session))

    # Edit rule_a to emit a DIFFERENT id (proves on-disk re-exec, not a stale
    # module), add a brand-new rule_c, leave rule_b untouched.
    file_a.write_text(_probe_rule("probe-a-edited"))
    (rules / "rule_c.py").write_text(_probe_rule("probe-c"))

    result = engine.rerun()

    # Only the changed/new files re-ran; the untouched file did not.
    assert "probe-a-edited" in result.reran
    assert "probe-c" in result.reran
    assert "probe-b" not in result.reran

    ids = _collection_ids(result.findings)
    assert "probe-a-edited" in ids  # edit picked up from disk
    assert "probe-c" in ids  # new file discovered
    assert "probe-b" in ids  # unchanged findings preserved
    assert "probe-a" not in ids  # the pre-edit id is gone
    assert result.before == 2
    assert result.after == 3


def test_rerun_is_a_noop_when_unchanged_then_drops_a_deleted_rule(tmp_path: Path) -> None:
    repo = load_fixture(_FIXTURE)
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "rule_a.py").write_text(_probe_rule("probe-a"))
    file_b = rules / "rule_b.py"
    file_b.write_text(_probe_rule("probe-b"))

    session = open_shell_session(tmp_path, [rules], repo_view=repo)
    engine = session.rerun
    assert engine is not None

    noop = engine.rerun()  # nothing changed on disk
    assert noop.reran == ()
    assert noop.removed == ()
    assert noop.before == noop.after == 2

    file_b.unlink()  # delete a rule file
    after_delete = engine.rerun()
    assert "probe-b" in after_delete.removed
    assert after_delete.reran == ()
    ids = _collection_ids(after_delete.findings)
    assert ids == {"probe-a"}
    assert after_delete.after < noop.after
