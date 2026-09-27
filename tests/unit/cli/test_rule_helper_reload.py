"""Helper reloads and cache identities must describe the code actually executed."""

from __future__ import annotations

import hashlib
import os
import sys
from collections import Counter
from typing import TYPE_CHECKING

import pytest

from flawed._cli import rules
from flawed._cli.result_cache import ResultCache
from flawed._cli.shell import build_shell_config, open_shell_session
from flawed._config.paths import RepoIdentity
from tests.helpers.artifact_fixtures import load_fixture

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence
    from pathlib import Path
    from types import ModuleType

    from flawed._config.schema import ResolvedConfig
    from flawed.repo import RepoView


@pytest.fixture(autouse=True)
def _isolated_imports() -> Iterator[None]:
    saved_path = sys.path[:]
    saved_modules = dict(sys.modules)
    yield
    sys.path[:] = saved_path
    for name in set(sys.modules) - saved_modules.keys():
        del sys.modules[name]
    for name, module in saved_modules.items():
        if name not in sys.modules:
            sys.modules[name] = module


def _rule(import_line: str, expression: str = "tag()", rule_id: str = "helper-user") -> str:
    return (
        "from flawed import detector\nfrom flawed.evidence import Finding\n"
        f"{import_line}\n@detector({rule_id!r})\ndef detect(repo):\n"
        f"    yield Finding(route_endpoint='probe', summary={expression})\n"
    )


@pytest.fixture(params=["flat", "package"])
def helper_pack(tmp_path: Path, request: pytest.FixtureRequest) -> tuple[Path, Path]:
    pack = tmp_path / "rules"
    pack.mkdir()
    if request.param == "package":
        (pack / "__init__.py").write_text("")
    helper = pack / "_lib.py"
    helper.write_text("def tag():\n    return 'one'\n")
    prefix = "." if request.param == "package" else ""
    (pack / "rule.py").write_text(_rule(f"from {prefix}_lib import tag"))
    return pack, helper


def _load(config: ResolvedConfig, *, pin_code: bool = False) -> tuple[rules.RuleDetector, ...]:
    return rules.load_configured_detectors(
        config, rules.discover_rule_files(config), pin_code=pin_code
    )


def _summaries(detectors: tuple[rules.RuleDetector, ...]) -> list[str]:
    return [f.finding.summary for f in rules.run_detectors(load_fixture("flask_basic"), detectors)]


def _edit_same_stamp(helper: Path) -> None:
    stat = helper.stat()
    helper.write_text(helper.read_text().replace("one", "TWO"))
    os.utime(helper, ns=(stat.st_atime_ns, stat.st_mtime_ns))


def test_fresh_load_reexecutes_underscore_helper(
    tmp_path: Path, helper_pack: tuple[Path, Path]
) -> None:
    pack, helper = helper_pack
    config = build_shell_config(tmp_path, [pack])
    entries = rules.discover_rule_files(config)
    assert _summaries(rules.load_configured_detectors(config, entries)) == ["one"]
    _edit_same_stamp(helper)
    assert _summaries(rules.load_configured_detectors(config, entries)) == ["TWO"]


@pytest.mark.parametrize(
    ("package", "kind"),
    [
        (False, "sub-init"),
        (False, "util"),
        (True, "root-init"),
        (True, "sub-init"),
        (True, "util"),
    ],
)
def test_fresh_load_reexecutes_helper_packages_and_initializers(
    tmp_path: Path, kind: str, package: bool
) -> None:
    pack = tmp_path / "rules"
    pack.mkdir()
    if package:
        (pack / "__init__.py").write_text("")
    lib = pack / "_lib"
    lib.mkdir()
    (lib / "__init__.py").write_text("")
    prefix = "." if package else ""
    if kind == "root-init":
        helper = pack / "__init__.py"
        import_line = "from . import TAG"
    elif kind == "sub-init":
        helper = lib / "__init__.py"
        import_line = f"from {prefix}_lib import TAG"
    else:
        helper = lib / "util.py"
        import_line = f"from {prefix}_lib.util import TAG"
    helper.write_text("TAG = 'one'\n")
    (pack / "rule.py").write_text(_rule(import_line, "TAG"))
    config = build_shell_config(tmp_path, [pack])
    entries = rules.discover_rule_files(config)
    assert _summaries(rules.load_configured_detectors(config, entries)) == ["one"]
    _edit_same_stamp(helper)
    assert _summaries(rules.load_configured_detectors(config, entries)) == ["TWO"]


def _cache(tmp_path: Path, pack: Path) -> tuple[ResolvedConfig, ResultCache]:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("VALUE = 1\n")
    config = build_shell_config(target, [pack], data_dir=tmp_path / "cache")
    return config, ResultCache.create(config=config, identity=RepoIdentity.from_path(target))


def test_helper_edit_does_not_poison_subsequent_scans(
    tmp_path: Path, helper_pack: tuple[Path, Path]
) -> None:
    pack, helper = helper_pack
    config, cache = _cache(tmp_path, pack)
    first = _load(config, pin_code=True)
    repo = load_fixture("flask_basic")
    cache.put(first[0], rules.run_detectors(repo, first))
    _edit_same_stamp(helper)
    second = _load(config, pin_code=True)
    assert cache.get(second[0]) is None
    findings = rules.run_detectors(repo, second)
    assert [f.finding.summary for f in findings] == ["TWO"]
    cache.put(second[0], findings)
    third = _load(config, pin_code=True)
    hit = cache.get(third[0])
    assert hit is not None
    assert [f.finding.summary for f in hit] == ["TWO"]


def test_mid_scan_edit_cannot_rekey_old_code_findings(
    tmp_path: Path, helper_pack: tuple[Path, Path]
) -> None:
    pack, helper = helper_pack
    config, cache = _cache(tmp_path, pack)
    first = _load(config, pin_code=True)
    _edit_same_stamp(helper)
    findings = rules.run_detectors(load_fixture("flask_basic"), first)
    assert [f.finding.summary for f in findings] == ["one"]
    cache.put(first[0], findings)
    assert cache.get(first[0]) is not None
    second = _load(config, pin_code=True)
    assert cache.get(second[0]) is None


def test_rerun_tracks_helper_edits_deletions_and_retries(
    tmp_path: Path, helper_pack: tuple[Path, Path]
) -> None:
    pack, helper = helper_pack
    (pack / "bystander.py").write_text(_rule("", "'unchanged'", "bystander"))
    session = open_shell_session(tmp_path, [pack], repo_view=load_fixture("flask_basic"))
    engine = session.rerun
    assert engine is not None
    assert engine.rerun().reran == ()
    _edit_same_stamp(helper)
    result = engine.rerun()
    assert result.errors == ()
    assert result.reran == ("helper-user",)
    assert {f.rule_id: f.summary for f in result.findings} == {
        "helper-user": "TWO",
        "bystander": "unchanged",
    }
    assert engine.rerun().reran == ()
    helper.unlink()
    for _ in range(2):
        failed = engine.rerun()
        assert failed.reran == ()
        assert len(failed.errors) == 1
        assert failed.errors[0][0] == pack / "rule.py"
        assert "import" in failed.errors[0][1]
        assert {f.rule_id: f.summary for f in failed.findings}["helper-user"] == "TWO"
    helper.write_text("def tag():\n    return 'repaired'\n")
    repaired = engine.rerun()
    assert repaired.errors == ()
    assert repaired.reran == ("helper-user",)
    assert {f.rule_id: f.summary for f in repaired.findings}["helper-user"] == "repaired"


@pytest.mark.parametrize("via_loader", [False, True])
def test_import_graph_parses_shared_dependencies_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, via_loader: bool
) -> None:
    pack = tmp_path / "rules"
    pack.mkdir()
    (pack / "__init__.py").write_text("")
    (pack / "_lib.py").write_text("def tag():\n    return 'one'\n")
    (pack / "_bridge.py").write_text("from ._lib import tag\n")
    for number in range(6):
        (pack / f"rule{number}.py").write_text(
            _rule("from ._bridge import tag", rule_id=f"rule-{number}")
        )
    config = build_shell_config(tmp_path, [pack])
    counts: Counter[Path] = Counter()
    original = rules._direct_rule_imports

    def counted(
        path: Path, parts: tuple[str, ...], modules: dict[tuple[str, ...], Path]
    ) -> set[Path]:
        counts[path] += 1
        return original(path, parts, modules)

    monkeypatch.setattr(rules, "_direct_rule_imports", counted)
    if via_loader:
        assert len(_load(config, pin_code=True)) == 6
    else:
        graph = rules.RuleImportGraph(config)
        for entry in rules.discover_rule_files(config):
            assert (pack / "_lib.py").resolve() in graph.closure(entry.path)
            graph.closure(entry.path)
        assert graph.closure(tmp_path / "outside.py") == ()
    assert len(counts) == 9
    assert max(counts.values()) == (2 if via_loader else 1)


@pytest.mark.parametrize("with_closure", [False, True])
def test_rule_code_hash_preserves_existing_key_material(
    tmp_path: Path, with_closure: bool
) -> None:
    pack = tmp_path / "rules"
    pack.mkdir()
    (pack / "_lib.py").write_text("TAG = 'one'\n")
    rule = pack / "rule.py"
    rule.write_text("from _lib import TAG\n" if with_closure else "TAG = 'one'\n")
    config = build_shell_config(tmp_path, [pack])
    own = hashlib.sha256(rule.read_bytes()).hexdigest()
    dependencies = rules.rule_import_closure(config, rule)
    expected = own
    if dependencies:
        parts = (own, *sorted(hashlib.sha256(p.read_bytes()).hexdigest() for p in dependencies))
        expected = hashlib.sha256("\0".join(parts).encode()).hexdigest()
    assert rules.rule_code_hash(rules.RuleImportGraph(config), rule) == expected


def test_rerun_rebinds_transitive_underscore_importers(
    tmp_path: Path, helper_pack: tuple[Path, Path]
) -> None:
    pack, helper = helper_pack
    prefix = "." if (pack / "__init__.py").exists() else ""
    (pack / "_bridge.py").write_text(f"from {prefix}_lib import tag\n")
    (pack / "rule.py").write_text(_rule(f"from {prefix}_bridge import tag"))
    session = open_shell_session(tmp_path, [pack], repo_view=load_fixture("flask_basic"))
    engine = session.rerun
    assert engine is not None
    _edit_same_stamp(helper)
    result = engine.rerun()
    assert result.errors == ()
    assert result.reran == ("helper-user",)
    assert [f.summary for f in result.findings] == ["TWO"]


def test_rerun_rebinds_helper_that_imports_package_initializer(tmp_path: Path) -> None:
    pack = tmp_path / "rules"
    pack.mkdir()
    helper = pack / "__init__.py"
    helper.write_text("TAG = 'one'\n")
    (pack / "_bridge.py").write_text("from . import TAG\ndef tag():\n    return TAG\n")
    (pack / "rule.py").write_text(_rule("from ._bridge import tag"))
    session = open_shell_session(tmp_path, [pack], repo_view=load_fixture("flask_basic"))
    engine = session.rerun
    assert engine is not None
    _edit_same_stamp(helper)
    result = engine.rerun()
    assert result.errors == ()
    assert result.reran == ("helper-user",)
    assert [f.summary for f in result.findings] == ["TWO"]


@pytest.mark.parametrize("failure", ["graph", "closure", "read", "helper-read"])
def test_unreadable_code_pins_a_sentinel_without_aborting_load(
    tmp_path: Path,
    helper_pack: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    pack, helper = helper_pack
    config = build_shell_config(tmp_path, [pack])
    rule = pack / "rule.py"
    builds = 0

    def unavailable(config: ResolvedConfig) -> rules.RuleImportGraph:
        nonlocal builds
        builds += 1
        raise OSError("source unavailable")

    def unavailable_closure(self: rules.RuleImportGraph, path: Path) -> tuple[Path, ...]:
        raise OSError("source unavailable")

    original_read = type(rule).read_bytes

    def unreadable(path: Path) -> bytes:
        if path == (helper if failure == "helper-read" else rule):
            raise OSError("source unavailable")
        return original_read(path)

    if failure == "graph":
        monkeypatch.setattr(rules, "RuleImportGraph", unavailable)
    elif failure == "closure":
        monkeypatch.setattr(rules.RuleImportGraph, "closure", unavailable_closure)
    else:
        monkeypatch.setattr(type(rule), "read_bytes", unreadable)
    loaded = _load(config, pin_code=True)
    assert len(loaded) == 1
    assert loaded[0].code_hash == rules.UNCACHEABLE_CODE_HASH
    if failure == "graph":
        assert builds == 2  # one snapshot before all imports, one afterwards


def test_pinned_cache_never_rebuilds_graph_or_reads_source(
    tmp_path: Path, helper_pack: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    pack, _ = helper_pack
    config, cache = _cache(tmp_path, pack)
    loaded = _load(config, pin_code=True)
    findings = rules.run_detectors(load_fixture("flask_basic"), loaded)

    def unexpected(config: ResolvedConfig) -> rules.RuleImportGraph:
        raise AssertionError("Pinned cache operations must not rebuild the import graph")

    def unexpected_read(path: Path) -> str:
        raise AssertionError("Pinned cache operations must not hash source files")

    monkeypatch.setattr(rules, "RuleImportGraph", unexpected)
    monkeypatch.setattr(rules, "_rule_file_hash", unexpected_read)
    cache.put(loaded[0], findings)
    assert cache.get(loaded[0]) is not None
    cache.put_timeout(loaded[0], 1.0)
    assert cache.get_timeout(loaded[0]) == 1.0


def test_rerun_preserves_an_unchanged_helper_removed_from_the_import_set(
    tmp_path: Path, helper_pack: tuple[Path, Path]
) -> None:
    pack, helper = helper_pack
    session = open_shell_session(tmp_path, [pack], repo_view=load_fixture("flask_basic"))
    engine = session.rerun
    assert engine is not None
    (pack / "rule.py").write_text(_rule("", "'independent'"))
    result = engine.rerun()
    assert result.errors == ()
    assert result.reran == ("helper-user",)
    assert [f.summary for f in result.findings] == ["independent"]
    assert any(getattr(module, "__file__", None) == str(helper) for module in sys.modules.values())


def test_new_shell_session_reloads_helpers(tmp_path: Path, helper_pack: tuple[Path, Path]) -> None:
    pack, helper = helper_pack
    repo = load_fixture("flask_basic")
    open_shell_session(tmp_path, [pack], repo_view=repo)
    _edit_same_stamp(helper)
    second = open_shell_session(tmp_path, [pack], repo_view=repo)
    engine = second.rerun
    assert engine is not None
    assert _summaries(engine.detectors) == ["TWO"]


def test_code_hash_is_captured_before_import_returns(
    tmp_path: Path, helper_pack: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    pack, helper = helper_pack
    config = build_shell_config(tmp_path, [pack])
    expected = rules.rule_code_hash(rules.RuleImportGraph(config), pack / "rule.py")
    original_load = rules._load_rule_module

    def load_then_edit(path: Path, search_dirs: tuple[Path, ...] = ()) -> ModuleType:
        module = original_load(path, search_dirs)
        _edit_same_stamp(helper)
        return module

    monkeypatch.setattr(rules, "_load_rule_module", load_then_edit)
    loaded = _load(config, pin_code=True)
    assert loaded[0].code_hash == rules.UNCACHEABLE_CODE_HASH
    assert _summaries(loaded) == ["one"]
    assert rules.rule_code_hash(rules.RuleImportGraph(config), pack / "rule.py") != expected


def test_load_loop_race_never_poisons_a_later_scan(
    tmp_path: Path, helper_pack: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    pack, helper = helper_pack
    prefix = "." if (pack / "__init__.py").exists() else ""
    (pack / "another.py").write_text(_rule(f"from {prefix}_lib import tag", rule_id="another"))
    config, cache = _cache(tmp_path, pack)
    original = rules._load_rule_module
    calls = 0

    def import_then_edit(path: Path, search_dirs: tuple[Path, ...] = ()) -> ModuleType:
        nonlocal calls
        module = original(path, search_dirs)
        calls += 1
        if calls == 1:
            _edit_same_stamp(helper)
        return module

    with monkeypatch.context() as patch:
        patch.setattr(rules, "_load_rule_module", import_then_edit)
        loaded = _load(config, pin_code=True)
    repo = load_fixture("flask_basic")
    for detector in loaded:
        cache.put(detector, rules.run_detectors(repo, (detector,)))
    fresh = _load(config, pin_code=True)
    for detector in fresh:
        hit = cache.get(detector)
        assert hit is None or [f.finding.summary for f in hit] == ["TWO"]
    assert all(d.code_hash == rules.UNCACHEABLE_CODE_HASH for d in loaded)
    assert _summaries(fresh) == ["TWO", "TWO"]


@pytest.mark.parametrize("retry", [False, True])
def test_new_or_retrying_rule_preserves_shared_helper_identity(
    tmp_path: Path, helper_pack: tuple[Path, Path], retry: bool
) -> None:
    pack, helper = helper_pack
    helper.write_text("REG = []\ndef tag():\n    return str(id(REG))\n")
    prefix = "." if (pack / "__init__.py").exists() else ""
    import_line = f"from {prefix}_lib import tag"
    (pack / "another.py").write_text(_rule(import_line, rule_id="another"))
    third = pack / "third.py"
    if retry:
        third.write_text(_rule(import_line, rule_id="third") + "raise RuntimeError('editing')\n")
    session = open_shell_session(tmp_path, [pack], repo_view=load_fixture("flask_basic"))
    engine = session.rerun
    assert engine is not None
    helper_modules = [
        m for m in sys.modules.values() if getattr(m, "__file__", None) == str(helper)
    ]
    assert len(helper_modules) == 1
    original_module = helper_modules[0]
    third.write_text(_rule(import_line, rule_id="third"))
    result = engine.rerun()
    assert result.errors == ()
    assert result.reran == ("third",)
    assert len({f.summary for f in result.findings}) == 1
    assert sys.modules[original_module.__name__] is original_module


@pytest.mark.parametrize("during_import", [False, True])
def test_shell_startup_retains_pre_import_hashes_for_seed(
    tmp_path: Path,
    helper_pack: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    during_import: bool,
) -> None:
    from flawed._cli import shell

    pack, helper = helper_pack
    with monkeypatch.context() as patch:
        if during_import:
            original_load = rules._load_rule_module

            def load_then_edit(path: Path, search_dirs: tuple[Path, ...] = ()) -> ModuleType:
                module = original_load(path, search_dirs)
                _edit_same_stamp(helper)
                return module

            patch.setattr(rules, "_load_rule_module", load_then_edit)
        else:
            original_run = shell._run_detectors_isolated

            def edit_then_run(
                repo: RepoView, detectors: Sequence[rules.RuleDetector]
            ) -> tuple[tuple[rules.RuleFinding, ...], tuple[tuple[Path, str], ...]]:
                _edit_same_stamp(helper)
                return original_run(repo, detectors)

            patch.setattr(shell, "_run_detectors_isolated", edit_then_run)
        session = open_shell_session(tmp_path, [pack], repo_view=load_fixture("flask_basic"))
    engine = session.rerun
    assert engine is not None
    result = engine.rerun()
    assert result.errors == ()
    assert result.reran == ("helper-user",)
    assert [f.summary for f in result.findings] == ["TWO"]


@pytest.mark.parametrize("unpinned", [False, True])
def test_unsafe_detectors_never_read_or_write_results_or_timeouts(
    tmp_path: Path, helper_pack: tuple[Path, Path], unpinned: bool
) -> None:
    from dataclasses import replace

    pack, _ = helper_pack
    config, cache = _cache(tmp_path, pack)
    detector = _load(config, pin_code=True)[0]
    findings = rules.run_detectors(load_fixture("flask_basic"), (detector,))
    # Even a matching on-disk entry must never be served to an unsafe detector.
    cache.put(detector, findings)
    unsafe = replace(detector, code_hash=None if unpinned else rules.UNCACHEABLE_CODE_HASH)
    assert cache.get(unsafe) is None
    cache.put_timeout(detector, 1.0)
    assert cache.get_timeout(unsafe) is None
    for payload in cache.root.glob("*.pkl"):
        payload.unlink()
    cache.put(unsafe, findings)
    cache.put_timeout(unsafe, 1.0)
    assert list(cache.root.glob("*.pkl")) == []
