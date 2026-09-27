"""Unit coverage for the per-detector results cache (FLAW-137).

The cache persists raw ``RuleFinding`` tuples per detector, keyed by
``(engine version, pipeline version, target content hash, rule id, rule-file
content hash, provider/analysis config)``.  Every read fails closed: a missing
payload, a key mismatch, a version mismatch, or a corrupt file is treated as a
miss and recomputed — never served stale.
"""

from __future__ import annotations

import dataclasses
import hashlib
from typing import TYPE_CHECKING, cast

import pytest

from flawed._cli.result_cache import ResultCache
from flawed._cli.rules import RuleDetector, RuleFinding, RuleImportGraph, rule_code_hash
from flawed._config.schema import ResolvedConfig, RuleConfig
from flawed.evidence import Finding

if TYPE_CHECKING:
    from pathlib import Path


def _detector(rule_id: str, rule_path: Path) -> RuleDetector:
    return RuleDetector(rule_id=rule_id, path=rule_path, function=lambda _repo: ())


def _finding(rule_id: str, rule_path: Path, summary: str) -> RuleFinding:
    return RuleFinding(
        rule_id=rule_id,
        rule_path=rule_path,
        finding=Finding(route_endpoint="endpoint", summary=summary),
    )


def _write_rule(
    tmp_path: Path, name: str, body: str = "def detect(repo):\n    return ()\n"
) -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def _cache(tmp_path: Path, target: Path, **kw: object) -> ResultCache:
    config = dataclasses.replace(ResolvedConfig(), data_dir=tmp_path / "data")
    rules_dir = kw.get("rules_dir")
    if rules_dir is not None:
        config = dataclasses.replace(config, rules=RuleConfig(paths=(str(rules_dir),)))
    from flawed._config.paths import RepoIdentity

    identity = RepoIdentity.from_path(target)
    return ResultCache.create(
        config=config,
        identity=identity,
        read_enabled=kw.get("read_enabled", True),  # type: ignore[arg-type]
        write_enabled=kw.get("write_enabled", True),  # type: ignore[arg-type]
    )


@pytest.fixture
def target_dir(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")
    return target


def test_put_then_get_round_trips_findings(tmp_path: Path, target_dir: Path) -> None:
    rule = _write_rule(tmp_path, "g001_demo.py")
    det = _detector("demo-01", rule)
    cache = _cache(tmp_path, target_dir)
    findings = (_finding("demo-01", rule, "alpha"), _finding("demo-01", rule, "beta"))

    assert cache.get(det) is None  # cold miss
    cache.put(det, findings)
    restored = cache.get(det)

    assert restored is not None
    assert [f.fingerprint for f in restored] == [f.fingerprint for f in findings]
    assert [f.finding.summary for f in restored] == ["alpha", "beta"]


def test_empty_findings_are_cached_as_a_hit(tmp_path: Path, target_dir: Path) -> None:
    rule = _write_rule(tmp_path, "g002_demo.py")
    det = _detector("demo-02", rule)
    cache = _cache(tmp_path, target_dir)

    cache.put(det, ())
    # An empty result must be a HIT (None), not indistinguishable from a miss.
    assert cache.get(det) == ()


def test_rule_file_edit_invalidates(tmp_path: Path, target_dir: Path) -> None:
    rule = _write_rule(tmp_path, "g003_demo.py")
    det = _detector("demo-03", rule)
    cache = _cache(tmp_path, target_dir)
    cache.put(det, (_finding("demo-03", rule, "x"),))
    assert cache.get(det) is not None

    rule.write_text("def detect(repo):\n    return ()  # edited\n", encoding="utf-8")
    assert cache.get(det) is None  # rule content changed -> miss


def test_target_content_change_invalidates(tmp_path: Path, target_dir: Path) -> None:
    rule = _write_rule(tmp_path, "g004_demo.py")
    det = _detector("demo-04", rule)
    cache = _cache(tmp_path, target_dir)
    cache.put(det, (_finding("demo-04", rule, "x"),))
    assert cache.get(det) is not None

    # A fresh cache instance bound to a changed target must miss.
    (target_dir / "new_module.py").write_text("y = 2\n", encoding="utf-8")
    cache2 = _cache(tmp_path, target_dir)
    assert cache2.get(det) is None


# ── Timeout markers (FLAW-379) ──────────────────────────────────────


def test_put_timeout_then_get_timeout_round_trips(tmp_path: Path, target_dir: Path) -> None:
    rule = _write_rule(tmp_path, "g010_slow.py")
    det = _detector("slow-10", rule)
    cache = _cache(tmp_path, target_dir)

    assert cache.get_timeout(det) is None  # cold: no marker
    cache.put_timeout(det, 60.0)
    assert cache.get_timeout(det) == 60.0


def test_timeout_marker_is_not_a_findings_hit(tmp_path: Path, target_dir: Path) -> None:
    # A detector either produced findings or timed out; the two payload kinds must
    # not be confused. A marker must read as a findings MISS so the pipeline does
    # not replay it as an empty result set.
    rule = _write_rule(tmp_path, "g011_slow.py")
    det = _detector("slow-11", rule)
    cache = _cache(tmp_path, target_dir)

    cache.put_timeout(det, 30.0)
    assert cache.get(det) is None  # not findings
    assert cache.get_timeout(det) == 30.0


def test_findings_put_is_not_a_timeout_marker(tmp_path: Path, target_dir: Path) -> None:
    rule = _write_rule(tmp_path, "g012_ok.py")
    det = _detector("ok-12", rule)
    cache = _cache(tmp_path, target_dir)

    cache.put(det, (_finding("ok-12", rule, "x"),))
    assert cache.get_timeout(det) is None  # a findings payload is not a timeout
    assert cache.get(det) is not None


def test_successful_put_overwrites_earlier_timeout_marker(
    tmp_path: Path, target_dir: Path
) -> None:
    # Raising the budget lets a previously-timed-out rule complete; its findings
    # must then supersede the marker (one file per detector).
    rule = _write_rule(tmp_path, "g013_slow.py")
    det = _detector("slow-13", rule)
    cache = _cache(tmp_path, target_dir)

    cache.put_timeout(det, 60.0)
    cache.put(det, (_finding("slow-13", rule, "done"),))
    assert cache.get_timeout(det) is None
    restored = cache.get(det)
    assert restored is not None
    assert [f.finding.summary for f in restored] == ["done"]


def test_get_timeout_respects_read_disabled(tmp_path: Path, target_dir: Path) -> None:
    # --refresh (read_enabled False) must ignore a marker so a fresh attempt runs.
    rule = _write_rule(tmp_path, "g014_slow.py")
    det = _detector("slow-14", rule)
    _cache(tmp_path, target_dir).put_timeout(det, 60.0)

    refreshing = _cache(tmp_path, target_dir, read_enabled=False)
    assert refreshing.get_timeout(det) is None


def test_put_timeout_respects_write_disabled(tmp_path: Path, target_dir: Path) -> None:
    rule = _write_rule(tmp_path, "g015_slow.py")
    det = _detector("slow-15", rule)
    cache = _cache(tmp_path, target_dir, write_enabled=False)

    cache.put_timeout(det, 60.0)
    assert _cache(tmp_path, target_dir).get_timeout(det) is None  # nothing written


def test_format_version_bump_rejects_old_timeout_marker(
    tmp_path: Path, target_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from flawed._cli import result_cache as rc

    rule = _write_rule(tmp_path, "g016_slow.py")
    det = _detector("slow-16", rule)
    _cache(tmp_path, target_dir).put_timeout(det, 60.0)

    monkeypatch.setattr(rc, "_CACHE_FORMAT_VERSION", "999")
    # A newer engine must treat an older marker as absent (fail closed), not act
    # on a payload it can no longer trust.
    assert _cache(tmp_path, target_dir).get_timeout(det) is None


def test_read_disabled_never_hits(tmp_path: Path, target_dir: Path) -> None:
    rule = _write_rule(tmp_path, "g005_demo.py")
    det = _detector("demo-05", rule)
    writer = _cache(tmp_path, target_dir)
    writer.put(det, (_finding("demo-05", rule, "x"),))

    reader = _cache(tmp_path, target_dir, read_enabled=False)
    assert reader.get(det) is None  # --refresh semantics: ignore existing
    # but it still repopulates
    reader.put(det, (_finding("demo-05", rule, "y"),))
    assert _cache(tmp_path, target_dir).get(det) is not None


def test_write_disabled_persists_nothing(tmp_path: Path, target_dir: Path) -> None:
    rule = _write_rule(tmp_path, "g006_demo.py")
    det = _detector("demo-06", rule)
    cache = _cache(tmp_path, target_dir, write_enabled=False)
    cache.put(det, (_finding("demo-06", rule, "x"),))
    assert _cache(tmp_path, target_dir).get(det) is None


def test_corrupt_payload_fails_closed(tmp_path: Path, target_dir: Path) -> None:
    rule = _write_rule(tmp_path, "g007_demo.py")
    det = _detector("demo-07", rule)
    cache = _cache(tmp_path, target_dir)
    cache.put(det, (_finding("demo-07", rule, "x"),))
    # Corrupt every payload file in the cache dir.
    for payload in cache.root.glob("*"):
        payload.write_bytes(b"not a pickle")
    assert cache.get(det) is None  # no exception, treated as miss


class _HeavyFact:
    """A stand-in evidence fact carrying a large payload (module-level so it
    pickles), to prove the cache elides facts rather than persisting them."""

    def __init__(self, location: object) -> None:
        self.location = location
        self.blob = b"x" * 2_000_000  # 2 MB of dead weight


def test_evidence_facts_are_elided_but_render_fields_survive(
    tmp_path: Path, target_dir: Path
) -> None:
    from flawed.core import Location
    from flawed.evidence import Evidence, EvidenceFact, Finding

    loc = Location(file="app.py", line=10, column=1)
    heavy = _HeavyFact(loc)
    ev = Evidence(fact=cast("EvidenceFact", heavy), description="why this matters", location=loc)
    finding = Finding(route_endpoint="ep", summary="heavy", evidence_items=(ev,), location=loc)
    rule = _write_rule(tmp_path, "g009_demo.py")
    det = _detector("demo-09", rule)
    rf = RuleFinding(rule_id="demo-09", rule_path=rule, finding=finding)

    cache = _cache(tmp_path, target_dir)
    cache.put(det, (rf,))

    # The 2 MB fact blob must NOT be persisted.
    payload = next(cache.root.glob("demo-09*.pkl"))
    assert payload.stat().st_size < 50_000, f"fact not elided: {payload.stat().st_size} bytes"

    restored = cache.get(det)
    assert restored is not None
    got = restored[0]
    # Everything renderers/fingerprint read is preserved.
    assert got.fingerprint == rf.fingerprint
    assert got.finding.summary == "heavy"
    assert got.finding.evidence_items[0].description == "why this matters"
    assert got.finding.evidence_items[0].location == loc
    # ...but the heavy fact object itself is gone.
    assert not isinstance(got.finding.evidence_items[0].fact, _HeavyFact)


def test_analysis_code_change_invalidates(
    tmp_path: Path, target_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An engine / L2 / L3-core / shared-_rules edit must invalidate cached
    findings even when the version, ``_PIPELINE_VERSION``, config, and the rule
    file are all unchanged — the FLAW-198 stale-findings fix.

    The edit is modelled by a changed analysis-code signature: every other key
    input is held identical, so a surviving HIT here would be exactly the
    silent-stale bug (a provider/L2 change altering a rule's findings while the
    cache returns the pre-change result).
    """
    import flawed._cli.result_cache as rc

    rule = _write_rule(tmp_path, "g010_demo.py")
    det = _detector("demo-10", rule)
    cache = _cache(tmp_path, target_dir)
    cache.put(det, (_finding("demo-10", rule, "x"),))
    assert cache.get(det) is not None  # baseline hit, same engine

    # Simulate an analysis-source edit: only the shared code signature changes.
    monkeypatch.setattr(rc, "code_signature", lambda patterns: "engine-edited")
    cache_after_edit = _cache(tmp_path, target_dir)
    assert cache_after_edit.get(det) is None  # stale entry must NOT be served


def test_unchanged_analysis_code_still_hits(tmp_path: Path, target_dir: Path) -> None:
    """The complement of the FLAW-198 test: with analysis code unchanged, the
    cache must stay warm (a re-scan of an unchanged repo with the same engine is
    the whole reason the cache exists — the signature must not bust needlessly).
    """
    rule = _write_rule(tmp_path, "g011_demo.py")
    det = _detector("demo-11", rule)
    cache = _cache(tmp_path, target_dir)
    cache.put(det, (_finding("demo-11", rule, "x"),))
    # A fresh handle computing the real (unchanged) signature must still hit.
    assert _cache(tmp_path, target_dir).get(det) is not None


def test_format_version_mismatch_fails_closed(
    tmp_path: Path, target_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import flawed._cli.result_cache as rc

    rule = _write_rule(tmp_path, "g008_demo.py")
    det = _detector("demo-08", rule)
    cache = _cache(tmp_path, target_dir)
    cache.put(det, (_finding("demo-08", rule, "x"),))

    monkeypatch.setattr(rc, "_CACHE_FORMAT_VERSION", "999")
    cache2 = _cache(tmp_path, target_dir)
    assert cache2.get(det) is None  # stored under old format version -> miss


# ── rule import closure: a dependency edit invalidates its importers (only) ─────


def _pack(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


_PACK = {
    "__init__.py": "",
    "base.py": "VALUE = 1\n",
    "derived.py": "from .base import VALUE\n",
    "via_lib.py": "from ._lib.util import u\n",
    "_lib/__init__.py": "",
    "_lib/util.py": "def u():\n    return 1\n",
    "alone.py": "Y = 1\n",
}


def _pin(cache: ResultCache, detector: RuleDetector) -> RuleDetector:
    assert cache.rules_config is not None
    return dataclasses.replace(
        detector, code_hash=rule_code_hash(RuleImportGraph(cache.rules_config), detector.path)
    )


def _stored(cache: ResultCache, pack: Path, name: str, rule_id: str) -> RuleDetector:
    det = _pin(cache, _detector(rule_id, pack / name))
    cache.put(det, (_finding(rule_id, pack / name, "x"),))
    assert cache.get(det) is not None
    return det


def test_dependency_edit_invalidates_the_importer_not_the_dependency_free_rule(
    tmp_path: Path, target_dir: Path
) -> None:
    pack = _pack(tmp_path / "pack", _PACK)
    cache = _cache(tmp_path, target_dir, rules_dir=pack)
    derived = _stored(cache, pack, "derived.py", "pack-derived")
    alone = _stored(cache, pack, "alone.py", "pack-alone")

    (pack / "base.py").write_text("VALUE = 2\n", encoding="utf-8")  # derived.py untouched

    assert cache.get(_pin(cache, derived)) is None  # its dependency changed -> miss
    assert cache.get(alone) is not None  # imports nothing -> still a hit


def test_helper_package_and_init_edits_invalidate_the_importer(
    tmp_path: Path, target_dir: Path
) -> None:
    """`_`-prefixed helpers and package `__init__` files are part of the closure too."""
    pack = _pack(tmp_path / "pack", _PACK)
    cache = _cache(tmp_path, target_dir, rules_dir=pack)
    via_lib = _stored(cache, pack, "via_lib.py", "pack-via-lib")

    (pack / "_lib" / "util.py").write_text("def u():\n    return 2\n", encoding="utf-8")
    via_lib = _pin(cache, via_lib)
    assert cache.get(via_lib) is None

    cache.put(via_lib, (_finding("pack-via-lib", pack / "via_lib.py", "x"),))
    assert cache.get(via_lib) is not None
    (pack / "__init__.py").write_text("# package init changed\n", encoding="utf-8")
    assert cache.get(_pin(cache, via_lib)) is None


def test_transitive_dependency_edit_invalidates(tmp_path: Path, target_dir: Path) -> None:
    pack = _pack(
        tmp_path / "pack",
        {
            "__init__.py": "",
            "a.py": "X = 1\n",
            "b.py": "from .a import X\n",
            "c.py": "from .b import X\n",
        },
    )
    cache = _cache(tmp_path, target_dir, rules_dir=pack)
    c = _stored(cache, pack, "c.py", "pack-c")
    (pack / "a.py").write_text("X = 2\n", encoding="utf-8")
    assert cache.get(_pin(cache, c)) is None


def test_flat_dir_sibling_import_is_a_dependency(tmp_path: Path, target_dir: Path) -> None:
    flat = _pack(
        tmp_path / "flat",
        {"helpers.py": "T = 1\n", "loose.py": "from helpers import T\n"},
    )
    cache = _cache(tmp_path, target_dir, rules_dir=flat)
    loose = _stored(cache, flat, "loose.py", "flat-loose")
    (flat / "helpers.py").write_text("T = 2\n", encoding="utf-8")
    assert cache.get(_pin(cache, loose)) is None


def test_keys_for_rules_without_pack_imports_are_unchanged(
    tmp_path: Path, target_dir: Path
) -> None:
    """Import-free loose rules and rules outside the user dirs keep the file-only key."""
    flat = _pack(
        tmp_path / "flat",
        {"helpers.py": "T = 1\n", "plain.py": "Z = 1\n", "loose.py": "from helpers import T\n"},
    )
    cache = _cache(tmp_path, target_dir, rules_dir=flat)

    def file_only_key(path: Path, rule_id: str) -> str:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        material = f"{cache.base_key}\0{rule_id}\0{digest}"
        return hashlib.sha256(material.encode()).hexdigest()

    plain = flat / "plain.py"
    assert cache._detector_key(_pin(cache, _detector("plain", plain))) == file_only_key(
        plain, "plain"
    )
    elsewhere = _write_rule(tmp_path, "outside_rule.py", "from . import nothing\n")
    assert cache._detector_key(_detector("out", elsewhere)) == file_only_key(elsewhere, "out")
    loose = flat / "loose.py"
    assert cache._detector_key(_pin(cache, _detector("loose", loose))) != file_only_key(
        loose, "loose"
    )


def test_package_member_keys_include_the_package_init(tmp_path: Path, target_dir: Path) -> None:
    """Importing a package member runs ``__init__``, so an edit there is a dependency edit."""
    pack = _pack(tmp_path / "pack", _PACK)
    cache = _cache(tmp_path, target_dir, rules_dir=pack)
    alone = _stored(cache, pack, "alone.py", "pack-alone")
    (pack / "__init__.py").write_text("SHARED = 2\n", encoding="utf-8")
    assert cache.get(_pin(cache, alone)) is None


def test_pack_location_does_not_change_the_key(tmp_path: Path, target_dir: Path) -> None:
    """Content-only: the same pack in another directory keys identically."""
    one = _pack(tmp_path / "one", _PACK)
    two = _pack(tmp_path / "two", _PACK)
    cache_one = _cache(tmp_path, target_dir, rules_dir=one)
    cache_two = _cache(tmp_path, target_dir, rules_dir=two)
    key_one = cache_one._detector_key(
        _pin(cache_one, _detector("pack-derived", one / "derived.py"))
    )
    key_two = cache_two._detector_key(
        _pin(cache_two, _detector("pack-derived", two / "derived.py"))
    )
    assert key_one == key_two


def test_legacy_results_without_import_consistency_checks_are_rejected(
    tmp_path: Path, target_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import flawed._cli.result_cache as rc

    rule = _write_rule(tmp_path, "legacy.py")
    detector = _detector("legacy", rule)
    # Older producers could store old-code findings under a new-code identity.
    with monkeypatch.context() as patch:
        patch.setattr(rc, "_CACHE_FORMAT_VERSION", "3")
        legacy = _cache(tmp_path, target_dir)
        legacy.put(detector, (_finding("legacy", rule, "stale"),))
    assert _cache(tmp_path, target_dir).get(detector) is None
