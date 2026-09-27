"""FLAW-378 / FLAW-402: ``open_repo`` consumes AND populates the CLI's cache tiers.

Behaviour-based (never timing-based): with a warm per-repo artifact dir —
matching L1 cache key + keyed L2 provider-engine pickle — the API path must
build NOTHING: ``build_index`` and ``ProviderEngine.run`` are monkeypatched to
raise, so a regression that re-runs either fails loudly. With a stale or empty
cache the open builds once, under the exclusive per-repo lock, and persists, so
the next open is warm. Concurrent writers/readers are exercised in-process with
real ``RepoLock`` flocks (contention is per open file description, so threads
contend exactly as processes do — see ``tests/unit/config/test_repo_lock.py``).

Everything here runs from committed fixture artifacts (no subprocesses, per
the subprocess guardrail): the warm universe is assembled by copying the
committed ``normalized/`` artifacts into a tmp per-repo data dir and writing a
real cache key + L2 pickle through the production writers; the "build" is a
fake ``build_index`` that writes those same committed artifacts.
"""

from __future__ import annotations

import dataclasses
import os
import shutil
import threading
import time
import warnings
from typing import TYPE_CHECKING, NoReturn

import pytest

from flawed._cli._code_signature import L1_EXTRACTION_SIGNATURE_PATTERNS, code_signature
from flawed._cli.provider_engine_cache import (
    ProviderEngineCache,
    load_or_run_provider_engine,
)
from flawed._config.lock import LockHeldError, RepoLock
from flawed._config.paths import RepoIdentity, repo_content_hash, repo_data_dir
from flawed._config.schema import ResolvedConfig
from flawed._index._pipeline import (
    cache_key_matches,
    load_index_from_artifacts,
    type_enrichment_signature,
    write_cache_key,
)
from flawed._semantic import clear_repo_view_cache
from flawed._semantic._provider_engine import ProviderEngine
from flawed._session import CachePersistenceWarning, open_repo_view
from tests.helpers.artifact_fixtures import fixture_app_path

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from pathlib import Path

    from flawed._index import CodeIndex

_FIXTURE = "semantic/flask_add_url_rule"


@pytest.fixture(autouse=True)
def _clean_memo() -> Iterator[None]:
    """Isolate the shared in-process repo-view memo on both sides."""
    clear_repo_view_cache()
    yield
    clear_repo_view_cache()


def _te_signature(config: ResolvedConfig) -> str:
    te = config.type_enrichment
    return type_enrichment_signature(
        enable_mypy_batch=te.enable_mypy_batch,
        basedpyright_max_queries=te.basedpyright_max_queries,
        basedpyright_max_probe_files=te.basedpyright_max_probe_files,
        basedpyright_max_source_files=te.basedpyright_max_source_files,
        basedpyright_max_workspace_bytes=te.basedpyright_max_workspace_bytes,
    )


@dataclasses.dataclass(frozen=True)
class _WarmUniverse:
    """A tmp per-repo data dir primed exactly as a CLI scan leaves it."""

    app_path: Path
    config: ResolvedConfig
    artifact_dir: Path
    content_hash: str
    index: CodeIndex


def _committed_artifacts() -> Path:
    """The committed L1 artifact root for the fixture app."""
    return (fixture_app_path(_FIXTURE).parents[1] / ".." / "artifacts" / _FIXTURE).resolve()


def _prime_universe(tmp_path: Path, *, private_app: bool = False) -> _WarmUniverse:
    """Copy committed artifacts into a tmp data dir and key them as warm.

    ``private_app`` points the universe at a tmp copy of the fixture source, so a
    test can edit "the repo" (the committed artifacts' relative paths still fit).
    """
    app_path = fixture_app_path(_FIXTURE)
    if private_app:
        private = tmp_path / "app"
        shutil.copytree(app_path, private)
        app_path = private
    committed = _committed_artifacts()
    config = dataclasses.replace(
        ResolvedConfig(),
        data_dir=tmp_path / "data",
        state_dir=tmp_path / "state",
    )
    identity = RepoIdentity.from_path(app_path)
    artifact_dir = repo_data_dir(config.data_dir, identity)
    artifact_dir.mkdir(parents=True)
    shutil.copytree(committed / "normalized", artifact_dir / "normalized")

    content_hash = repo_content_hash(identity.path, config.cache_invalidation)
    write_cache_key(
        artifact_dir,
        content_hash=content_hash,
        type_enrichment_signature=_te_signature(config),
        extraction_code_signature=code_signature(L1_EXTRACTION_SIGNATURE_PATTERNS),
    )
    index = load_index_from_artifacts(app_path, artifact_dir)
    return _WarmUniverse(
        app_path=app_path,
        config=config,
        artifact_dir=artifact_dir,
        content_hash=content_hash,
        index=index,
    )


def _prime_l2(universe: _WarmUniverse) -> None:
    """Compute + store the L2 pickle through the single production owner."""
    cache = ProviderEngineCache.create(
        cache_dir=universe.artifact_dir,
        config=universe.config,
        content_hash=universe.content_hash,
        read_enabled=True,
        write_enabled=True,
    )
    _result, status = load_or_run_provider_engine(
        ProviderEngine(), universe.index, config=universe.config, cache=cache
    )
    assert status == "miss"  # computed and stored


def _forbid(name: str) -> object:
    def _raiser(*args: object, **kwargs: object) -> NoReturn:
        msg = f"{name} must not run on the warm path"
        raise AssertionError(msg)

    return _raiser


def _forbid_builds(monkeypatch: pytest.MonkeyPatch) -> None:
    """Neither the persisting build (``run_index``) nor the in-memory one may run."""
    monkeypatch.setattr("flawed._cli.pipeline.build_index", _forbid("build_index"))
    monkeypatch.setattr("flawed._session.build_index", _forbid("build_index"))


class TestWarmOpen:
    def test_warm_universe_builds_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Warm L1 key + L2 pickle ⇒ neither extraction nor engine runs."""
        universe = _prime_universe(tmp_path)
        _prime_l2(universe)

        _forbid_builds(monkeypatch)
        monkeypatch.setattr(ProviderEngine, "run", _forbid("ProviderEngine.run"))

        view = open_repo_view(universe.app_path, config=universe.config)
        assert len(view.routes) > 0  # a real, queryable model came from disk

    def test_memo_serves_second_call_without_disk(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The in-process memo stays the first consultation tier."""
        universe = _prime_universe(tmp_path)
        _prime_l2(universe)
        first = open_repo_view(universe.app_path, config=universe.config)

        monkeypatch.setattr("flawed._session._open_index", _forbid("_open_index"))
        second = open_repo_view(universe.app_path, config=universe.config)
        assert second is first

    def test_corrupt_l2_recomputes_fail_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A corrupt L2 pickle downgrades to recompute — never an error."""
        universe = _prime_universe(tmp_path)
        (universe.artifact_dir / "l2_provider_engine.pickle").write_bytes(b"not a pickle")

        # L1 must still come from artifacts; only the engine recomputes.
        _forbid_builds(monkeypatch)

        view = open_repo_view(universe.app_path, config=universe.config)
        assert len(view.routes) > 0


def _cold_universe(tmp_path: Path) -> _WarmUniverse:
    """A universe whose cache dir does not exist yet (nothing ever scanned)."""
    universe = _prime_universe(tmp_path)
    shutil.rmtree(universe.artifact_dir)
    return universe


def _lock(universe: _WarmUniverse, *, exclusive: bool) -> RepoLock:
    return RepoLock(
        universe.config.state_dir,
        RepoIdentity.from_path(universe.app_path),
        exclusive=exclusive,
    )


@dataclasses.dataclass
class _FakeBuild:
    """Stand-in for ``build_index`` that persists the committed artifacts."""

    calls: int = 0
    shared_lock_refused: list[bool] = dataclasses.field(default_factory=list)
    events: list[str] = dataclasses.field(default_factory=list)


def _install_fake_build(
    monkeypatch: pytest.MonkeyPatch,
    universe: _WarmUniverse,
    *,
    entered: threading.Event | None = None,
    proceed: threading.Event | None = None,
    on_build: Callable[[], None] | None = None,
) -> _FakeBuild:
    """Replace the persisting L1 build with one that writes committed artifacts.

    Each call records whether a *shared* lock was refused while it ran — i.e.
    whether the build executed under the exclusive lock the CLI takes to rewrite
    the directory. ``entered`` / ``proceed`` let a test park the build mid-flight.
    """
    fake = _FakeBuild()
    committed = _committed_artifacts()
    identity = RepoIdentity.from_path(universe.app_path)

    def _build(repo_root: Path, *, artifact_root: Path | None = None, **_kw: object) -> CodeIndex:
        assert artifact_root is not None, "the persisting path must pass artifact_root"
        fake.calls += 1
        fake.events.append("build-start")
        probe = RepoLock(universe.config.state_dir, identity, exclusive=False)
        try:
            probe.acquire()
        except LockHeldError:
            fake.shared_lock_refused.append(True)
        else:
            probe.release()
            fake.shared_lock_refused.append(False)
        if entered is not None:
            entered.set()
        if proceed is not None:
            assert proceed.wait(15), "test never released the parked build"
        shutil.copytree(committed / "normalized", artifact_root / "normalized")
        if on_build is not None:
            on_build()
        fake.events.append("build-end")
        return universe.index

    monkeypatch.setattr("flawed._cli.pipeline.build_index", _build)
    return fake


def _record_loads(monkeypatch: pytest.MonkeyPatch, fake: _FakeBuild) -> None:
    """Log every L1 artifact load into ``fake.events`` (ordering evidence)."""
    real = load_index_from_artifacts

    def _load(*args: object, **kwargs: object) -> CodeIndex:
        fake.events.append("load")
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("flawed._cli.pipeline.load_index_from_artifacts", _load)


class TestPersistingColdOpen:
    """FLAW-402: a stale/missing L1 is built once, persisted, and hit afterwards."""

    def test_cold_open_persists_l1_and_l2_so_the_next_open_is_warm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        universe = _cold_universe(tmp_path)
        fake = _install_fake_build(monkeypatch, universe)

        first = open_repo_view(universe.app_path, config=universe.config)
        assert len(first.routes) > 0
        assert fake.calls == 1
        # L1 artifacts + a matching key, and the L2 pickle, are on disk now.
        assert cache_key_matches(
            universe.artifact_dir,
            content_hash=universe.content_hash,
            type_enrichment_signature=_te_signature(universe.config),
        )
        assert (universe.artifact_dir / "l2_provider_engine.pickle").is_file()

        # A "fresh process": drop the memo, forbid every build and the engine.
        clear_repo_view_cache()
        _forbid_builds(monkeypatch)
        monkeypatch.setattr(ProviderEngine, "run", _forbid("ProviderEngine.run"))
        second = open_repo_view(universe.app_path, config=universe.config)
        assert len(second.routes) == len(first.routes)
        assert second is not first  # served from disk, not the memo

    def test_stale_key_rebuilds_instead_of_consuming_any_tier(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A stale cache key means NO tier is consumed (all-or-nothing) — then it is replaced."""
        universe = _prime_universe(tmp_path)
        _prime_l2(universe)
        write_cache_key(
            universe.artifact_dir,
            content_hash="stale-content-hash",
            type_enrichment_signature=_te_signature(universe.config),
            extraction_code_signature="irrelevant",
        )
        fake = _install_fake_build(monkeypatch, universe)
        engine_runs: list[int] = []
        real_run = ProviderEngine.run

        def _counting_run(self: ProviderEngine, *a: object, **k: object) -> object:
            engine_runs.append(1)
            return real_run(self, *a, **k)  # type: ignore[arg-type]

        monkeypatch.setattr(ProviderEngine, "run", _counting_run)

        view = open_repo_view(universe.app_path, config=universe.config)
        assert len(view.routes) > 0
        assert fake.calls == 1  # rebuilt, did not trust the stale artifacts
        assert len(engine_runs) == 1  # the L2 pickle of the stale universe was not served
        assert cache_key_matches(
            universe.artifact_dir,
            content_hash=universe.content_hash,
            type_enrichment_signature=_te_signature(universe.config),
        )

    def test_build_runs_under_the_exclusive_lock_and_releases_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        universe = _cold_universe(tmp_path)
        fake = _install_fake_build(monkeypatch, universe)

        open_repo_view(universe.app_path, config=universe.config)

        assert fake.shared_lock_refused == [True]  # a reader could not enter mid-build
        reader = _lock(universe, exclusive=True)
        reader.acquire()  # and the lock is free again once the open returned
        reader.release()

    def test_key_gone_stale_after_a_shared_prediction_retakes_the_lock_exclusively(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Predicted warm (shared) but the cache is stale under the lock: never rebuild shared."""
        universe = _cold_universe(tmp_path)
        fake = _install_fake_build(monkeypatch, universe)
        monkeypatch.setattr(
            "flawed._cli.pipeline.scan_requires_exclusive_lock", lambda **_kw: False
        )

        view = open_repo_view(universe.app_path, config=universe.config)

        assert len(view.routes) > 0
        assert fake.calls == 1
        assert fake.shared_lock_refused == [True]  # the rebuild ran exclusively


class TestConcurrentCacheAccess:
    """FLAW-402: a reader and a writer on one repo never see a half-written cache."""

    def test_reader_waits_for_a_writer_then_serves_the_finished_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ``flawed scan --reindex``-style writer is mid-rewrite when an API open starts.

        The writer holds the exclusive lock, has already cleared the directory and
        written a truncated artifact. The open must park (not read the partial dir),
        then take the writer's finished cache without rebuilding.
        """
        universe = _prime_universe(tmp_path)
        _prime_l2(universe)
        _forbid_builds(monkeypatch)  # the reader must never build: the writer's cache is warm
        writing, finish = threading.Event(), threading.Event()
        full = universe.artifact_dir.parent / "_full_copy"
        shutil.copytree(universe.artifact_dir, full)

        def _writer() -> None:
            with _lock(universe, exclusive=True):
                shutil.rmtree(universe.artifact_dir)
                (universe.artifact_dir / "normalized").mkdir(parents=True)
                (universe.artifact_dir / "normalized" / "functions.jsonl").write_text("")
                writing.set()
                assert finish.wait(15)
                shutil.rmtree(universe.artifact_dir)
                shutil.copytree(full, universe.artifact_dir)

        writer = threading.Thread(target=_writer)
        writer.start()
        assert writing.wait(15)

        views: list[object] = []
        reader = threading.Thread(
            target=lambda: views.append(
                open_repo_view(universe.app_path, config=universe.config, lock_wait_seconds=30)
            )
        )
        reader.start()
        time.sleep(0.4)
        assert reader.is_alive()  # parked on the lock, not reading the truncated dir
        assert views == []

        finish.set()
        writer.join(15)
        reader.join(30)
        assert len(views) == 1
        assert len(views[0].routes) > 0  # type: ignore[attr-defined]

    def test_second_open_waits_for_the_first_build_and_does_not_rebuild(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two API opens of one cold repo: one builds, the other loads what it persisted."""
        universe = _cold_universe(tmp_path)
        entered, proceed = threading.Event(), threading.Event()
        fake = _install_fake_build(monkeypatch, universe, entered=entered, proceed=proceed)
        _record_loads(monkeypatch, fake)
        views: dict[str, object] = {}

        def _open(name: str) -> None:
            views[name] = open_repo_view(
                universe.app_path, config=universe.config, lock_wait_seconds=30
            )

        first = threading.Thread(target=_open, args=("first",))
        first.start()
        assert entered.wait(15)
        second = threading.Thread(target=_open, args=("second",))
        second.start()
        time.sleep(0.4)
        assert second.is_alive()  # waiting on the lock, not building in parallel

        proceed.set()
        first.join(30)
        second.join(30)
        assert set(views) == {"first", "second"}
        assert fake.calls == 1  # one build in total
        # The second open read the artifacts only after the build had finished.
        assert fake.events.index("load") > fake.events.index("build-end")

    def test_shared_holder_does_not_block_a_warm_open(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Readers are concurrent: a warm open proceeds beside another shared holder."""
        universe = _prime_universe(tmp_path)
        _prime_l2(universe)
        _forbid_builds(monkeypatch)
        with _lock(universe, exclusive=False), warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            view = open_repo_view(universe.app_path, config=universe.config, lock_wait_seconds=0)
        assert not [w for w in seen if issubclass(w.category, CachePersistenceWarning)]
        assert len(view.routes) > 0

    def test_open_never_reads_artifacts_while_a_writer_holds_the_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Wait budget spent on a WARM cache: build in memory, read nothing, say so."""
        universe = _prime_universe(tmp_path)
        _prime_l2(universe)
        monkeypatch.setattr(
            "flawed._cli.pipeline.load_index_from_artifacts", _forbid("load_index_from_artifacts")
        )
        monkeypatch.setattr("flawed._cli.pipeline.build_index", _forbid("run_index build"))
        monkeypatch.setattr("flawed._session._cold_index", lambda identity, config: universe.index)
        monkeypatch.setattr(
            "flawed._session.ProviderEngineCache", _forbid("ProviderEngineCache.create")
        )
        with (
            _lock(universe, exclusive=True),
            pytest.warns(CachePersistenceWarning, match="WITHOUT the on-disk cache"),
        ):
            view = open_repo_view(universe.app_path, config=universe.config, lock_wait_seconds=0)
        assert len(view.routes) > 0  # a complete model, built in memory

    def test_locked_out_cold_open_builds_in_memory_and_persists_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        universe = _cold_universe(tmp_path)
        monkeypatch.setattr("flawed._cli.pipeline.build_index", _forbid("persisting build"))
        monkeypatch.setattr("flawed._session._cold_index", lambda identity, config: universe.index)
        with (
            _lock(universe, exclusive=False),  # a reader blocks the exclusive writer too
            pytest.warns(CachePersistenceWarning, match="nothing is persisted"),
        ):
            view = open_repo_view(universe.app_path, config=universe.config, lock_wait_seconds=0)
        assert len(view.routes) > 0
        assert not universe.artifact_dir.exists()  # no key, no artifacts, no L2 pickle

    def test_unwritable_cache_dir_falls_back_in_memory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        universe = _cold_universe(tmp_path)

        def _refuse(*_a: object, **_k: object) -> NoReturn:
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr("flawed._cli.pipeline.build_index", _refuse)
        monkeypatch.setattr("flawed._session._cold_index", lambda identity, config: universe.index)
        with pytest.warns(CachePersistenceWarning, match="not writable"):
            view = open_repo_view(universe.app_path, config=universe.config)
        assert len(view.routes) > 0
        # The lock was released on the fallback path.
        again = _lock(universe, exclusive=True)
        again.acquire()
        again.release()


class TestLockCoversTheL2Tier:
    """The disk phase is one critical section: L1 stage AND the L2 pickle load/store."""

    def _probe_l2(
        self, monkeypatch: pytest.MonkeyPatch, universe: _WarmUniverse
    ) -> dict[str, bool]:
        """Record, at the moment the L2 stage runs, which lock modes a third party is refused."""
        identity = RepoIdentity.from_path(universe.app_path)
        seen: dict[str, bool] = {}
        real = load_or_run_provider_engine

        def _probe(*args: object, **kwargs: object) -> object:
            for mode, exclusive in (("shared", False), ("exclusive", True)):
                other = RepoLock(universe.config.state_dir, identity, exclusive=exclusive)
                try:
                    other.acquire()
                except LockHeldError:
                    seen[mode] = True
                else:
                    other.release()
                    seen[mode] = False
            return real(*args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr("flawed._session.load_or_run_provider_engine", _probe)
        return seen

    def test_l2_store_after_a_rebuild_runs_under_the_exclusive_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        universe = _cold_universe(tmp_path)
        _install_fake_build(monkeypatch, universe)
        seen = self._probe_l2(monkeypatch, universe)

        open_repo_view(universe.app_path, config=universe.config)

        assert seen == {"shared": True, "exclusive": True}  # a reader is refused too

    def test_l2_load_on_a_warm_open_runs_under_a_shared_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        universe = _prime_universe(tmp_path)
        _prime_l2(universe)
        _forbid_builds(monkeypatch)
        seen = self._probe_l2(monkeypatch, universe)

        open_repo_view(universe.app_path, config=universe.config)

        # Held shared: another reader may join, a writer is refused.
        assert seen == {"shared": False, "exclusive": True}


class TestL2CoherenceAcrossTreeEdits:
    def test_tree_edited_during_the_build_keeps_l2_out_of_the_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """An edit mid-build must not pair a pickle keyed on one tree with an index of another."""
        universe = _prime_universe(tmp_path, private_app=True)
        shutil.rmtree(universe.artifact_dir)
        edited = next(universe.app_path.glob("*.py"))
        original = edited.read_text()
        original_stat = edited.stat()

        def _edit_the_tree() -> None:
            edited.write_text(original + "\n# edited while the build ran\n")

        _install_fake_build(monkeypatch, universe, on_build=_edit_the_tree)

        with caplog.at_level("WARNING", logger="flawed.session"):
            view = open_repo_view(universe.app_path, config=universe.config)

        assert len(view.routes) > 0
        assert not (universe.artifact_dir / "l2_provider_engine.pickle").exists()
        assert "L2 provider-engine cache is skipped" in caplog.text

        # The memo must not hold that view under the pre-edit fingerprint: restore the
        # original bytes AND mtime (so the fingerprint is the pre-edit one again) and
        # the next open has to go back to the disk tiers instead of returning it.
        edited.write_text(original)
        os.utime(edited, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
        monkeypatch.setattr("flawed._session._open_index", _forbid("_open_index"))
        with pytest.raises(AssertionError, match="_open_index must not run"):
            open_repo_view(universe.app_path, config=universe.config)


class TestCachePersistenceWarningIsPublic:
    """Callers filter the in-memory-fallback warning by the name ``flawed`` exports."""

    def test_importable_from_the_top_level_package(self) -> None:
        import flawed

        assert "CachePersistenceWarning" in flawed.__all__
        assert flawed.CachePersistenceWarning is CachePersistenceWarning
        assert issubclass(flawed.CachePersistenceWarning, UserWarning)

    def test_public_name_filters_the_fallback_warning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import flawed

        universe = _cold_universe(tmp_path)
        monkeypatch.setattr("flawed._cli.pipeline.build_index", _forbid("persisting build"))
        monkeypatch.setattr("flawed._session._cold_index", lambda identity, config: universe.index)
        with (
            _lock(universe, exclusive=False),  # a reader blocks the exclusive writer too
            warnings.catch_warnings(record=True) as seen,
        ):
            warnings.simplefilter("always")
            warnings.simplefilter("ignore", flawed.CachePersistenceWarning)
            view = open_repo_view(universe.app_path, config=universe.config, lock_wait_seconds=0)
        assert len(view.routes) > 0  # the open still completed, in memory
        assert not [w for w in seen if issubclass(w.category, CachePersistenceWarning)]
