"""FLAW-378: ``open_repo`` consumes the CLI's on-disk cache tiers when warm.

Behaviour-based (never timing-based): with a warm per-repo artifact dir —
matching L1 cache key + keyed L2 provider-engine pickle — the API path must
build NOTHING: ``build_index`` and ``ProviderEngine.run`` are monkeypatched to
raise, so a regression that re-runs either fails loudly.

Everything here runs from committed fixture artifacts (no subprocesses, per
the subprocess guardrail): the warm universe is assembled by copying the
committed ``normalized/`` artifacts into a tmp per-repo data dir and writing a
real cache key + L2 pickle through the production writers.
"""

from __future__ import annotations

import dataclasses
import shutil
from typing import TYPE_CHECKING, NoReturn

import pytest

from flawed._cli._code_signature import L1_EXTRACTION_SIGNATURE_PATTERNS, code_signature
from flawed._cli.provider_engine_cache import (
    ProviderEngineCache,
    load_or_run_provider_engine,
)
from flawed._config.paths import RepoIdentity, repo_content_hash, repo_data_dir
from flawed._config.schema import ResolvedConfig
from flawed._index._pipeline import (
    load_index_from_artifacts,
    type_enrichment_signature,
    write_cache_key,
)
from flawed._semantic import clear_repo_view_cache
from flawed._semantic._provider_engine import ProviderEngine
from flawed._session import open_repo_view
from tests.helpers.artifact_fixtures import fixture_app_path

if TYPE_CHECKING:
    from collections.abc import Iterator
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


def _prime_universe(tmp_path: Path) -> _WarmUniverse:
    """Copy committed artifacts into a tmp data dir and key them as warm."""
    app_path = fixture_app_path(_FIXTURE)
    committed = app_path.parents[1] / ".." / "artifacts" / _FIXTURE
    committed = committed.resolve()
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


class TestWarmOpen:
    def test_warm_universe_builds_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Warm L1 key + L2 pickle ⇒ neither extraction nor engine runs."""
        universe = _prime_universe(tmp_path)
        _prime_l2(universe)

        monkeypatch.setattr("flawed._session.build_index", _forbid("build_index"))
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

        monkeypatch.setattr("flawed._session._warm_index", _forbid("_warm_index"))
        monkeypatch.setattr("flawed._session._cold_index", _forbid("_cold_index"))
        second = open_repo_view(universe.app_path, config=universe.config)
        assert second is first

    def test_corrupt_l2_recomputes_fail_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A corrupt L2 pickle downgrades to recompute — never an error."""
        universe = _prime_universe(tmp_path)
        (universe.artifact_dir / "l2_provider_engine.pickle").write_bytes(b"not a pickle")

        # L1 must still come from artifacts; only the engine recomputes.
        monkeypatch.setattr("flawed._session.build_index", _forbid("build_index"))

        view = open_repo_view(universe.app_path, config=universe.config)
        assert len(view.routes) > 0


class TestColdFallback:
    def test_key_mismatch_falls_back_to_full_build(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A stale cache key means NO tier is consumed (all-or-nothing)."""
        universe = _prime_universe(tmp_path)
        _prime_l2(universe)
        write_cache_key(
            universe.artifact_dir,
            content_hash="stale-content-hash",
            type_enrichment_signature=_te_signature(universe.config),
            extraction_code_signature="irrelevant",
        )

        # The cold path must not touch the (stale-keyed) L2 cache at all.
        monkeypatch.setattr(
            "flawed._session.ProviderEngineCache",
            _forbid("ProviderEngineCache.create"),
        )
        # Avoid real extraction (subprocess guard): the cold build is stubbed
        # with the artifact-loaded index; the engine then runs for real.
        monkeypatch.setattr(
            "flawed._session._cold_index",
            lambda identity, config: universe.index,
        )

        view = open_repo_view(universe.app_path, config=universe.config)
        assert len(view.routes) > 0
