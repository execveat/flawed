"""Scan lock-mode wiring: shared-read for warm replays, exclusive for writes (FLAW-356).

``RepoLock`` grew shared/exclusive modes (``tests/unit/config/test_repo_lock.py``),
but the capability was latent: every ``flawed scan`` still took the lock
exclusively, so two concurrent read-only passes on one repo serialized. These
tests cover the WIRING that makes the capability live:

* :func:`scan_requires_exclusive_lock` — the pre-lock predicate that picks the
  mode: exclusive iff the pass will re-extract L1 (``--reindex`` or a cold/stale
  cache), shared for a pure warm cache-hit replay.
* :func:`run_index` ``read_only`` — the fail-closed enforcement: under a shared
  lock the index must NEVER be re-extracted (a destructive ``shutil.rmtree`` +
  rewrite), so a stale-warmth race raises :class:`ReadOnlyReplayUnavailableError`
  instead of corrupting a concurrent reader.

Hermetic: no real index build, no tool spawned — the cache-key check is stubbed.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

import pytest

from flawed._cli import pipeline
from flawed._cli.output import Console
from flawed._cli.pipeline import (
    ReadOnlyReplayUnavailableError,
    run_index,
    scan_requires_exclusive_lock,
)
from flawed._config.paths import RepoIdentity
from flawed._config.schema import ResolvedConfig, RuleConfig

if TYPE_CHECKING:
    from flawed._index import CodeIndex


def _identity(tmp_path: Path) -> RepoIdentity:
    return RepoIdentity(canonical="t", path=tmp_path, hash="cafef00d")


def _config() -> ResolvedConfig:
    return ResolvedConfig(rules=RuleConfig(paths=(Path("rules"),)))


# ── scan_requires_exclusive_lock: the pre-lock mode predicate ──────────────


def test_reindex_always_requires_exclusive_lock(tmp_path: Path) -> None:
    """``--reindex`` re-extracts L1 (destructive) → exclusive, regardless of cache."""
    assert scan_requires_exclusive_lock(
        identity=_identity(tmp_path), config=_config(), force_index=True
    )


def test_cold_cache_requires_exclusive_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cold/stale L1 cache means a build is coming → exclusive lock."""
    monkeypatch.setattr(pipeline, "cache_key_matches", lambda *_a, **_k: False)
    assert scan_requires_exclusive_lock(
        identity=_identity(tmp_path), config=_config(), force_index=False
    )


def test_warm_cache_allows_shared_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A warm L1 cache hit is a pure read-only replay → shared lock (the fix)."""
    monkeypatch.setattr(pipeline, "cache_key_matches", lambda *_a, **_k: True)
    assert not scan_requires_exclusive_lock(
        identity=_identity(tmp_path), config=_config(), force_index=False
    )


# ── run_index read_only: fail-closed enforcement under a shared lock ────────


def test_read_only_refuses_cold_cache_and_never_reextracts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read-only pass whose cache went stale must fail closed, not rewrite L1.

    This is the corruption-safety guarantee: under a shared lock a concurrent
    reader may be mid-read, so ``run_index`` must raise rather than
    ``shutil.rmtree`` the artifact dir out from under it.
    """
    monkeypatch.setattr(pipeline, "cache_key_matches", lambda *_a, **_k: False)
    rmtree_calls: list[object] = []
    monkeypatch.setattr(shutil, "rmtree", lambda *a, **_k: rmtree_calls.append(a))

    with pytest.raises(ReadOnlyReplayUnavailableError):
        run_index(
            identity=_identity(tmp_path),
            config=_config(),
            console=Console(json_mode=True),
            read_only=True,
        )
    assert rmtree_calls == [], "read-only pass re-extracted L1 — unsafe under a shared lock"


def test_read_only_with_force_is_a_programming_error(tmp_path: Path) -> None:
    """``read_only`` and ``force`` contradict (shared vs re-extract) → reject loudly."""
    with pytest.raises(ValueError, match="mutually exclusive"):
        run_index(
            identity=_identity(tmp_path),
            config=_config(),
            console=Console(json_mode=True),
            force=True,
            read_only=True,
        )


def test_read_only_serves_a_warm_cache_hit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When the cache IS warm, a read-only pass returns the cached index (no raise)."""
    monkeypatch.setattr(pipeline, "cache_key_matches", lambda *_a, **_k: True)
    fake_index = cast(
        "CodeIndex",
        SimpleNamespace(functions=(), classes=(), decorators=(), symbols=(), errors=()),
    )
    monkeypatch.setattr(pipeline, "load_index_from_artifacts", lambda *_a, **_k: fake_index)

    result = run_index(
        identity=_identity(tmp_path),
        config=_config(),
        console=Console(json_mode=True),
        read_only=True,
    )
    assert result is fake_index
