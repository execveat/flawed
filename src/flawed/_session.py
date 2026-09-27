"""Cache-backed repo opening for the Python API (FLAW-378, FLAW-402).

``open_repo`` historically had only an in-process memo (FLAW-132): every fresh
Python process re-paid the full L1 extraction + L2 provider-engine build even
when a ``flawed scan`` of the identical tree had just persisted both tiers to
disk (measured 28.5s vs the CLI's 1.35s warm path on a 24k-LOC repo). This
module is the API-side consumer of the same on-disk cache universe the CLI
writes, so interactive surfaces (scripts, the REPL shell, notebooks) start from
a warm model in roughly CLI-warm time -- and, since FLAW-402, it is also a
*writer* of that universe, so the first open after a cache-key change pays the
cold build once and every later process hits.

Design decisions (FLAW-378; FLAW-402):

* **All-tiers-or-nothing.** The disk tiers are consumed only when the L1
  artifact cache key matches *exactly* (content hash + L1 schema version +
  record-schema fingerprint + type-enrichment signature, the gate
  ``run_index`` uses). Coupling L2 consumption to an L1 key hit means a warm
  view is bit-equivalent to what the CLI would have produced. (The L2 pickle's
  own key also covers the type-enrichment signature since FLAW-389; the
  coupling is kept as belt and braces, and because the CLI clears the per-repo
  directory on re-extraction.)
* **One L1 owner, the CLI's.** The L1 hit / incremental / full-rebuild +
  persist sequence is :func:`flawed._cli.pipeline.run_index`, called here with
  a quiet console -- the API does not carry a second copy of the
  rmtree -> extract -> write-cache-key discipline.
* **Shared-read / exclusive-write, the CLI's discipline (FLAW-356).** The open
  takes the per-repo :class:`~flawed._config.lock.RepoLock` for the whole disk
  phase (L1 read or rebuild, then L2 load/store; view assembly runs after
  release). The mode is predicted exactly like ``flawed scan`` does
  (:func:`~flawed._cli.pipeline.scan_requires_exclusive_lock`): **shared** for
  a clean L1 hit -- any number of readers proceed concurrently -- and
  **exclusive** when L1 must be (re)built, which ``rmtree``-clears and
  rewrites the directory. ``run_index`` re-checks the key under the lock and a
  shared holder that finds the cache gone stale re-takes the lock exclusively
  rather than ever mutating under a shared lock. This replaces the earlier
  unlocked read, which could race a re-extracting scan: artifact loading treats
  a missing ``*.jsonl`` as empty, so a read overlapping a rewrite could be
  served as a silently truncated index.
* **A held lock is waited on, boundedly; then build in memory and say so.**
  Unlike the CLI (which fails at once), the API waits up to
  ``lock_wait_seconds`` (default :data:`DEFAULT_LOCK_WAIT_SECONDS`) for a
  conflicting holder, logging that it is waiting. Waiting beats building in
  parallel: the usual holder is a scan building the very cache we need, so
  after it releases we take the warm path instead of repeating minutes of
  work. If the wait times out (a wedged holder), or the cache directory cannot
  be written, the open builds **in memory without persisting** and announces it
  with a :class:`CachePersistenceWarning` plus a ``WARNING`` log record; it
  never reads artifacts without holding the lock and never serves a partial
  index. In that mode no L1/L2 cache artifact is read or written. The budget is
  one deadline across the shared -> exclusive retry, and the wait is a poll, not a
  queue: a steady stream of shared holders can starve a waiting writer until the
  budget lapses (then the in-memory fallback applies).
* **L2 is keyed under the lock.** The L2 pickle's content hash is taken after
  the L1 stage, under the lock, and L2 participates only if the on-disk L1 key
  matches it (see :func:`_coherent_with_disk`), so a tree edited during a wait or
  build cannot pair a stale pickle with a newer index.
* **One memo, one engine-run owner.** The in-process memo dict and its key
  recipe are shared with :func:`flawed._semantic.repo_view_from_path_cached`
  (same semantics, ``clear_repo_view_cache`` clears both paths), and the
  provider engine only ever runs through
  :func:`flawed._cli.provider_engine_cache.load_or_run_provider_engine`, the
  single owner of the load -> compute(+selection) -> store sequence shared with
  the CLI. The L2 pickle is written atomically (tmp + rename), so it is safe
  under a shared lock.

Layering: this is infrastructure (like ``_cli``) -- it may import ``_config``,
``_index``, ``_semantic``, and ``_cli`` cache modules. It exists so that the
API facade (``flawed/__init__``) does not have to reach into the CLI pipeline,
and so ``_semantic`` stays free of disk/config knowledge.
"""

from __future__ import annotations

import logging
import time
import warnings
from dataclasses import dataclass
from typing import TYPE_CHECKING

from flawed._cli._code_signature import (
    L1_EXTRACTION_SIGNATURE_PATTERNS,
    code_signature,
    config_type_enrichment_signature,
)
from flawed._cli.provider_engine_cache import (
    ProviderEngineCache,
    load_or_run_provider_engine,
)
from flawed._config.loader import load_config
from flawed._config.lock import LockHeldError, RepoLock
from flawed._config.paths import (
    RepoIdentity,
    repo_cache_name,
    repo_content_hash,
    repo_data_dir,
    repo_lock_path,
)
from flawed._index._pipeline import _PIPELINE_VERSION, build_index, cache_key_matches
from flawed._semantic import (
    _REPO_VIEW_MEMO,
    WebApp,
    _provider_fingerprint,
    _source_fingerprint,
)
from flawed._semantic._budget import ConstructionBudget, construction_budget
from flawed._semantic._provider_engine import ProviderEngine

if TYPE_CHECKING:
    from pathlib import Path

    from flawed._cli.output import Console
    from flawed._config.schema import ResolvedConfig
    from flawed._index import CodeIndex
    from flawed._semantic import ConcreteRepoView

_log = logging.getLogger("flawed.session")

#: How long :func:`open_repo_view` waits for a conflicting holder of the per-repo
#: lock before building in memory without persisting. Sized to outlast a cold
#: ``flawed scan`` of a large repo (~5 min under load), the usual holder.
DEFAULT_LOCK_WAIT_SECONDS = 600.0

_LOCK_POLL_SECONDS = 0.1


class CachePersistenceWarning(UserWarning):
    """The open could not use or write the shared on-disk cache.

    Emitted when :func:`open_repo_view` falls back to an in-memory build that
    persists nothing (the per-repo lock stayed held past the wait budget, or the
    cache directory was not writable). The returned view is complete and correct
    -- it simply was not cached, so the next open pays the cold build again.
    """


@dataclass(frozen=True)
class _OpenedIndex:
    """An L1 index plus what the L2 tier needs to stay coherent with it."""

    index: CodeIndex
    content_hash: str
    artifact_dir: Path
    #: True when the on-disk L1 artifacts + key describe exactly ``index`` (a hit,
    #: or a build this call just persisted), so the L2 pickle may be consulted and
    #: written. False for an in-memory-only build: no disk tier is touched.
    persisted: bool


def _quiet_console() -> Console:
    """A console that prints nothing: ``run_index`` narrates through it."""
    from flawed._cli.output import Console

    return Console(quiet=True, show_progress=False)


def _cold_index(identity: RepoIdentity, config: ResolvedConfig) -> CodeIndex:
    """Build the L1 index in memory only, honouring the same config as the CLI.

    The fallback when the shared cache cannot be used (see module docstring):
    nothing is read from or written to the per-repo artifact directory.
    """
    te = config.type_enrichment
    mypy_batch_cache_dir = (
        config.state_dir / "mypy_batch" / repo_cache_name(identity)
        if te.enable_mypy_batch
        else None
    )
    return build_index(
        identity.path,
        enable_mypy_batch=te.enable_mypy_batch,
        basedpyright_max_queries=te.basedpyright_max_queries,
        basedpyright_max_probe_files=te.basedpyright_max_probe_files,
        basedpyright_max_source_files=te.basedpyright_max_source_files,
        basedpyright_max_workspace_bytes=te.basedpyright_max_workspace_bytes,
        basedpyright_timeout_seconds=te.basedpyright_timeout_seconds,
        mypy_batch_timeout_seconds=te.mypy_batch_timeout_seconds,
        mypy_batch_max_files=te.mypy_batch_max_files,
        mypy_batch_cache_dir=mypy_batch_cache_dir,
        extraction_code_signature=code_signature(L1_EXTRACTION_SIGNATURE_PATTERNS),
    )


def _in_memory(identity: RepoIdentity, config: ResolvedConfig, *, reason: str) -> _OpenedIndex:
    """Build without reading or writing any L1/L2 cache artifact, and say so loudly."""
    message = (
        f"flawed: opening {identity.canonical!r} WITHOUT the on-disk cache: {reason}. "
        "Building the model in memory; nothing is persisted, so the next open "
        "pays the full cold build again."
    )
    _log.warning(message)
    warnings.warn(message, CachePersistenceWarning, stacklevel=4)
    return _OpenedIndex(
        index=_cold_index(identity, config),
        content_hash="",
        artifact_dir=repo_data_dir(config.data_dir, identity),
        persisted=False,
    )


def _acquire_lock(
    identity: RepoIdentity, config: ResolvedConfig, *, exclusive: bool, wait_seconds: float
) -> RepoLock:
    """Take the per-repo lock in the given mode, waiting up to *wait_seconds*.

    Raises :class:`LockHeldError` if the lock is still held when the wait ends.
    """
    lock = RepoLock(config.state_dir, identity, exclusive=exclusive)
    try:
        lock.acquire()
    except LockHeldError:
        if wait_seconds <= 0:
            raise
        mode = "exclusive" if exclusive else "shared"
        _log.warning(
            "flawed: another process holds the cache lock for %r; waiting up to %.0fs "
            "for a %s lock (%s)",
            identity.canonical,
            wait_seconds,
            mode,
            repo_lock_path(config.state_dir, identity),
        )
        lock.acquire(timeout=wait_seconds, poll_interval=_LOCK_POLL_SECONDS)
    return lock


def _coherent_with_disk(
    identity: RepoIdentity, config: ResolvedConfig, index: CodeIndex
) -> _OpenedIndex:
    """Pair *index* with the hash the L2 pickle must be keyed on -- or disable L2.

    Called under the lock, after ``run_index``. The L2 key's content hash is taken
    *here*, and L2 participates only if the on-disk L1 key matches that same hash:
    then the L1 artifacts, the index in memory and the L2 pickle all describe one
    source state. A hash taken before the lock (or before a minutes-long wait or
    build) could differ from the one ``run_index`` keyed L1 on if the tree was
    edited meanwhile, and the incremental L1 path rewrites the key without clearing
    the directory, so a pickle from the older state could survive and be served
    against the newer index. If the tree moved, L2 is simply skipped for this open
    (the engine runs directly) and the next open sees a stale L1 key and rebuilds.
    """
    artifact_dir = repo_data_dir(config.data_dir, identity)
    content_hash = repo_content_hash(identity.path, config.cache_invalidation)
    coherent = cache_key_matches(
        artifact_dir,
        content_hash=content_hash,
        type_enrichment_signature=config_type_enrichment_signature(config),
    )
    if not coherent:
        _log.warning(
            "flawed: the source tree of %r changed while its cache was being opened; "
            "the L2 provider-engine cache is skipped for this open",
            identity.canonical,
        )
    return _OpenedIndex(
        index=index,
        content_hash=content_hash,
        artifact_dir=artifact_dir,
        persisted=coherent,
    )


def _open_index(
    identity: RepoIdentity, config: ResolvedConfig, *, wait_seconds: float
) -> tuple[_OpenedIndex, RepoLock | None]:
    """Return the L1 index and the lock that must stay held until L2 is done.

    The lock (``None`` on the in-memory fallback) is returned still held so the
    caller covers the L2 load/store with it; the caller releases it.
    """
    # Deferred: the CLI pipeline is heavy and only a cache-touching open needs it,
    # so ``import flawed`` stays light.
    from flawed._cli.pipeline import (
        ReadOnlyReplayUnavailableError,
        run_index,
        scan_requires_exclusive_lock,
    )

    # One wait budget across both lock attempts (the shared -> exclusive retry below
    # must not double it).
    deadline = time.monotonic() + wait_seconds
    exclusive = scan_requires_exclusive_lock(identity=identity, config=config, force_index=False)
    while True:
        try:
            lock = _acquire_lock(
                identity,
                config,
                exclusive=exclusive,
                wait_seconds=max(deadline - time.monotonic(), 0.0),
            )
        except LockHeldError:
            return (
                _in_memory(
                    identity,
                    config,
                    reason=(
                        f"the cache lock {repo_lock_path(config.state_dir, identity)} stayed "
                        f"held by another flawed process for {wait_seconds:.0f}s"
                    ),
                ),
                None,
            )
        try:
            index = run_index(
                identity=identity,
                config=config,
                console=_quiet_console(),
                read_only=not exclusive,
            )
        except ReadOnlyReplayUnavailableError:
            # Predicted warm, but the key went stale (or the artifacts are corrupt)
            # before we held the lock. Rebuilding mutates the directory, so retake the
            # lock exclusively -- never rebuild under a shared one.
            lock.release()
            exclusive = True
            continue
        except OSError as exc:
            # The persist step (rmtree/mkdir/write) failed, e.g. a read-only data dir.
            lock.release()
            return (
                _in_memory(
                    identity,
                    config,
                    reason=f"the cache directory is not writable ({exc})",
                ),
                None,
            )
        except BaseException:
            lock.release()
            raise
        return _coherent_with_disk(identity, config, index), lock


def open_repo_view(
    path: str | Path,
    *,
    config: ResolvedConfig | None = None,
    lock_wait_seconds: float = DEFAULT_LOCK_WAIT_SECONDS,
) -> ConcreteRepoView:
    """Open *path* as a :class:`RepoView`, consuming and populating on-disk caches.

    The API twin of the CLI's scan path. Order of consultation:

    1. the in-process memo (shared with ``repo_view_from_path_cached``);
    2. under the per-repo lock (shared for a warm hit, exclusive for a build):
       the L1 artifacts when the cache key matches the current source exactly,
       else an L1 build that is **persisted** for the next process, followed by
       the L2 provider-engine pickle (all-tiers-or-nothing);
    3. if the lock stays held past *lock_wait_seconds* or the cache directory is
       not writable: a full in-memory build that persists nothing, announced by a
       :class:`CachePersistenceWarning`.

    ``config`` is resolved from the normal file hierarchy when not injected
    (tests and the REPL shell inject an explicit one).
    """
    from pathlib import Path as _Path

    resolved = _Path(path)
    memo_key = (
        str(resolved.resolve()),
        _source_fingerprint(resolved),
        _PIPELINE_VERSION,
        _provider_fingerprint(),
    )
    memoed = _REPO_VIEW_MEMO.get(memo_key)
    if memoed is not None:
        return memoed

    cfg = config if config is not None else load_config(repo_path=resolved)
    identity = RepoIdentity.from_path(resolved)

    opened, lock = _open_index(identity, cfg, wait_seconds=lock_wait_seconds)
    try:
        # L2 participation is coupled to an L1 the disk tier describes exactly (a hit,
        # or a build we just persisted). An in-memory build runs the engine directly.
        cache = (
            ProviderEngineCache.create(
                cache_dir=opened.artifact_dir,
                config=cfg,
                content_hash=opened.content_hash,
                read_enabled=True,
                write_enabled=True,
            )
            if opened.persisted
            else None
        )
        with construction_budget(ConstructionBudget.resolved()):
            try:
                engine_result, _status = load_or_run_provider_engine(
                    ProviderEngine(), opened.index, config=cfg, cache=cache
                )
            finally:
                # The disk tiers are done; view assembly is pure in-memory work.
                if lock is not None:
                    lock.release()
            webapp = WebApp.from_index(opened.index, provider_engine_result=engine_result)
            view = webapp.repo_view()
    finally:
        if lock is not None:
            lock.release()  # idempotent: also covers a failure before the engine step

    # The open can span a lock wait and a cold build (minutes). Memoize only if the
    # tree is unchanged since the key was taken, else a view built from a newer
    # tree would sit under an older tree's fingerprint.
    if _source_fingerprint(resolved) == memo_key[1]:
        _REPO_VIEW_MEMO[memo_key] = view
    return view
