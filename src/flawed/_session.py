"""Warm-cache repo opening for the Python API (FLAW-378).

``open_repo`` historically had only an in-process memo (FLAW-132): every fresh
Python process re-paid the full L1 extraction + L2 provider-engine build even
when a ``flawed scan`` of the identical tree had just persisted both tiers to
disk (measured 28.5s vs the CLI's 1.35s warm path on a 24k-LOC repo). This
module is the API-side consumer of the same on-disk cache universe the CLI
writes, so interactive surfaces (scripts, the REPL shell, notebooks) start from
a warm model in roughly CLI-warm time.

Design decisions (FLAW-378):

* **All-tiers-or-nothing.** The disk tiers are consumed only when the L1
  artifact cache key matches *exactly* (content hash + type-enrichment
  signature + extraction signature, the same gate ``run_index`` uses). The L2
  pickle's key does NOT include the type-enrichment signature — its coherence
  with L1 is maintained by the CLI's discipline of clearing the per-repo
  directory on re-extraction — so consuming L2 against an index built under a
  *different* enrichment configuration could silently skew matches. Coupling
  L2 consumption to an L1 key hit removes that class entirely: a warm view is
  bit-equivalent to what the CLI would have produced.
* **Reads are unlocked; misses fall back to a full in-memory build.** Any
  read failure, key mismatch, or corruption downgrades to the cold path (which
  is exactly the pre-FLAW-378 behaviour) — never an error, never stale data.
  A concurrent scan re-extracting the directory mid-read surfaces as
  ``CorruptCacheError`` and downgrades the same way.
* **L1 is read-only from the API for now.** The cold path deliberately does
  NOT write L1 artifacts: the persist path involves clearing the per-repo
  directory, which is only safe under the exclusive ``RepoLock`` the CLI
  holds. Until FLAW-356 lands shared-read/exclusive-write locking, the API
  writes only the L2 pickle (atomic tmp+rename, keyed, last-writer-wins with
  identical content) — and only on a warm L1 hit, per the coherence rule
  above.
* **One memo, one engine-run owner.** The in-process memo dict and its key
  recipe are shared with :func:`flawed._semantic.repo_view_from_path_cached`
  (same semantics, ``clear_repo_view_cache`` clears both paths), and the
  provider engine only ever runs through
  :func:`flawed._cli.provider_engine_cache.load_or_run_provider_engine`, the
  single owner of the load → compute(+selection) → store sequence shared with
  the CLI.

Layering: this is infrastructure (like ``_cli``) — it may import ``_config``,
``_index``, ``_semantic``, and ``_cli`` cache modules. It exists so that the
API facade (``flawed/__init__``) does not have to reach into the CLI pipeline,
and so ``_semantic`` stays free of disk/config knowledge.
"""

from __future__ import annotations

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
from flawed._config.paths import RepoIdentity, repo_cache_name, repo_content_hash, repo_data_dir
from flawed._index._pipeline import (
    _PIPELINE_VERSION,
    CorruptCacheError,
    build_index,
    cache_key_matches,
    load_index_from_artifacts,
)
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

    from flawed._config.schema import ResolvedConfig
    from flawed._index import CodeIndex
    from flawed._semantic import ConcreteRepoView


def _warm_index(
    identity: RepoIdentity, config: ResolvedConfig
) -> tuple[CodeIndex | None, str, Path]:
    """Try to load the L1 index from the CLI's on-disk artifact cache.

    Returns ``(index_or_None, content_hash, artifact_dir)``. ``None`` means the
    key did not match or the artifacts were unreadable — the caller builds cold.
    The content hash is computed here once and reused for the L2 cache key so
    both tiers describe the same source state.
    """
    artifact_dir = repo_data_dir(config.data_dir, identity)
    content_hash = repo_content_hash(identity.path, config.cache_invalidation)
    te_sig = config_type_enrichment_signature(config)
    extraction_sig = code_signature(L1_EXTRACTION_SIGNATURE_PATTERNS)
    if not cache_key_matches(
        artifact_dir,
        content_hash=content_hash,
        type_enrichment_signature=te_sig,
        extraction_code_signature=extraction_sig,
    ):
        return None, content_hash, artifact_dir
    try:
        index = load_index_from_artifacts(identity.path, artifact_dir)
    except CorruptCacheError:
        # A concurrent re-extraction (or a genuinely damaged dir) — fail closed
        # into a fresh build rather than serving a partial index.
        return None, content_hash, artifact_dir
    return index, content_hash, artifact_dir


def _cold_index(identity: RepoIdentity, config: ResolvedConfig) -> CodeIndex:
    """Build the L1 index in memory, honouring the same config as the CLI.

    Deliberately does not persist artifacts (see module docstring): behaviour
    and cost match the pre-FLAW-378 API path exactly.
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


def open_repo_view(path: str | Path, *, config: ResolvedConfig | None = None) -> ConcreteRepoView:
    """Open *path* as a :class:`RepoView`, consuming on-disk caches when warm.

    The API twin of the CLI's warm scan path. Order of consultation:

    1. the in-process memo (shared with ``repo_view_from_path_cached``);
    2. the on-disk L1 artifacts + L2 provider-engine pickle, when the L1
       cache key matches the current source exactly (all-tiers-or-nothing);
    3. a full in-memory build (identical to the pre-FLAW-378 behaviour).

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

    index, content_hash, artifact_dir = _warm_index(identity, cfg)
    warm = index is not None
    if index is None:
        index = _cold_index(identity, cfg)

    # L2 cache participation is coupled to a warm L1 hit (coherence rule — see
    # module docstring). Cold builds run the engine directly, like before.
    cache = (
        ProviderEngineCache.create(
            cache_dir=artifact_dir,
            config=cfg,
            content_hash=content_hash,
            read_enabled=True,
            write_enabled=True,
        )
        if warm
        else None
    )
    with construction_budget(ConstructionBudget.resolved()):
        engine_result, _status = load_or_run_provider_engine(
            ProviderEngine(), index, config=cfg, cache=cache
        )
        webapp = WebApp.from_index(index, provider_engine_result=engine_result)
        view = webapp.repo_view()

    _REPO_VIEW_MEMO[memo_key] = view
    return view
