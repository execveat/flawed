"""Shared analysis-code signature for the disk caches (FLAW-189, FLAW-198).

Both disk caches that persist analysis output — the Layer-2 provider-engine
cache (:mod:`flawed._cli.provider_engine_cache`) and the per-detector results
cache (:mod:`flawed._cli.result_cache`) — must invalidate when the *analysis
source that determines their stored value* changes. ``_PIPELINE_VERSION`` only
tracks Layer 1 and is bumped by hand; ``flawed.__version__`` only moves on a
release. Neither catches a mid-development edit to ``_semantic`` matching, a
provider, or an L3 rule-API module — exactly the edits that change findings.

This module is the **single source of truth** for "hash this analysis source",
so the two caches cannot drift into two subtly-different notions of "did the
engine change". Each cache calls :func:`code_signature` with the set of source
roots whose contents affect *its* stored value:

* the provider-engine cache (an L2 artifact) hashes ``_index`` + ``_semantic`` +
  ``core`` — the layers whose types appear in its pickled graph;
* the results cache (final per-detector findings) hashes a broader set, adding
  the Layer 3 rule-API core and the shared ``_rules`` helpers, because a finding
  depends on all of those.
"""

from __future__ import annotations

import functools
import hashlib
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from flawed._config.schema import ResolvedConfig

#: Glob (relative to the ``flawed`` package root) over the Layer 1 extraction
#: source.  Its content hash (``extraction_code_signature``) was the L1 cache's
#: identity gate (FLAW-207); under FLAW-344 (scheme C) it is **demoted to recorded
#: provenance** — the gate is now ``L1_SCHEMA_VERSION`` + the record-schema
#: fingerprint, so a behaviour-preserving ``_index`` refactor no longer
#: invalidates the corpus.  The byte-hash is still computed and written for
#: auditing, and ``tools.check_l1_schema`` uses it at commit time to enforce that
#: any ``_index`` change is declared (preserving the anti-silent-FN guarantee).
#: Lives here (not in the CLI pipeline) so every surface that opens a repo —
#: CLI scan and the Python-API warm session (FLAW-378) — keys L1 artifacts
#: identically.
L1_EXTRACTION_SIGNATURE_PATTERNS: tuple[str, ...] = ("_index/**/*.py",)


def _package_root() -> Path:
    """Filesystem root of the installed ``flawed`` package."""
    import flawed

    return Path(flawed.__file__).resolve().parent


@functools.cache
def code_signature(patterns: tuple[str, ...]) -> str:
    """SHA-256 over the ``.py`` files matched by glob *patterns*.

    *patterns* are :class:`pathlib.Path` globs evaluated against the ``flawed``
    package root: ``"_semantic/**/*.py"`` (a tree, recursively — ``**`` matches
    zero or more intermediate directories, so files directly under the root dir
    are included too), ``"*.py"`` (top-level files only), ``"core.py"`` (one
    file). Each matched file contributes its package-relative POSIX path *and*
    its bytes to the digest, processed in sorted order so the result is
    deterministic and independent of filesystem iteration order.

    Memoized for the process: analysis source does not change mid-run, and both
    caches query the same constant pattern sets repeatedly.
    """
    root = _package_root()
    files: set[Path] = set()
    for pattern in patterns:
        files.update(p for p in root.glob(pattern) if p.is_file())
    hasher = hashlib.sha256()
    for path in sorted(files):
        hasher.update(path.relative_to(root).as_posix().encode())
        hasher.update(b"\0")
        hasher.update(path.read_bytes())
        hasher.update(b"\0")
    return hasher.hexdigest()


def config_type_enrichment_signature(config: ResolvedConfig) -> str:
    """Map a resolved config's type-enrichment settings to the canonical signature.

    Type enrichment (the basedpyright/mypy oracle versions + gating caps) determines
    which type facts Layer 1 attaches, and those facts flow downstream into the
    provider-engine match set and the final findings — so two scans of the same
    source under different type-enrichment config must not share a cache entry.

    This is the **single owner** of the ``config.type_enrichment.* ->
    type_enrichment_signature(...)`` mapping. Every cache-identity site routes
    through it — the L1 scan pipeline, the Python-API warm session, and the L2
    provider-engine cache — so adding an enrichment field that affects the
    signature is a one-line change *here*, not a three-place edit (FLAW-393).
    Delegates to the canonical
    :func:`flawed._index._pipeline.type_enrichment_signature` the L1 cache itself
    keys on, so all tiers agree on "did type enrichment change".

    Imported lazily to keep this module (loaded early in cache setup) free of a
    Layer 1 import at module scope.
    """
    from flawed._index._pipeline import type_enrichment_signature

    te = config.type_enrichment
    return type_enrichment_signature(
        enable_mypy_batch=te.enable_mypy_batch,
        basedpyright_max_queries=te.basedpyright_max_queries,
        basedpyright_max_probe_files=te.basedpyright_max_probe_files,
        basedpyright_max_source_files=te.basedpyright_max_source_files,
        basedpyright_max_workspace_bytes=te.basedpyright_max_workspace_bytes,
        basedpyright_timeout_seconds=te.basedpyright_timeout_seconds,
        mypy_batch_timeout_seconds=te.mypy_batch_timeout_seconds,
        mypy_batch_max_files=te.mypy_batch_max_files,
    )
