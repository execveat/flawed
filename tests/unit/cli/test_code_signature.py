"""Shared cache-identity signatures — the config→type-enrichment mapping (FLAW-393).

``config_type_enrichment_signature`` is the **single owner** of the
``config.type_enrichment.* -> type_enrichment_signature(...)`` mapping that three
cache-identity sites route through: the L1 scan pipeline
(:mod:`flawed._cli.pipeline`), the Python-API warm session
(:mod:`flawed._session`), and the L2 provider-engine cache
(:mod:`flawed._cli.provider_engine_cache`). Before FLAW-393 the then-5-field (now 8-field) mapping
was inlined in all three, so a new enrichment field affecting cache identity had
to be added in three places or one would silently serve a result computed under
stale type facts (the failure class FLAW-389 closed).

These tests pin that the helper reproduces the canonical mapping *exactly* and
threads every field it covers, so dropping or mis-forwarding a field here fails
loudly instead of resurfacing that silent-staleness gap.
"""

from __future__ import annotations

from flawed._cli._code_signature import config_type_enrichment_signature
from flawed._config.schema import ResolvedConfig, TypeEnrichmentConfig
from flawed._index._pipeline import type_enrichment_signature


def _canonical(config: ResolvedConfig) -> str:
    """The config→signature mapping written out by hand.

    This is the contract the helper must uphold: the exact call the three sites
    made before they were consolidated. If the helper ever diverges from this,
    the consolidation changed behaviour — which a DRY refactor must not.
    """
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


def test_helper_reproduces_canonical_mapping_on_defaults() -> None:
    config = ResolvedConfig()
    assert config_type_enrichment_signature(config) == _canonical(config)


def test_helper_reproduces_canonical_mapping_when_customized() -> None:
    config = ResolvedConfig(
        type_enrichment=TypeEnrichmentConfig(
            enable_mypy_batch=True,
            basedpyright_max_queries=3000,
            basedpyright_max_probe_files=42,
            basedpyright_max_source_files=99,
            basedpyright_max_workspace_bytes=1_234,
            basedpyright_timeout_seconds=181,
            mypy_batch_timeout_seconds=181,
            mypy_batch_max_files=4200,
        )
    )
    assert config_type_enrichment_signature(config) == _canonical(config)


def test_helper_threads_every_covered_field() -> None:
    """Changing any one covered field moves the signature.

    Guards against the consolidated helper ignoring ``config`` (returning a
    constant) or dropping a field. Each pair differs in exactly one field, both
    otherwise default, so an unchanged signature means that field was not
    threaded — the silent-staleness regression this ticket exists to prevent.
    """
    pairs: tuple[tuple[TypeEnrichmentConfig, TypeEnrichmentConfig], ...] = (
        (
            TypeEnrichmentConfig(enable_mypy_batch=False),
            TypeEnrichmentConfig(enable_mypy_batch=True),
        ),
        (
            TypeEnrichmentConfig(basedpyright_max_queries=1000),
            TypeEnrichmentConfig(basedpyright_max_queries=2001),
        ),
        (
            TypeEnrichmentConfig(basedpyright_max_probe_files=10),
            TypeEnrichmentConfig(basedpyright_max_probe_files=20),
        ),
        (
            TypeEnrichmentConfig(basedpyright_max_source_files=10),
            TypeEnrichmentConfig(basedpyright_max_source_files=20),
        ),
        (
            TypeEnrichmentConfig(basedpyright_max_workspace_bytes=1),
            TypeEnrichmentConfig(basedpyright_max_workspace_bytes=2),
        ),
        (
            TypeEnrichmentConfig(basedpyright_timeout_seconds=30),
            TypeEnrichmentConfig(basedpyright_timeout_seconds=31),
        ),
        (
            TypeEnrichmentConfig(
                enable_mypy_batch=True,
                mypy_batch_timeout_seconds=30,
            ),
            TypeEnrichmentConfig(
                enable_mypy_batch=True,
                mypy_batch_timeout_seconds=31,
            ),
        ),
        (
            TypeEnrichmentConfig(
                enable_mypy_batch=True,
                mypy_batch_max_files=3000,
            ),
            TypeEnrichmentConfig(
                enable_mypy_batch=True,
                mypy_batch_max_files=3001,
            ),
        ),
    )
    for lo, hi in pairs:
        sig_lo = config_type_enrichment_signature(ResolvedConfig(type_enrichment=lo))
        sig_hi = config_type_enrichment_signature(ResolvedConfig(type_enrichment=hi))
        assert sig_lo != sig_hi, f"signature did not change across differing field: {lo} vs {hi}"


def test_mypy_batch_caps_inert_when_batch_disabled() -> None:
    """Mypy batch caps are inert unless the batch oracle is enabled by design."""
    lo = ResolvedConfig(
        type_enrichment=TypeEnrichmentConfig(
            enable_mypy_batch=False,
            mypy_batch_timeout_seconds=1,
            mypy_batch_max_files=1,
        ),
    )
    hi = ResolvedConfig(
        type_enrichment=TypeEnrichmentConfig(
            enable_mypy_batch=False,
            mypy_batch_timeout_seconds=9,
            mypy_batch_max_files=9,
        ),
    )
    assert config_type_enrichment_signature(lo) == config_type_enrichment_signature(hi)
