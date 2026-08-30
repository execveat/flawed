"""Unit tests for the ``flawed routes`` route-model listing (FLAW-408).

Drives the pure record / format functions in :mod:`flawed._cli.routes` over a
committed L1 artifact fixture (no ``build_index`` / ``open_repo``,
subprocess-free) plus a synthetic gap record that pins the fidelity contract:
a route carrying analysis gaps is surfaced *with* its gaps, never dropped.
"""

from __future__ import annotations

import json

import pytest

from flawed._cli.routes import (
    RouteGapRecord,
    RouteRecord,
    build_route_records,
    format_routes_json,
    format_routes_text,
    routes_payload,
)
from tests.helpers.artifact_fixtures import load_fixture


@pytest.fixture(scope="module")
def flask_basic_records() -> tuple[RouteRecord, ...]:
    """Render-ready records for the committed ``flask_basic`` route model."""
    repo = load_fixture("flask_basic")
    return build_route_records(repo.routes)


def test_build_route_records_lists_every_route_sorted(
    flask_basic_records: tuple[RouteRecord, ...],
) -> None:
    # flask_basic registers 4 routes; listed sorted by (url_rule, methods).
    keyed = [(record.url_rule, record.methods) for record in flask_basic_records]
    assert keyed == [
        ("/profile", ("GET",)),
        ("/users", ("GET",)),
        ("/users", ("POST",)),
        ("/users/<int:user_id>", ("PUT",)),
    ]
    # Handler + endpoint carried through from the L2 model.
    by_key = {(record.url_rule, record.methods): record for record in flask_basic_records}
    assert by_key[("/users", ("GET",))].handler.endswith("list_users")
    assert by_key[("/profile", ("GET",))].endpoint == "profile"


def test_text_output_lists_routes_and_surfaces_gaps(
    flask_basic_records: tuple[RouteRecord, ...],
) -> None:
    text = format_routes_text(flask_basic_records)
    assert text.startswith("4 routes")
    for url in ("/profile", "/users", "/users/<int:user_id>"):
        assert url in text
    for method in ("GET", "POST", "PUT"):
        assert method in text
    # flask_basic handlers carry inference_failure gaps -> surfaced, not dropped.
    assert "with analysis gaps" in text
    assert "gap[inference_failure]" in text


def test_json_output_is_stable_and_gap_aware(
    flask_basic_records: tuple[RouteRecord, ...],
) -> None:
    payload = json.loads(format_routes_json(flask_basic_records))
    assert isinstance(payload, list)
    assert len(payload) == 4
    # Stable field set on every record.
    assert all(
        set(obj) == {"methods", "url_rule", "endpoint", "handler", "group", "location", "gaps"}
        for obj in payload
    )
    put = next(obj for obj in payload if obj["url_rule"] == "/users/<int:user_id>")
    assert put["methods"] == ["PUT"]
    # Gap-carrying route surfaces structured gaps, never a silent drop.
    assert put["gaps"], "gap-carrying route must surface its gaps in JSON"
    assert put["gaps"][0]["kind"] == "inference_failure"
    # routes_payload is the same structure format_routes_json serializes.
    assert routes_payload(flask_basic_records) == payload


def test_gap_surfacing_contract_is_independent_of_fixture() -> None:
    # Pin the fidelity contract directly so it survives fixture drift: a
    # gap-bearing record surfaces its gap kind + message in text and as a
    # structured JSON entry, with the owning group.
    record = RouteRecord(
        methods=("GET",),
        url_rule="/widgets",
        endpoint="api.widgets",
        handler="app.api.widgets",
        group="api",
        location="app.py:5",
        gaps=(
            RouteGapRecord(
                kind="value_flow_incomplete",
                message="value flow could not be fully resolved",
                origin_phase="flow_propagation",
                origin_provider="flask_restx",
            ),
        ),
    )
    text = format_routes_text([record])
    assert "1 with analysis gaps" in text
    assert "[api]" in text
    assert "gap[value_flow_incomplete]" in text

    obj = json.loads(format_routes_json([record]))[0]
    assert obj["group"] == "api"
    assert obj["gaps"][0]["kind"] == "value_flow_incomplete"
    assert obj["gaps"][0]["origin_provider"] == "flask_restx"


def test_empty_route_model_renders_honestly() -> None:
    assert format_routes_text([]) == "0 routes\n"
    assert json.loads(format_routes_json([])) == []


def _gap(kind: str, message: str) -> RouteGapRecord:
    return RouteGapRecord(
        kind=kind,
        message=message,
        origin_phase=None,
        origin_provider=None,
    )


def _route(gaps: tuple[RouteGapRecord, ...]) -> RouteRecord:
    return RouteRecord(
        methods=("GET",),
        url_rule="/items",
        endpoint="items",
        handler="app.items",
        group=None,
        location="app.py:1",
        gaps=gaps,
    )


def test_high_volume_gap_kind_collapses_with_count_example_and_reveal() -> None:
    record = _route(
        (
            *(_gap("inference_failure", f"imprecise type for v{i}") for i in range(1, 6)),
            _gap("value_flow_incomplete", "value flow could not be fully resolved"),
        )
    )
    text = format_routes_text([record])

    assert "gap[inference_failure] x5: e.g. imprecise type for v1" in text
    assert "(--all-gaps to list)" in text
    assert "gap[value_flow_incomplete]: value flow could not be fully resolved" in text
    assert "imprecise type for v5" not in text
    assert "[6 gap(s)]" in text


def test_all_gaps_restores_full_inline_rendering() -> None:
    record = _route(
        tuple(_gap("inference_failure", f"imprecise type for v{i}") for i in range(1, 6))
    )
    text = format_routes_text([record], all_gaps=True)

    for i in range(1, 6):
        assert f"gap[inference_failure]: imprecise type for v{i}" in text
    assert "gap[inference_failure] x5:" not in text


def test_gap_kind_census_line_orders_by_count() -> None:
    record_a = _route(
        (
            _gap("inference_failure", "a"),
            _gap("inference_failure", "b"),
            _gap("inference_failure", "c"),
        )
    )
    record_b = _route((_gap("symbol_unresolved", "x"),))
    text = format_routes_text([record_a, record_b])

    census_line = next(line for line in text.splitlines() if line.startswith("  gaps by kind: "))
    inference_pos = census_line.index("inference_failure x3")
    symbol_pos = census_line.index("symbol_unresolved x1")
    assert inference_pos < symbol_pos

    assert format_routes_text([]) == "0 routes\n"
    assert "gaps by kind:" not in format_routes_text([_route(())])


def test_exactly_limit_gaps_render_inline() -> None:
    record = _route(
        (
            _gap("inference_failure", "one"),
            _gap("inference_failure", "two"),
            _gap("inference_failure", "three"),
        )
    )
    text = format_routes_text([record])

    assert "gap[inference_failure]: one" in text
    assert "gap[inference_failure]: two" in text
    assert "gap[inference_failure]: three" in text
    assert "x3:" not in text
