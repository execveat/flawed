"""``flawed routes`` — list the engine's expanded Layer 2 route model.

The route-model analogue of ``flawed explore`` (findings) and the ``inspect``
family (Layer 1 artifacts): dump every route the Semantic Layer resolved — URL
rule, HTTP methods, handler, owning route group, source location, and any
analysis gaps — as human text or ``--json``.

Two uses drive it. First, **recall measurement**: ``providers coverage`` reports
registration-*site* match counts, not the expanded URL-rule model, so true
corpus route recall (detected URLs / actual URLs) could not be read off the CLI
before this verb (FLAW-408). Second, **inspect-while-scan visibility**: seeing where
the model is honestly incomplete — a route carrying a ``namespace_prefix_pending``
gap, say — is the whole point, so a gap-bearing route is surfaced *with* its
gaps, never filtered out (charter priority #1: never silently drop a case).

Formatting lives in pure record / ``format_*`` functions (domain objects in,
string or plain-dict out) so the behaviour is unit-testable without Click, a
TTY, or a live scan.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from flawed.core import _short_loc

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from flawed.core import AnalysisGap
    from flawed.route import Route


@dataclass(frozen=True)
class RouteGapRecord:
    """A render-ready view of one analysis gap attached to a route."""

    kind: str
    message: str
    origin_phase: str | None
    origin_provider: str | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain dict for JSON output."""
        return {
            "kind": self.kind,
            "message": self.message,
            "origin_phase": self.origin_phase,
            "origin_provider": self.origin_provider,
        }


@dataclass(frozen=True)
class RouteRecord:
    """A flattened, render-ready view of one Layer 2 route.

    Decoupled from the live :class:`~flawed.route.Route` (which carries lazy
    scope navigation) so formatting and JSON emission are pure and testable.
    """

    methods: tuple[str, ...]
    url_rule: str
    endpoint: str
    handler: str
    group: str | None
    location: str
    gaps: tuple[RouteGapRecord, ...]

    @property
    def methods_label(self) -> str:
        """HTTP methods as a compact ``GET|POST`` string (``-`` when none)."""
        return "|".join(self.methods) if self.methods else "-"

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain dict with stable field names for JSON output."""
        return {
            "methods": list(self.methods),
            "url_rule": self.url_rule,
            "endpoint": self.endpoint,
            "handler": self.handler,
            "group": self.group,
            "location": self.location,
            "gaps": [gap.to_dict() for gap in self.gaps],
        }


_INLINE_GAP_LIMIT = 3
"""Per route, a gap kind with more entries than this collapses to one count line.

Chosen so a genuine lone gap (or a small cluster) always renders in full detail,
while per-variable type-imprecision walls (hundreds per route on real corpora)
compress to an honest one-liner: count + first example + the flag that reveals
the rest. Collapse is elision, never omission — totals and JSON stay complete.
"""


def _gap_record(gap: AnalysisGap) -> RouteGapRecord:
    return RouteGapRecord(
        kind=gap.kind.value,
        message=gap.message,
        origin_phase=gap.origin_phase,
        origin_provider=gap.origin_provider,
    )


def _route_record(route: Route) -> RouteRecord:
    handler = route.handler
    # fqn is the stable identity; fall back to the bare name if the L2 handler
    # is a lightweight reference without a resolved fqn.
    handler_label = handler.fqn or handler.name
    return RouteRecord(
        methods=tuple(sorted(method.name for method in route.methods)),
        url_rule=route.url_rule,
        endpoint=route.endpoint,
        handler=handler_label,
        group=route.group,
        location=_short_loc(route.location),
        gaps=tuple(_gap_record(gap) for gap in route.gaps),
    )


def build_route_records(routes: Iterable[Route]) -> tuple[RouteRecord, ...]:
    """Flatten Layer 2 routes into sorted, render-ready records.

    Sorted by ``(url_rule, methods)`` for a stable, diffable listing. Every
    route is included: a route carrying analysis gaps is surfaced *with* its
    gaps rather than dropped, so the listing is a faithful measure of what the
    model does and does not know (charter priority #1).
    """
    records = [_route_record(route) for route in routes]
    return tuple(sorted(records, key=lambda record: (record.url_rule, record.methods)))


def format_routes_text(records: Sequence[RouteRecord], *, all_gaps: bool = False) -> str:
    """Render records as an aligned human table, gaps surfaced inline.

    One route per line (``METHODS  URL  handler (loc)  [group]``); a route with
    analysis gaps is flagged and each gap listed on an indented continuation
    line, so an incomplete route is visibly distinct from a complete one.

    Per route, gaps group by kind; when a kind has more than
    :data:`_INLINE_GAP_LIMIT` entries it collapses to one count line with the
    first example and a ``(--all-gaps to list)`` reveal hint. Pass
    ``all_gaps=True`` to restore full inline rendering. JSON output always
    carries every gap unchanged.
    """
    if not records:
        return "0 routes\n"

    method_width = max(len(record.methods_label) for record in records)
    url_width = max(len(record.url_rule) for record in records)
    with_gaps = sum(1 for record in records if record.gaps)

    header = f"{len(records)} routes"
    if with_gaps:
        header += f" ({with_gaps} with analysis gaps)"
    lines = [header]

    gap_counts = Counter(gap.kind for record in records for gap in record.gaps)
    if gap_counts:
        census_parts = [
            f"{kind} x{count}"
            for kind, count in sorted(gap_counts.items(), key=lambda item: (-item[1], item[0]))
        ]
        lines.append(f"  gaps by kind: {' · '.join(census_parts)}")

    lines.append("")

    for record in records:
        group = f"  [{record.group}]" if record.group is not None else ""
        gap_flag = f"  [{len(record.gaps)} gap(s)]" if record.gaps else ""
        lines.append(
            f"  {record.methods_label.ljust(method_width)}  "
            f"{record.url_rule.ljust(url_width)}  "
            f"{record.handler} ({record.location}){group}{gap_flag}"
        )
        kind_order: list[str] = []
        gaps_by_kind: dict[str, list[RouteGapRecord]] = {}
        for gap in record.gaps:
            if gap.kind not in gaps_by_kind:
                kind_order.append(gap.kind)
                gaps_by_kind[gap.kind] = []
            gaps_by_kind[gap.kind].append(gap)

        for kind in kind_order:
            kind_gaps = gaps_by_kind[kind]
            if all_gaps or len(kind_gaps) <= _INLINE_GAP_LIMIT:
                lines.extend(f"      gap[{gap.kind}]: {gap.message}" for gap in kind_gaps)
            else:
                lines.append(
                    f"      gap[{kind}] x{len(kind_gaps)}: e.g. {kind_gaps[0].message}  "
                    "(--all-gaps to list)"
                )
    return "\n".join(lines) + "\n"


def routes_payload(records: Sequence[RouteRecord]) -> list[dict[str, Any]]:
    """Return the JSON-ready payload: a list of route objects."""
    return [record.to_dict() for record in records]


def format_routes_json(records: Sequence[RouteRecord]) -> str:
    """Render records as a stable, machine-consumable JSON array."""
    return json.dumps(routes_payload(records), indent=2)
