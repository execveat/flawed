"""``flawed explore`` — comb through a completed scan's findings.

The results analogue of ``open_repo`` + the ``inspect`` family: load a scan
document (``--json`` capture or SARIF) and either drop into a Python REPL with
the findings preloaded, or get a one-shot summary via ``--group-by`` /
``--rule`` / ``--diff``. Every flag-driven view is a one-liner over the
:class:`~flawed.findings.FindingCollection` verbs; the REPL is the primary
surface and the summaries are sugar over the same object.

Formatting lives in pure ``format_*`` functions (string in, string out) so the
behaviour is unit-testable without Click or a TTY.
"""

from __future__ import annotations

import code
from pathlib import Path
from typing import TYPE_CHECKING

from flawed.findings import FindingCollection, FindingRecord, load_findings
from flawed.severity import Severity

if TYPE_CHECKING:
    from collections.abc import Callable

_GROUP_KEYS: dict[str, Callable[[FindingRecord], object]] = {
    "rule": lambda r: r.rule_id,
    "severity": lambda r: r.severity.label,
    "file": lambda r: r.location.file if r.location is not None else "(no location)",
}


def _aligned_counts(pairs: list[tuple[str, int]]) -> list[str]:
    if not pairs:
        return ["  (none)"]
    width = max(len(label) for label, _ in pairs)
    return [f"  {label.ljust(width)}  {count}" for label, count in pairs]


def format_overview(findings: FindingCollection, *, top: int = 10) -> str:
    """Default view: total, severity breakdown, and the top rules by count."""
    lines = [f"{len(findings)} findings"]

    sev_counts = findings.count_by("severity")
    sev_pairs = [(sev.label, sev_counts[sev]) for sev in Severity.ordered() if sev_counts.get(sev)]
    lines.append("")
    lines.append("by severity:")
    lines.extend(_aligned_counts(sev_pairs))

    rule_counts = findings.count_by("rule_id").most_common(top)
    lines.append("")
    lines.append(f"by rule (top {top}):")
    lines.extend(_aligned_counts([(str(rule), count) for rule, count in rule_counts]))
    return "\n".join(lines) + "\n"


def format_group(findings: FindingCollection, key: str, *, top: int | None = None) -> str:
    """Counts grouped by ``rule`` | ``severity`` | ``file``, most frequent first."""
    keyfn = _GROUP_KEYS[key]
    counts = findings.count_by(keyfn).most_common(top)
    lines = [f"by {key} ({len(findings)} findings):"]
    lines.extend(_aligned_counts([(str(value), count) for value, count in counts]))
    return "\n".join(lines) + "\n"


def format_listing(
    findings: FindingCollection,
    *,
    top: int,
    source_root: Path | None = None,
    context: int = 0,
) -> str:
    """One concise line per finding, capped at *top* with an elision note.

    When *context* > 0, each finding is followed by *context* source lines on
    either side of its location, read from *source_root*. A finding whose file
    is not found under *source_root* falls back to an honest one-line note
    (never a silent omission).
    """
    items = list(findings)
    shown = items[:top]
    lines: list[str] = []
    for rec in shown:
        lines.append(repr(rec))
        if context > 0:
            snippet = rec.source(source_root, context=context) if source_root is not None else None
            if snippet is not None:
                lines.append(snippet)
            elif rec.location is not None:
                root = source_root if source_root is not None else Path()
                lines.append(f"    (source unavailable: {root / rec.location.file})")
    if len(items) > top:
        lines.append(f"… +{len(items) - top} more")
    if not lines:
        lines.append("(no findings)")
    return "\n".join(lines) + "\n"


def make_show(source_root: Path | None) -> Callable[..., None]:
    """Build the ``show(coll, *, context=2, top=20)`` helper both REPLs bind.

    ``flawed shell`` and ``explore``'s REPL share one triage verb: a
    source-context listing over any :class:`FindingCollection`, resolved against
    *source_root* and composing with the collection's own filters — e.g.
    ``show(findings.min_severity('high').in_dir('api/'))``. It *prints* (a REPL
    convenience) and reuses :func:`format_listing`, so the interactive rendering
    never drifts from the non-interactive ``--context`` path. A ``None``
    *source_root* renders honest "source unavailable" notes rather than crashing.
    """
    root = source_root if source_root is not None else Path()

    def show(coll: FindingCollection, *, context: int = 2, top: int = 20) -> None:
        print(format_listing(coll, top=top, source_root=root, context=context), end="")

    return show


def format_diff(findings: FindingCollection, baseline: FindingCollection, *, top: int) -> str:
    """Render a run-to-run diff: counts then the added/removed findings."""
    diff = findings.diff(baseline)
    lines = [diff.summary(), ""]
    for label, coll in (("added", diff.added), ("removed", diff.removed)):
        lines.append(f"{label} ({len(coll)}):")
        if coll:
            lines.append(format_listing(coll, top=top).rstrip("\n"))
        else:
            lines.append("  (none)")
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def explore_results(
    results: Path,
    *,
    group_by: str | None,
    rule: str | None,
    severity: str | None = None,
    min_severity: str | None = None,
    path: str | None = None,
    diff: Path | None,
    top: int,
    context: int = 0,
    source_root: Path | None = None,
    interactive: bool,
) -> str | None:
    """Drive one ``flawed explore`` invocation.

    Returns the text to print, or ``None`` after launching an interactive REPL.
    Filters (*rule*, *severity*, *min_severity*, *path*) compose and narrow the
    collection before grouping or listing; any filter — or a non-zero
    *context* — selects the per-finding listing over the default overview.
    """
    findings = load_findings(results)

    if diff is not None:
        return format_diff(findings, load_findings(diff), top=top)

    if rule is not None:
        findings = findings.by_rule(rule)
    if severity is not None:
        findings = findings.by_severity(severity)
    if min_severity is not None:
        findings = findings.min_severity(min_severity)
    if path is not None:
        findings = findings.in_dir(path)

    if group_by is not None:
        return format_group(findings, group_by, top=top)

    filtered = any(x is not None for x in (rule, severity, min_severity, path))
    if filtered or context > 0:
        return format_listing(findings, top=top, source_root=source_root, context=context)
    if interactive:
        _run_repl(findings, results, source_root=source_root)
        return None
    return format_overview(findings, top=top)


def _run_repl(
    findings: FindingCollection, results: Path, *, source_root: Path | None = None
) -> None:
    banner = (
        f"flawed explore — {len(findings)} findings from {results}\n"
        "  findings : FindingCollection (try .by_rule(...), .by_severity('high'),\n"
        "             .min_severity('high'), .in_dir('api/'), .with_gap(),\n"
        "             .group_by('rule_id'), .count_by('severity'))\n"
        "  show(c)  : source-context listing, e.g. show(findings.min_severity('high'))\n"
        "  a record : .detail() full dump ; .source(root, context=2) source lines\n"
        "  load_findings(path) -> FindingCollection ; Severity, Path in scope\n"
        "  e.g.  findings.min_severity('high')[0].source(Path('.'))\n"
    )
    code.interact(
        banner=banner,
        local={
            "findings": findings,
            "show": make_show(source_root),
            "load_findings": load_findings,
            "FindingCollection": FindingCollection,
            "FindingRecord": FindingRecord,
            "Severity": Severity,
            "Path": Path,
        },
        exitmsg="",
    )
