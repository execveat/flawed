"""Scaffolding for `flawed new-rule` -- write a ready-to-run rule template."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

_TEMPLATE = '''\
"""{rule_id} -- one-line description of what this rule flags.

Explain the pattern this rule detects and why it matters, then delete this
scaffolding note. Scaffolded by `flawed new-rule`; see docs/writing-rules.md.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flawed import detector
from flawed.severity import Severity

if TYPE_CHECKING:
    from collections.abc import Iterator

    from flawed.evidence import Finding
    from flawed.repo import RepoView

# HTTP methods that change server state -- a common starting point for security
# rules. Edit or delete for your own predicate.
_MUTATING_METHODS = {{"POST", "PUT", "PATCH", "DELETE"}}


@detector(
    "{rule_id}",
    severity=Severity.MEDIUM,
    description="TODO: one-line summary shown in `flawed rules`",
)
def detect(kb: RepoView) -> Iterator[Finding]:
    """Yield a Finding for each thing this rule flags.

    ``kb`` (RepoView) is the analyzed app. The most common entry points:

        kb.routes                    every reconstructed HTTP route
        route.methods                methods it accepts (method.value -> "GET")
        route.reachable.checks()     auth/permission guards on the handler
        route.reachable.effects()    state effects reachable from the handler
        kb.functions / kb.classes    every function / class
        kb.trace_flow(src, sink)     on-demand data-flow trace

    See docs/writing-rules.md for the full selector API. Replace the starter
    body below with your real condition.
    """
    # ---- STARTER EXAMPLE (edit me) --------------------------------------
    # Flags every route that accepts a state-mutating method, so a freshly
    # scaffolded rule produces visible output. Swap in your own predicate --
    # e.g. only flag mutating routes with no ``route.reachable.checks()``.
    for route in kb.routes:
        verbs = {{method.value for method in route.methods}}
        mutating = verbs & _MUTATING_METHODS
        if mutating:
            yield route.finding(
                f"{{route.endpoint}} accepts a state-mutating method "
                f"({{', '.join(sorted(mutating))}})"
            ).evidence(route.handler, "handler")
    # ---------------------------------------------------------------------


# Testing your rule (fire / no-fire)
# ----------------------------------
# The surest check is one repo that SHOULD trigger the rule and one that should
# NOT. Quick manual run against any target:
#
#     flawed scan path/to/app --rules-dir . --include {rule_id}
#
# Or explore interactively (loads the model once; re-run as you edit):
#
#     flawed shell path/to/app --rules-dir .
#     >>> run("{rule_id}")
'''


def rule_module_name(rule_id: str) -> str:
    """Filesystem-safe module stem for a rule id (``my-rule`` -> ``my_rule``)."""
    return rule_id.strip().replace("-", "_")


def render_rule_template(rule_id: str) -> str:
    """Return the source text of a starter rule for *rule_id*."""
    return _TEMPLATE.format(rule_id=rule_id)


def scaffold_rule(rule_id: str, target_dir: Path) -> Path:
    """Write a starter rule for *rule_id* into *target_dir*; return its path.

    Raises ``ValueError`` if *rule_id* does not yield a valid Python module
    name, and ``FileExistsError`` if the target file already exists (never
    overwrite user work).
    """
    stem = rule_module_name(rule_id)
    if not stem.isidentifier() or stem.startswith("_"):
        raise ValueError(
            f"{rule_id!r} is not a usable rule id: it must form a valid, "
            f"non-underscore module name (got {stem!r})"
        )
    target_dir.mkdir(parents=True, exist_ok=True)
    path = target_dir / f"{stem}.py"
    if path.exists():
        raise FileExistsError(path)
    path.write_text(render_rule_template(rule_id), encoding="utf-8")
    return path
