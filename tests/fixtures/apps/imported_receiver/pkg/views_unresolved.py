"""Route-shaped decorator on an untypeable receiver: honest gap, no route (FLAW-409).

``mystery`` comes from a module that does not exist in the repo, so neither
the enrichment oracle nor the LEGB walk (FLAW-411) nor the alias layer can
type it.  The decorator carries a string-literal rule, so it is route-shaped:
the engine must emit an AnalysisGap instead of dropping it silently.

The second decorator carries a dynamic (non-literal) rule expression and must
NOT count as a route-shaped site — FLAW-409 scopes the gap to literal rules.
"""

from external_router_lib import mystery  # unresolvable: module not in repo


@mystery.route("/ghost")
def ghost():
    return "never-modelled"


@mystery.route(compute_rule())  # noqa: F821 - deliberately dynamic
def dynamic_rule():
    return "not-a-literal-site"
