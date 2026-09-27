# Python API

flawed's analysis is a Python library, not just a CLI. The same objects a
detection rule receives are available interactively — open a repository, query
its model, and trace how values flow. This is the fastest way to understand a
codebase before writing a rule against it.

For authoring detection rules, see [Writing rules](writing-rules.md); for the
model those rules query, see [Analysis model](analysis-model.md). `flawed shell`
([cli.md](cli.md#interactive-shell)) wraps this same API in a ready-made REPL with
the model, rules, and findings pre-bound — this page is the library underneath it.

## Opening a repository

```python
from flawed import open_repo

kb = open_repo("path/to/app")
```

`open_repo(path)` runs the pipeline and returns a `RepoView` — the single entry
point for navigation. It consumes the on-disk cache tiers a prior `flawed scan`
(or `open_repo`) populated, so opening a repository that has already been scanned
is a warm load rather than a full rebuild; repeated calls in one process reuse an
in-process cache on top of that. Iterative exploration does not re-pay the build.
When the cache is stale or missing, `open_repo` builds the model once and
**persists** it (under the same per-repo lock `flawed scan` takes), so the next
process is warm. A warm read takes the lock *shared* (any number of readers proceed
together); a rebuild takes it *exclusive*, and while it does a concurrent
`flawed scan` of the same repo stops at once (exit code 3, "Another flawed process is
running"). If another process holds a conflicting lock the open waits (up to 10
minutes, logging that it is waiting); if the wait runs out or the cache directory
is not writable it builds in memory, persists nothing, and emits a
`CachePersistenceWarning` plus a log warning. The returned view is complete either
way — it just was not cached, so the next open pays the cold build again.

`CachePersistenceWarning` is a `UserWarning` exported from `flawed`, so it filters
like any other warning — for example, silence it in a batch job that knowingly opens
a locked or read-only cache:

```python
import warnings

from flawed import CachePersistenceWarning, open_repo

with warnings.catch_warnings():
    warnings.simplefilter("ignore", CachePersistenceWarning)
    kb = open_repo("path/to/app")
```

`open_repo(path, artifact_root=...)` loads committed Layer 1 artifacts instead and
bypasses the cache (and this warning) entirely.

If a substantial repository yields **zero routes**, `open_repo` emits a
`RoutelessRepoWarning` — usually the path points above the application package,
or no provider recognized the framework. The warning is deliberate: a missing
analysis is surfaced, never silently returned as an empty view.

## Navigating the model

`RepoView` exposes the top-level collections:

```python
kb.routes        # RouteCollection   — HTTP endpoints
kb.functions     # FunctionCollection
kb.classes       # ClassCollection
kb.gaps          # analysis gaps (where the engine lost confidence)
```

Collections behave like immutable sequences and compose with chainable filters:

```python
kb.routes[0]                                    # index → element
kb.routes[:5]                                   # slice → a new RouteCollection
kb.routes.where(lambda r: r.url_rule.startswith("/api"))  # arbitrary predicate
kb.functions.named("login")                     # by name
kb.functions.decorated_with("login_required")   # by decorator
kb.classes.subclasses_of("Resource")            # by base class
kb.routes.count_by(lambda r: r.group)           # Counter({'auth': 12, 'api': 40, None: 8})
kb.routes.group_by(lambda r: r.group)           # dict[str | None, RouteCollection]
kb.routes.tabulate("url_rule", "endpoint")      # aligned columns to stdout
```

Every object and collection has a concise `__repr__`, so echoing one in a REPL
shows a one-line summary (e.g. `RouteCollection(75) [Route(GET / → index, …), …]`)
rather than a wall of nested data. Use `.detail()` for the full dump. `.one()`
and `.first()` collapse a collection to a single element (`.one()` raises unless
exactly one matches).

## Querying a route

Each route exposes scopes — slices of the call graph reachable from its handler:

```python
route = kb.routes.with_path("/users/<id>").one()

route.body         # the handler function itself
route.reachable    # everything called transitively from the handler
route.full_stack   # reachable + framework lifecycle (before/after hooks, guards)
```

Route methods are typed atoms, not strings: `route.methods` is a
`frozenset[HttpMethod]`, so `"POST" in route.methods` is always `False`. Compare
against the enum, or filter with the `accepting` predicate factory:

```python
from flawed import HttpMethod
from flawed.route import POST, accepting

HttpMethod.POST in route.methods     # membership test with the enum
kb.routes.where(accepting(POST))     # filter routes by accepted method
```

On any scope you ask what happens inside it:

```python
from flawed.inputs import Query, Form, Json
from flawed.effects import Mutation, State, Response, Cache

scope = route.reachable

scope.reads(Form())                  # request inputs read (Form / Json / Query / …)
scope.effects(Mutation.write())      # state-changing operations
scope.checks(category="AUTHENTICATION")  # security checks (auth, CSRF, rate limit)
scope.calls(...)                     # call sites matching a function selector
scope.sinks(kind="SQL_INJECTION")    # taint sinks
scope.conditions()                   # branch guards along the scope
```

Questions about protections and the decisions that can switch them off —
`route.protected_by("CSRF")`, `condition.relaxes("CSRF")`, `effect.exempts` — are
covered in [Writing rules](writing-rules.md#decisions-exemptions-and-protections).

## Tracing value flow

Input reads and effects carry a `ValueHandle` you can follow through the call
graph — the basis of "does this input reach that operation":

```python
for read in route.reachable.reads(Query()):
    for effect in route.reachable.effects(State.write()):
        if read.value.flows_to(effect.target):
            print(read, "→", effect)
```

`ValueHandle` also offers `.flows_from(...)` and `.derived_from(...)` for the
reverse and for provenance across transforms. Pair flow with `scope.conditions()`
to see whether a guard sits between a source and a sink.

Those booleans collapse a `FlowTrace`. `read.value.trace_flow_to(target)` returns the
trace itself: its `gaps` say the engine could not analyse a path (so `False` is not a
proof), and `ruled_out_by` names the call sites whose literal flag arguments prove the
read cannot run — see [Writing rules](writing-rules.md#value-flow).

To read the underlying source for any route or function, call `.source()` — it is
a method, not an attribute (`route.source` yields a bound method, not text), and
takes the number of surrounding lines to include: `route.source(context=3)`.

## Exploring findings

The mirror image of model exploration: comb through the results of a scan that
already ran. `load_findings(path)` reads a `--json` (or SARIF) capture and returns
a `FindingCollection` — the same chainable substrate as the model collections,
plus finding-specific filters:

```python
from flawed import load_findings, Severity

findings = load_findings("scan.json")
findings.count_by("rule_id").most_common(5)        # which rules fired most
findings.min_severity("high").in_dir("auth/")       # high+ findings under auth/
findings.by_rule("value-flow")                       # one rule's findings
findings.with_gap()                                  # findings carrying an analysis gap
findings[0].detail()                                 # full evidence chain of one

# regression check: what did this branch add vs a baseline?
findings.diff(load_findings("baseline.json")).added
```

Filters include `by_rule`, `by_severity`, `min_severity`, `in_file`, `in_dir`,
`with_gap`, and `where`. `load_findings` fails closed: an unrecognized document,
or a finding missing `rule_id` / `severity` / `fingerprint`, raises `ValueError`
rather than yielding a silently-empty collection. The CLI equivalent is
[`flawed explore`](cli.md#reviewing-results).
