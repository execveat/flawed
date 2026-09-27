# Writing rules

A rule is a small Python function that walks the model `flawed` builds of a
codebase and yields findings. This guide is the rule author's reference: the
detector contract, the objects you navigate, and how to run your own rules.

You write rules against the top-level `flawed` package — the same surface the
bundled rules are built on. For the conceptual model underneath it (routes,
inputs, effects, call graph, value flow), see [analysis-model.md](analysis-model.md).

---

## The authoring loop

Rules are meant to be written *interactively*, not batch-compiled. `flawed shell
TARGET --rules-dir ./rules` opens the live model with your rules loaded, runs
them, and drops you at a prompt where the whole loop lives on one surface:
inspect a finding, read the source that matched (`show(...)`), ask why a route
did or did not resolve (`repo.routes` — and the analysis gaps a partial match
leaves behind), edit the rule file, and `%rerun` — only the detector whose file
changed re-runs. The model opens from the warm scan cache in about a second, so
the edit→rerun pivot is immediate and a single-rule change stays proportional to
that one rule.

Author against the shell; reach for `flawed scan --rules-dir` when you want a
full, scriptable one-shot run, and `flawed routes` to see the whole reconstructed
route model (with its gaps) at a glance. All three read the same model through
the same warm cache. See [cli.md](cli.md#authoring-rules-interactively).

---

## The smallest rule

A rule is a generator function decorated with `@detector`. It receives a
`RepoView` and yields `Finding` objects:

```python
from collections.abc import Iterator

from flawed import detector
from flawed.evidence import Finding
from flawed.repo import RepoView
from flawed.severity import Severity


@detector(
    "endpoints",
    severity=Severity.INFO,
    description="Inventory of the HTTP endpoints reconstructed from the codebase",
)
def detect(kb: RepoView) -> Iterator[Finding]:
    for route in kb.routes:
        methods = ", ".join(sorted(m.value for m in route.methods)) or "(unspecified)"
        yield route.finding(
            f"{route.endpoint}: {methods} {route.url_rule} -> {route.handler.fqn}"
        ).evidence(route.handler, "handler function")
```

This is the bundled `endpoints` rule (`src/flawed/_rules/endpoints.py`). The
five rules under `src/flawed/_rules/` are deliberately small — read them as
worked examples; they cover the main query surfaces.

### The decorator

```python
@detector(id, *, severity=Severity.INFO, description="...")
```

- **`id`** — a stable rule id. Ids are separator-insensitive for
  `--include`/`--exclude` (`my-rule` ≡ `my_rule`); by convention the `@detector`
  id uses hyphens and the filename uses underscores.
- **`severity`** — a `Severity` (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- **`description`** — one line shown by `flawed explain` and `flawed rules`.

A module is a rule **iff** it carries an `@detector`. Discovery is by decorator,
not filename, so rule modules and plain helpers coexist in one directory.

---

## The entry point: `RepoView`

`kb` is a `RepoView` — the single entry point for navigation. The collections it
exposes:

```python
kb.routes        # RouteCollection — every identified HTTP endpoint
kb.functions     # FunctionCollection — every function
kb.classes       # ClassCollection — every class
kb.type_disagreements   # expressions two type engines typed differently
kb.trace_flow(source_loc, sink_loc)   # on-demand data-flow trace
```

Collections are immutable and chainable — `.where(predicate)`, `.first()`,
`.one()`, and per-type filters like `kb.routes.accepting(POST)` or
`kb.functions.named("login")`. Filtering returns a new collection.

---

## Worked examples

Each bundled rule covers one query surface:

| Rule | Query surface |
|------|------------------|
| `endpoints` | route reconstruction: `kb.routes`, `route.endpoint/url_rule/methods/handler` |
| `request-inputs` | request-input modelling: `scope.reads()` and the typed `InputSource` of each read |
| `route-guards` | provider-modelled checks: `scope.checks()` over the full request stack |
| `value-flow` | cross-procedure value flow: `scope.effects()` + `scope.reads_flowing_to(target)` |
| `type-disagreements` | the type-disagreement signal: `kb.type_disagreements` |

For example, `value-flow` (`src/flawed/_rules/value_flow.py`) reports where a
request value reaches an operation:

```python
@detector("value-flow", severity=Severity.INFO, description="...")
def detect(kb: RepoView) -> Iterator[Finding]:
    for route in kb.routes:
        scope = route.reachable
        for effect in scope.effects():
            if effect.target is None:
                continue
            feeders = list(scope.reads_flowing_to(effect.target))
            if not feeders:
                continue
            read = feeders[0]
            op = effect.category.name.lower()
            yield (
                route.finding(f"{route.endpoint}: a request value reaches a {op} operation")
                .evidence(read, f"request input: {read.expression}")
                .evidence(effect, f"{op}: {effect.expression}")
            )
```

---

## Detector forms

Most rules iterate routes, but the model supports three shapes:

**Per-route** — the common case (above): iterate `kb.routes`, query each route's
scope.

**Repo-wide** — audit cross-route or whole-repo structure:

```python
@detector("writes-without-a-guard")
def detect(kb: RepoView) -> Iterator[Finding]:
    from flawed.route import POST, accepting
    for route in kb.routes.where(accepting(POST)):
        if route.reachable.effects() and not route.full_stack.checks():
            yield route.finding("POST route writes state with no modelled guard")
```

**Cross-layer** — examine the full request stack including lifecycle hooks and
middleware via `route.full_stack` (see scopes below).

---

## Scopes: choosing how far analysis reaches

Every question about *what happens in code* — reads, effects, conditions, calls
— goes through a `CodeScope`. The scope you pick decides how far the analysis
travels:

| Scope | Includes |
|-------|----------|
| `route.body` / `fn.body` | the direct function body only |
| `route.reachable` / `fn.reachable` | body + all transitively called functions |
| `route.full_stack` | reachable + lifecycle hooks and middleware |
| `cond.true_branch` / `cond.false_branch` | code reachable in one branch of a condition |

Body scope is intra-function; `reachable`/`full_stack` are interprocedural
(call-graph-gated, cross-file).

### Scope query methods

| Method | Returns |
|--------|---------|
| `reads(source=...)` | request `InputRead`s, optionally filtered by source |
| `effects(selector=...)` | `Effect`s matching a selector |
| `checks(category=None)` | provider-declared security checks |
| `conditions()` / `conditions_using(value)` | branch tests (`if`/`while`/ternary) |
| `predicates()` | predicate expressions produced as *values*, not branch tests |
| `calls(selector)` | call sites matching a selector |
| `decorators()` | decorators on functions in scope |
| `exception_guards()` | `try/except` guard patterns |
| `cfg` | a `ControlFlowView` for ordering/dominance queries |

`scope.cfg` answers ordering questions: `cfg.dominates(a, b)` (every path to `b`
passes through `a`) and `cfg.precedes(a, b)` (`a` runs before `b` on all paths).
When the CFG is unavailable both return `False` conservatively and record an
`AnalysisGap`.

---

## Selectors

Reads, effects, and checks are selected with composable, typed selectors.

### Input sources

`scope.reads(source)` filters by where the value came from:

| Source | Constructor |
|--------|-------------|
| Query string | `Query(key="user_id")` |
| Form body | `Form(key="amount")` |
| JSON body | `Json(path="$.id")` |
| Header | `Header(name="X-Api-Key")` |
| Cookie | `Cookie(name="session")` |
| Path parameter | `PathParam(name="id")` |
| File upload | `FileUpload(field="avatar")` |
| Raw body | `RawBody()` |
| Any container with a key | `AnyContainer(key="id")` |
| Union of sources | `AnyOf(sources=(Form(), Json()))` |

A source with no field (e.g. `Query()`) matches any read from that container.
Server-side session access is modelled as a **state effect**
(`STATE_READ`/`STATE_WRITE`, scope `SESSION`), not an input source — session
data is not directly attacker-controlled.

### Effects

`scope.effects(selector)` selects modelled side effects. The taxonomy
(`EffectCategory`) covers `DB_WRITE`, `DB_DELETE`, `DB_READ`, `FILE_WRITE`,
`FILE_READ`, `STATE_WRITE`, `STATE_READ`, `CONFIG_WRITE`, `OUTBOUND_REQUEST`,
`NOTIFICATION`. Query with the sugar namespaces from `flawed.effects`:

```python
from flawed.effects import Db, Data, Mutation, State, Config, Outbound

Db.write()                         # DB_WRITE
Data.write()                       # DB_WRITE | FILE_WRITE
Mutation.any()                     # all state-changing operations
State.write(scope=SESSION)         # session-scoped writes only
State.write(key="user_id")         # writes to a specific state key
route.reachable.effects(Data.write() | State.write())   # compose with |
```

State effects carry a `StateScope` (`REQUEST`, `SESSION`, `SERVER`) describing
persistence lifetime, and a `key` when determinable. Each `Effect` exposes
`.target` (what is written to) and `.value` (what is written) as value handles.

### Checks

`scope.checks(category=None)` returns provider-declared security checks
(authentication, authorization, CSRF, schema validation, rate limiting, …),
labelled by the active provider. Separately, `flawed.checks` offers name/FQN
selectors for raw call sites:

```python
from flawed.checks import Crypto, Token, Schema, Permission

Crypto.compare()    # hmac.compare_digest, check_password_hash, …
Token.verify()      # jwt.decode, itsdangerous loads, …
Schema.validate()   # pydantic, marshmallow, wtforms, …
validators = route.reachable.calls(Crypto.compare() | Token.verify())
```

---

## Value flow

A `ValueHandle` tracks how a value propagates. It is available on
`InputRead.value`, `Effect.target`, `Effect.value`, `CallSite.return_value`,
`Argument.value`, and `Condition.left`/`.right`.

```python
read.value.flows_to(effect.target)        # does this read reach the effect?
effect.target.derived_from(PathParam())    # was the target derived from a path param?
scope.reads_flowing_to(effect.target)      # which reads in scope reach the target
```

All flow queries are **conservative**: `flows_to` / `derived_from` return `True`
only when the flow is *proven*, and `False` when it cannot be proven (not "when
it provably does not exist"). They never return `True` incorrectly. Unknown flow
is treated as unproven, never as safe — consistent with the engine's no-fail-open
stance. See [analysis-model.md](analysis-model.md) for how flow is computed and
why reach depends on the scope you query from.

### A `False` that is a proof: dead code under literal flags

Flow is context-insensitive: a helper's value edges are shared by every caller.
That would over-attribute provenance when one caller configures the helper with a
literal flag that switches part of it off:

```python
def extract_token(headers_only=False):
    token = request.headers.get("X-Api-Token")
    if token:
        return token
    if headers_only:
        return None
    return request.args.get("token")      # cannot run when headers_only=True


@app.post("/hook")
def hook():
    token = extract_token(headers_only=True)   # never reads ?token=
    if token:
        ...
```

Layer 2 prunes the callee lines a call provably cannot execute under its literal
arguments, so for `/hook` `read.value.flows_to(...)` and
`...derived_from(Query())` return `False` for the `?token=` read. That `False` is
not "could not analyse": the engine decided the line cannot run for this call. To
tell the two apart, ask for the trace:

```python
route = kb.routes.with_path("/hook").one()
read = route.reachable.reads(Query(key="token")).first()   # the dead `?token=` read
decision = route.body.conditions()[0]                      # the `if token:` test

trace = read.value.trace_flow_to(decision.left)
trace.reachable      # False
trace.ruled_out_by   # (Location(...),) -- the call to extract_token(headers_only=True)
trace.gaps           # read these alongside: an unresolved call can still reach the line
```

`ruled_out_by` is non-empty only when *every resolved* call on the way into the
read's function passes a flag under which the read cannot run. A call the engine
could not resolve, or a dynamic dispatch, may still reach it; that surfaces in
`gaps`, which a rule must read alongside — a pruned trace with an empty `gaps` is a
clean negative, one with gaps is a lead. (Today the `/hook` trace above carries two
`VALUE_FLOW_INCOMPLETE` gaps naming the decorated handler, so it is a lead, not a
clean negative.) The pruning is deliberately narrow (a bare-parameter or
`not param` test, a parameter the callee never rebinds, a callee without
`try`/`with`, no unknown decorator in between); anything else is left unpruned.
`ruled_out_by` is populated on traces from `trace_flow_to`; the traces
`trace_derived_from` returns do not carry it today.

---

## Decisions, exemptions and protections

Some of the most useful questions about a route are not "is there a check?" but
"can a request skip it?" — a CSRF guard registered for the whole app that a
`before_request` hook switches off for API-token clients, a view carved out of a
rate limit. Four pieces of the model describe that:

- a **protection** is a provider-declared check (`Check`, see
  [checks](#checks)), identified by a category string such as `"CSRF"`;
- an **exemption** is an `Effect` whose `exempts` names the category it switches off;
- a **decision** is a `Condition` whose outcome chooses between running with and
  without a protection;
- `FlowTrace.ruled_out_by` tells a pruned flow from a missing one (see above).

> **Provisional.** `Route.protected_by`, `Condition.relaxes` and
> `Condition.continues_after` are new and their behaviour may still change — treat
> what they return as evidence to cite in a finding, not a verdict, and read the
> [known limits](#known-limits-of-protected_by-and-relaxes) before building a rule
> on them. `Effect.exempts` and `FlowTrace.ruled_out_by` are plain data.

### Check categories

A category is a free-form string a provider attaches to a check;
`scope.checks(category)`, `Route.protected_by(category)` and `Condition.relaxes(category)`
all match on it. A compound category lists several families joined by `|` and matches
a query for any one of them: Flask-WTF's `form.validate_on_submit()` is declared
`"CSRF|FORM_VALIDATION"`, so `checks("CSRF")` and `checks("FORM_VALIDATION")` both find it.
The categories the bundled providers declare today (`flawed providers show <id>` lists
the patterns behind each):

| Family | Categories |
|--------|------------|
| Identity and access | `AUTHENTICATION`, `AUTHENTICATION_FRESH`, `AUTHORIZATION`, `REAUTHENTICATION`, `EMAIL_VERIFICATION`, `SOCIAL_AUTH`, `TWO_FACTOR_SETUP`, `TWO_FACTOR_VERIFY` |
| Request protections | `CSRF`, `CSRF\|FORM_VALIDATION`, `RATE_LIMITING`, `CORS`, `SECURITY_HEADERS`, `METHOD_RESTRICTION`, `CAPTCHA`, `SESSION_FIXATION_PREVENTION`, `RESPONSE_CACHING` |
| Input validation | `SCHEMA_VALIDATION`, `FIELD_VALIDATION`, `FORMAT_VALIDATION`, `FORM_VALIDATION`, `FILE_VALIDATION` |
| Tokens, passwords, crypto | `TOKEN_SIGN`, `TOKEN_VERIFY`, `TOKEN_VERIFY_UNSAFE`, `PASSWORD_HASH`, `PASSWORD_VERIFY`, `HMAC_VERIFY`, `HMAC_FINALIZE`, `CONSTANT_TIME_COMPARE`, `ASYMMETRIC_SIGN`, `ASYMMETRIC_VERIFY`, `ENCRYPTION`, `DECRYPTION`, `HASH_DIGEST`, `KEY_DERIVATION`, `KEY_DERIVATION_VERIFY`, `KEY_GENERATION`, `KEY_LOADING` |
| Sanitisers | `XSS_SANITIZATION`, `XXE_PROTECTION` |

Only providers that declare `exempts` give a category an exemption side; today that is
Flask-WTF's `csrf.exempt(...)` (`"CSRF"`). No other provider declares one, so
`relaxes("RATE_LIMITING")` (say) has no exemption to find; it can still report a
skipped *check*.

### `Effect.exempts`

`Effect.exempts` is the category an effect switches off, or `None`. Flask-WTF
declares `csrf.exempt(view)`, `csrf.exempt(blueprint)` and `@csrf.exempt` as
`CONFIG_WRITE` effects with `exempts="CSRF"`, so an exemption is found like any
other effect:

```python
exemptions = [e for e in route.full_stack.effects() if e.exempts == "CSRF"]
```

An exemption made at import time and one made inside a `before_request` hook are
the same kind of effect; what differs is *when* it runs, and that is what
`protected_by` and `relaxes` separate.

### `Route.protected_by(category)`

`route.protected_by("CSRF")` returns the provider-registered `Check` that covers the
route, or `None`. It answers "is this route covered by a protection installed for
the whole app or group?" — Flask-WTF's `CSRFProtect(app)` (or `.init_app(app)`),
which validates every state-changing request. It returns `None` when nothing of
that category is registered for the route, or when the route is exempted **at
registration**: `csrf.exempt(view)` / `csrf.exempt(blueprint)` at import time, or
`@csrf.exempt` on the view. An exemption made *during a request* does not count here
— that is a decision, and it is `relaxes`'s job.

### `Condition.continues_after(branch)`

`decision.continues_after(True)` asks whether the request goes on to run more code
after the true arm (`False` for the false arm). It is `False` only when the engine
proves the arm ends the request: every exit returns from the route handler (its
response), or returns a non-`None` value from a hook the framework treats that way
(Flask `before_request`: "if any of these functions returns a value other than
`None`, ... further request handling is stopped"), or raises — and the arm itself
changes no persistent state. A hook arm that returns `None` (or a bare `return`),
an arm that falls through, or a return from a helper (whose caller continues) all
continue. When the engine cannot tell it answers `True`, so a rule never mistakes
an unknown for a dead end. An `abort(...)` call is not recognised as an exit.

```python
@app.before_request
def gate():
    if not request.headers.get("X-Api-Token"):
        return redirect("/login")      # continues_after(True)  -> False: ends the request
    if request.args.get("debug"):
        return                         # continues_after(True)  -> True: None lets the handler run
```

### `Condition.relaxes(category)`

`decision.relaxes("CSRF")` returns the **witness** that this decision runs some
requests without the protection, or `None`. Two witnesses count, both read from the
decision's branch arms:

- an arm performs an **exemption** of the category — an `Effect` whose `exempts`
  is that category — which the other arm does not (the same exemption in both arms,
  or one made before the branch, is not this decision's);
- one arm runs a **check** of the category that the other does not, and the request
  goes on past the arm that skips it (`continues_after`) — a hook's
  `if api_client(): return` followed by `csrf.protect()`. A view arm that returns its
  response before `form.validate_on_submit()` skips the check but ends the request,
  so it relaxes nothing.

The return value is the exemption `Effect` or the skipped `Check`, so a rule can cite
it as evidence. Query decisions from `route.full_stack.conditions()` so a lifecycle
hook's branches are included.

### Worked example: a conditional CSRF exemption

Given a Flask app with a global `CSRFProtect` and a hook that exempts API-token
clients:

```python
# app.py
from flask import Flask, jsonify, request
from flask_wtf import CSRFProtect

app = Flask(__name__)
csrf = CSRFProtect(app)


def is_api_client():
    return request.headers.get("X-Api-Token") is not None


@app.before_request
def api_clients_skip_csrf():
    if is_api_client():
        # token clients authenticate another way, so skip the CSRF check
        csrf.exempt(app.view_functions[request.endpoint])


@app.post("/transfer")
def transfer():
    return jsonify(ok=True)


@app.post("/webhook")
@csrf.exempt
def webhook():
    return jsonify(ok=True)
```

this rule reports routes that are CSRF-protected but whose protection a request-time
decision switches off:

```python
# rules/csrf_conditional_exemption.py
from collections.abc import Iterator

from flawed import detector
from flawed.evidence import Finding
from flawed.repo import RepoView
from flawed.severity import Severity


@detector(
    "csrf-conditional-exemption",
    severity=Severity.LOW,
    description="A request-time decision switches CSRF protection off for some requests",
)
def detect(kb: RepoView) -> Iterator[Finding]:
    for route in kb.routes:
        protection = route.protected_by("CSRF")
        if protection is None:
            continue  # never protected, or exempted at registration: nothing to relax
        for decision in route.full_stack.conditions():
            witness = decision.relaxes("CSRF")
            if witness is not None:
                yield (
                    route.finding(f"{route.endpoint}: CSRF is relaxed for some requests")
                    .evidence(protection, "the registered CSRF protection")
                    .evidence(decision, "the decision")
                    .evidence(witness, "what it switches off")
                )
```

```text
$ flawed scan app_dir --rules-dir "$PWD/rules" -v
  ○ LOW      csrf-conditional-exemption  :19
      transfer: CSRF is relaxed for some requests
        ↳ app.py:5 the registered CSRF protection
        ↳ app.py:14 the decision
        ↳ app.py:16 what it switches off
```

`/webhook` is not reported: its `@csrf.exempt` happens at registration, so
`protected_by("CSRF")` is already `None` and there is nothing left for the hook to relax.
`route.finding(...)` attaches the route's analysis gaps to the finding
automatically (`Finding.gaps`); when a rule reports on the strength of a negative
(`protected_by(...) is None`), also check `route.gaps` and say so rather than treating
an unanalysed route as unprotected.

### Known limits of `protected_by` and `relaxes`

These APIs report what the engine can *see*. Today they mostly err toward
over-reporting protection:

- **Exemptions applied indirectly.** `protected_by` sees `csrf.exempt(view)`,
  `csrf.exempt(blueprint)` and `@csrf.exempt` written directly. It does not see an
  exemption applied through a loop (`for bp in (a, b): csrf.exempt(bp)`) or a dynamic
  lookup, so those routes still report as protected.
- **Other libraries' exemptions.** Only Flask-WTF declares `exempts` today.
  Flask-Limiter's `@limiter.exempt`, and exemption idioms in other frameworks, are
  not modelled: after `limiter.init_app(app)`, a view marked `@limiter.exempt` still
  reports `protected_by("RATE_LIMITING")`.
- **Configuration switches.** `WTF_CSRF_ENABLED = False` (or any config that turns a
  registered protection off) is not read; the registration still counts.
- **Conditional registration.** `if not app.debug: CSRFProtect(app)` registers the
  protection as if unconditional.
- **HTTP methods.** `protected_by` does not consider the route's methods:
  `CSRFProtect` only validates `POST`/`PUT`/`PATCH`/`DELETE`, yet a `GET`-only route
  still reports as protected. Filter on `route.methods` yourself.
- **Registered checks only.** `protected_by` reports provider *registrations*
  (`CSRFProtect(app)`, `limiter.init_app(app)`), and only the registration forms a
  provider declares: Flask-Limiter's `Limiter(..., app=app)` constructor form is not
  one, so that route reports `None` (the one case here that under-reports). A check
  the handler runs itself is not a registration either; find those with
  `scope.checks(category)`.
- **Import path.** Providers match a library symbol by the import path they declare.
  An explicit `csrf.protect()` is recognised as a check when `CSRFProtect` comes from
  `flask_wtf.csrf`; with `from flask_wtf import CSRFProtect` it is not recognised
  today, so a hook's `csrf.protect()` is invisible to `scope.checks` and `relaxes`.

Not every one of these surfaces as an `AnalysisGap`, so a rule built on
`protected_by`/`relaxes` should treat a `Check` as "covered as far as the model can
see", consult `route.gaps` and `Finding.gaps`, and keep the witness in the finding so a
reviewer can confirm it.
`continues_after` errs the other way — it answers `True` whenever it cannot prove the
request ends.

---

## Building findings

Per-route rules start a finding from the route and attach evidence:

```python
route.finding("summary text").evidence(obj, "why this object matters")
```

`.evidence(...)` accepts any located domain object (a read, effect, check,
handler, condition, …) and a label; chain it to build an evidence trail. For
findings not anchored to a route, construct a `Finding` directly:

```python
from flawed.evidence import Finding

Finding(
    route_endpoint=label,          # or a containing-scope label
    summary="...",
    location=obj.location,
).evidence(obj, "...")
```

`type-disagreements` (`src/flawed/_rules/type_disagreements.py`) is the worked
example of a non-route finding.

---

## Domain object reference

Compact field/method summary of the objects rules navigate most. Full detail
lives in the type contracts under `src/flawed/`.

**`Route`** — `endpoint`, `url_rule`, `methods`, `handler` (a `Function`),
`group`, `location`; `.body` / `.reachable` / `.full_stack` (scopes),
`.branch(method)`, `.finding(summary)`, `.source(context=3)`,
`.protected_by(category)` (provisional — [decisions and protections](#decisions-exemptions-and-protections)).

**`Function`** — `fqn`, `name`, `params`, `kind`, `parent_class`,
`parent_function`, `location`, `overloads`; `.body` / `.reachable`,
`.called_by` / `.calls`, `.decorators`, `.parameter_named(name)`.

**`InputRead`** — `source` (typed `InputSource`), `access_pattern`,
`cardinality`, `value_type`, `expression`, `function`, `location`, `.value`.

**`Effect`** — `category`, `function`, `location`, `expression`, `scope`, `key`,
`exempts` (the check category it switches off, or `None`); `.target`, `.value`.

**`Condition`** — `expression`, `kind`, `operator`, `.true_branch` /
`.false_branch`, `.left` / `.right`, `.guard` (L2's guard classification, or
`None`), `.relaxes(category)` and `.continues_after(branch)` (both provisional). A
`Predicate` is its value-producing sibling (no branches).

**`CallSite`** — `target` (a `Function` or `None`), `function`,
`target_expression`, `arguments`, `location`, `.return_value`.

---

## Running your own rules

The bundled rules are a small starting set. Point the scanner at your own directory:

```bash
flawed scan TARGET --rules-dir /abs/path/to/myrules   # replaces the built-ins
```

`flawed scan` is the full one-shot run; for the interactive author→run→inspect→
`%rerun` loop over the same `--rules-dir`, use `flawed shell TARGET --rules-dir …`
([the authoring loop](#the-authoring-loop)). Both load rules the same way, and
the discovery model is deliberately simple:

- A module is a rule **iff** it carries an `@detector` — helper modules with no
  detector are never mistaken for rules.
- The rules directory is on `sys.path`, so rules import siblings and shared
  packages with ordinary imports (no `sys.path` shim).
- If the rules directory is a **package** (it has an `__init__.py`), its files
  load as submodules of that package, so relative imports work between rule
  files: `from .helpers import x`, `from .sub.mod import y`, `from ..base import z`.
  A directory of loose `.py` files (no `__init__.py`) loads each file standalone,
  as before — siblings there are plain absolute imports. A file whose path is not
  a valid dotted name (`my-rule.py`) loads standalone even inside a package.
- In `flawed shell`, `%rerun` after editing a file also reloads and re-runs the
  rule files that import it (transitively, dependencies first), including when
  editing an `_`-prefixed helper or a package `__init__.py`.
  This tracks static imports within the importing file's own `--rules-dir` root,
  not dynamic imports, data files a rule reads, modules outside the rules dirs,
  or imports that resolve only against another `--rules-dir` root. Restart the
  shell after changing those dependencies.
- `_`-prefixed files and directories are **not** scanned for rules (but remain
  importable) — put shared helpers in a `_lib/` package.
- `--rules-dir` must be an absolute path. If a configured rules directory is
  missing or has no rule files, the loader **warns** — it never silently loads
  zero rules.

```
myrules/
  _lib/                      # importable helpers, never scanned
    predicates.py
  inputs_to_writes.py        # carries @detector → a rule
```

### The `--rules-dir` root convention (shared helpers)

Only the directory you pass to `--rules-dir` is placed on `sys.path`. A rule's
`from _lib import …` therefore resolves **only when `_lib/` sits directly under
that root** — even though rule files themselves may be nested in subdirectories
below it. Discovery recurses; the import path does not.

```
mypack/                      # ← point --rules-dir HERE
  _lib/                      # directly under the root → importable as `_lib`
    predicates.py
  scanners/
    auth/
      identity.py            # `from _lib import marker` works
```

Pointing `--rules-dir` at `mypack/scanners` (a subdirectory) would find
`identity.py` but leave `_lib/` — a sibling one level up — off `sys.path`, so the
import fails. The loader makes this **loud and actionable**: it names the missing
helper, the current rule root(s), and the fix (point `--rules-dir` at the
directory that contains the helper, not a subdirectory of it). It is never a
silent miss.

One corollary: **each independently-loadable rule pack needs its own root with
its helper package directly inside it.** Two packs that keep helpers at different
levels (say `packA/_lib/` and `packB/sub/_shared/`) cannot both load from a
single `--rules-dir` — give each its own root, or hoist their helpers so one root
covers both.

See [cli.md](cli.md) for the full scan workflow and output formats.

---

## Analysis gaps: the engine never fails open

When analysis is incomplete — an unparsable file, an unresolved symbol, a CFG
that could not be built — the engine records an `AnalysisGap` instead of
silently dropping the case. Gaps propagate automatically from extraction through
the model into findings: when a gap affects a finding it appears in
`Finding.gaps`. Rule authors never create or check for gaps explicitly. A
missing analysis is made explicit, not masked as a clean negative.

Because gaps are data, they are **observable** — which is what makes a miss
debuggable instead of invisible. When a rule doesn't fire where you expected,
that is the first thing to check: `flawed routes` flags a partially-resolved
route inline with its gaps, `findings.with_gap()` filters the findings that
carry one, and `Finding.gaps` / `route.gaps` expose them in the shell. "Why
didn't this match?" is usually answered by a gap the engine already recorded.

---

## Where next

- [analysis-model.md](analysis-model.md) — the model your rules query.
- [python-api.md](python-api.md) — using the same API interactively in a REPL or
  script.
- [cli.md](cli.md) — running scans, output formats, configuration.
- [provider-authoring.md](provider-authoring.md) — teaching the engine a new
  framework so your rules see its routes, inputs, and effects.
