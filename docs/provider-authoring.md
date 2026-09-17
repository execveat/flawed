# Authoring a provider

A **provider** teaches the engine about one framework or library. flawed's core
analysis (Layer 1 structure, Layer 2 model) is framework-agnostic; all framework
knowledge — what counts as a route, an input, an auth check, a state write — lives
in providers. Write one to make the engine understand a framework it doesn't ship
support for, and every rule (and the [Python API](python-api.md)) sees the routes,
inputs, effects, and checks your provider declares.

A provider is **declarative**: you subclass `Provider` and list patterns keyed by
fully-qualified name (FQN). You do not write analysis code — you describe which
library symbols mean what, and the engine matches them against the call graph.

## A minimal provider

`src/flawed/_semantic/providers/flask_login.py` is the canonical small example.
Its shape:

```python
from typing import ClassVar

from flawed._semantic.providers._base import (
    CheckKind, EffectCallPattern, HookType, LifecycleRegistrationPattern,
    Provider, ProviderMeta, SecurityCheckPattern, StateProxyPattern,
)


class FlaskLoginProvider(Provider):
    meta = ProviderMeta(
        id="flask-login",
        name="Flask-Login",
        version="0.1.0",
        library="Flask-Login",
        library_fqn="flask_login",      # activates only when this import is present
    )

    # Public API re-exported from submodules → canonical FQN.
    fqn_aliases: ClassVar[dict[str, str]] = {
        "flask_login.utils": "flask_login",
        "flask_login.login_manager": "flask_login",
    }

    checks = (
        SecurityCheckPattern(
            fqn="flask_login.login_required",
            kind=CheckKind.DECORATOR,
            category="AUTHENTICATION",
            description="Requires an authenticated user",
        ),
    )

    effects = (
        EffectCallPattern(
            fqn="flask_login.login_user",
            category="STATE_WRITE",
            scope="SESSION",
            keys=("_user_id", "_fresh"),
            description="Writes auth state to the session",
        ),
    )

    proxies = (
        StateProxyPattern(
            fqn="flask_login.current_user",
            resolves_to="flask.g._login_user",
            scope="REQUEST",
            description="LocalProxy loaded from the session",
        ),
    )

    lifecycle = (
        LifecycleRegistrationPattern(
            registration_fqn="flask_login.LoginManager.init_app",
            hook_type=HookType.AFTER_HANDLER,
            description="Installs a per-response hook",
        ),
    )
```

`meta.library_fqn` gates activation: the provider only runs when the target
imports that library, so providers cost nothing on repos that don't use them.

## What a provider can declare

Each category is a class-attribute tuple of pattern objects — the full set:

| Attribute | Pattern type(s) | Declares |
|-----------|-----------------|----------|
| `routes` | `RouteDecorator`, `RouteCallPattern`, `ClassViewPattern`, `ImperativeRoutePattern` | how the framework declares endpoints (decorators, calls, class views, imperative registration) |
| `router_groups` | `RouterGroupPattern` | route-group constructor patterns (named namespaces: blueprints, routers, ...) |
| `router_group_mounts` | `RouterGroupMountPattern` | attaching route groups to apps or parent groups |
| `inputs` | `InputAttributePattern`, `InputContainerPattern`, `InputMethodPattern`, `InputFieldAccessPattern`, `InputParameterPattern`, `ClaimContainerPattern` | how handler code reads request data |
| `effects` | `EffectCallPattern`, `EffectAttributePattern`, `EffectSubscriptPattern` | state writes, config writes, responses, cache ops |
| `checks` | `SecurityCheckPattern`, `ClassAttributeGuardPattern` | auth / CSRF / rate-limit guards (decorators, calls, class attributes) |
| `lifecycle` | `LifecycleDecoratorPattern`, `LifecycleRegistrationPattern`, `CheckRegistrationPattern`, `ControlPlaneExemptionPattern`, `MiddlewareClassPattern` | before/after-request hooks, check registrations, middleware classes |
| `dependencies` | `DependencyPattern` | dependency-injection patterns (FastAPI Depends, Litestar Provide, ...) |
| `dispatches` | `DispatchPattern` | callbacks the framework invokes per request (call-graph edges L1 misses) |
| `propagators` | `FlowPropagatorPattern` | data-flow propagation through library calls |
| `safe_generated_urls` | `SafeGeneratedURLPattern` | provider-generated URL values safe for specific sink kinds |
| `validation_guards` | `ValidatedValueGuardPattern` | guard calls that validate an existing value for specific sink kinds |
| `sinks` | `TaintSinkPattern` | dangerous operations (injection, traversal, ...) |
| `proxies` | `StateProxyPattern` | request-scoped state proxies and what they resolve to (e.g. current_user) |

`_base.py` is the full DSL reference — every pattern type, its fields, and the
`ArgRef` / `TypeCheckPredicate` helpers for argument- and type-conditioned
matching. Model a new provider on an existing one of the same framework shape
(a routing framework, an auth library, a crypto library) rather than from
scratch.

## Fields that sharpen the model

A few optional fields on existing patterns let a provider state facts the engine
cannot infer from a call's name alone. Each defaults to "no claim", so a provider
that omits them is unaffected.

### `exempts` — a call that switches a check off

On `EffectCallPattern` and `ControlPlaneExemptionPattern`. Names the check
category the call exempts its target from. It is the same string a
`SecurityCheckPattern` / `CheckRegistrationPattern` declares as `category`, so the
two sides meet:

```python
EffectCallPattern(
    fqn="flask_wtf.csrf.CSRFProtect.exempt",
    category="CONFIG_WRITE",
    scope="SERVER",
    exempts="CSRF",             # pairs with category="CSRF" on the check side
)
```

- `EffectCallPattern(exempts=...)` surfaces as `Effect.exempts` on every matching
  call, and so feeds `Condition.relaxes` (an exemption a branch performs).
- `ControlPlaneExemptionPattern(exempts=...)` covers an exemption that names its
  target by argument at import time (`csrf.exempt(view)` / `csrf.exempt(blueprint)`
  with no enclosing route). It attributes the exemption to the named view's route(s),
  and feeds `Route.protected_by` (a registration-time exemption removes the route's
  coverage).

A provider that models an exemption should declare both. Only Flask-WTF declares
`exempts` today.

### `none_continues` — a hook whose `None` return lets the request go on

On `LifecycleDecoratorPattern`. Set it when the framework treats a hook's `None`
return as "carry on" and any other return value as the response (Flask
`before_request`). The engine then knows a hook arm that returns `None` still runs
the handler, and one that returns a value ends the request (`Condition.continues_after`):

```python
LifecycleDecoratorPattern(
    fqn="flask.Flask.before_request",
    hook_type=HookType.BEFORE_HANDLER,
    scope="global",
    none_continues=True,
)
```

### `loads_entity` and `persists_entities` — ORM writes by attribute assignment

On `EffectCallPattern`. An ORM unit of work tracks the objects it loads, and an
attribute assignment on one becomes a database write at the next flush. Mark the
calls that *return* a tracked object with `loads_entity=True` and the calls that
*write the pending changes* with `persists_entities=True`; the engine then reports
`user.bio = ...` followed by `session.commit()` as a `DB_WRITE` effect on
`user.bio`. When it cannot show the object is tracked it records an analysis gap
instead of guessing.

```python
EffectCallPattern(fqn="sqlalchemy.orm.session.Session.get", category="DB_READ", loads_entity=True)
EffectCallPattern(fqn="sqlalchemy.orm.session.Session.commit", category="DB_WRITE", persists_entities=True)
```

### `loaded_by` — a state proxy backed by a registered callback

On `StateProxyPattern`. Lists the registrations whose callback returns the proxied
object, so a write through the proxy is recognised as a write to a tracked entity
(Flask-Login's `current_user` is whatever the registered `user_loader` returns):

```python
StateProxyPattern(
    fqn="flask_login.current_user",
    resolves_to="flask.g._login_user",
    scope="REQUEST",
    loaded_by=("flask_login.LoginManager.user_loader",),
)
```

With the user loader returning `db.session.get(User, user_id)`,
`current_user.bio = request.form["bio"]` then `db.session.commit()` is reported as a
`DB_WRITE` on `current_user.bio`.

### `key` — an attribute that is one named input

On `InputAttributePattern`. Most input attributes are containers read through a
later subscript or `.get(...)` (`request.headers.get("X-Token")`). An attribute that
stands for a single named input declares the name, so its reads carry a keyed source
(`Header(name="Authorization")`) instead of an anonymous one and are never re-keyed
by a following `.get(...)`:

```python
InputAttributePattern(
    receiver_fqn="flask.globals.request",
    attribute="authorization",
    source_type="Header",
    key="Authorization",
)
```

## Registering and verifying

Built-in providers are discovered automatically: any `Provider` subclass in a
non-underscore module under `src/flawed/_semantic/providers/` is picked up and
ordered by `meta.id` — no registry edit needed. Drop your module in, and it
activates whenever its `library_fqn` is imported by the target.

Verify it without writing a rule:

```bash
flawed providers list                 # confirm your provider is discovered
flawed providers show flask-login     # per-category pattern breakdown
flawed providers coverage TARGET      # did it activate on a real repo? what matched?
flawed scan TARGET --provider flask-login   # force-enable while testing
```

Provider enable/disable and per-provider settings are configurable under the
`providers` key (see `flawed config show`); `--provider` / `--no-provider`
override activation for a single scan.

## Principles

- **One source of truth per concept.** A symbol's meaning is declared once, by
  FQN, in the provider — never re-encoded in a rule.
- **No fail-open.** When matching can't resolve something, the engine records an
  analysis gap; a provider should not guess. Prefer an honest gap to a wrong
  match.
- **Activation is import-gated.** Keep `library_fqn` precise so the provider stays
  inert on repos that don't use the library.

Once your provider lands, the model it produces is queryable exactly like any
built-in framework's — write detectors against it per [Writing rules](writing-rules.md).
