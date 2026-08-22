"""Flask-RESTX Api(prefix=) route-prefix stacking (FLAW-405).

The stack model is verified by ``load_fixture("semantic/flask_restx_api_prefix")``:

- ``Namespace("things", path="/things")`` mounted with ``path="/v1"`` becomes
  ``/api/v1/list``.
- A ``Namespace("misc", path="/misc")`` without ``add_namespace(path=...)``
  still becomes ``/api/misc/status``.
Name-derived defaults (FLAW-406) are pinned by
``load_fixture("semantic/flask_restx_name_default")``: ``Namespace("widgets")``
(no ``path=``) and ``Namespace("blank", path="")`` both mount bare and land at
``/widgets/list`` and ``/blank/ping``.
"""

from flawed._semantic._provider_engine import RouterGroupInfo
from flawed._semantic._router_groups import _stack_url_prefixes, _update_group_prefix
from flawed._semantic.providers import RouterGroupPattern
from flawed.core import AnalysisGap, GapKind
from tests.helpers.artifact_fixtures import load_fixture


def test_api_prefix_stacks_on_mount_override() -> None:
    repo = load_fixture("semantic/flask_restx_api_prefix")
    routes = {route.url_rule for route in repo.routes}
    assert routes == {"/api/v1/list", "/api/misc/status"}


def test_no_prefix_api_regression() -> None:
    repo = load_fixture("semantic/flask_restx_namespace")
    routes = {route.url_rule for route in repo.routes}
    assert routes == {"/v1/list", "/v1/item/<int:thing_id>"}


def test_stack_join_rules() -> None:
    assert _stack_url_prefixes("/api", "/v1") == "/api/v1"
    assert _stack_url_prefixes("/api/", "/v1") == "/api/v1"
    assert _stack_url_prefixes("", "/v1") == "/v1"
    assert _stack_url_prefixes("/", "/v1") == "/v1"
    assert _stack_url_prefixes("/api", "v1") == "/api/v1"


def _info(
    prefix: str | None,
    gaps: tuple[AnalysisGap, ...] = (),
) -> RouterGroupInfo:
    return RouterGroupInfo(
        variable_fqn="m.ns",
        constructor_fqn="x.Namespace",
        group="ns",
        url_prefix=prefix,
        group_gaps=(),
        prefix_gaps=gaps,
    )


gap = AnalysisGap(
    kind=GapKind.INFERENCE_FAILURE,
    message="dynamic prefix",
    source_error="t",
    origin_phase="router_group_extraction",
)


def test_update_override_plus_stack() -> None:
    infos = {"m.ns": _info("/things")}
    _update_group_prefix(infos, "ns", "'/v1'", stack_prefix="/api")
    assert infos["m.ns"].url_prefix == "/api/v1"
    assert infos["m.ns"].prefix_gaps == ()


def test_update_ctor_path_plus_stack_without_mount_path() -> None:
    infos = {"m.ns": _info("/things")}
    _update_group_prefix(infos, "ns", None, stack_prefix="/api")
    assert infos["m.ns"].url_prefix == "/api/things"
    assert infos["m.ns"].prefix_gaps == ()


def test_update_stack_onto_unknown_base() -> None:
    infos = {"m.ns": _info(None, gaps=(gap,))}
    _update_group_prefix(infos, "ns", None, stack_prefix="/api")
    assert infos["m.ns"].url_prefix is None
    assert infos["m.ns"].prefix_gaps == (gap,)


def test_update_dynamic_app_prefix_poisons() -> None:
    infos = {"m.ns": _info("/things")}
    _update_group_prefix(infos, "ns", None, stack_gaps=(gap,))
    assert infos["m.ns"].url_prefix is None
    assert infos["m.ns"].prefix_gaps == (gap,)


def test_update_no_stack_literal_override_unchanged() -> None:
    infos = {"m.ns": _info("/things")}
    _update_group_prefix(infos, "ns", "'/v1'")
    assert infos["m.ns"].url_prefix == "/v1"
    assert infos["m.ns"].prefix_gaps == ()


def _flag_pattern(*, flag: bool = True) -> RouterGroupPattern:
    return RouterGroupPattern(
        constructor_fqn="x.Namespace",
        prefix_kwarg="path",
        prefix_defaults_to_name=flag,
    )


def test_fixture_name_default_routes() -> None:
    repo = load_fixture("semantic/flask_restx_name_default")
    routes = {route.url_rule for route in repo.routes}
    assert routes == {"/widgets/list", "/blank/ping"}


def test_update_name_default_on_bare_mount() -> None:
    infos = {"m.ns": _info(None)}
    _update_group_prefix(infos, "ns", None, patterns_by_var={"m.ns": _flag_pattern()})
    assert infos["m.ns"].url_prefix == "/ns"
    assert infos["m.ns"].prefix_gaps == ()


def test_update_name_default_stacks() -> None:
    infos = {"m.ns": _info(None)}
    _update_group_prefix(
        infos, "ns", None, stack_prefix="/api", patterns_by_var={"m.ns": _flag_pattern()}
    )
    assert infos["m.ns"].url_prefix == "/api/ns"


def test_update_override_beats_name_default() -> None:
    infos = {"m.ns": _info(None)}
    _update_group_prefix(infos, "ns", "'/v1'", patterns_by_var={"m.ns": _flag_pattern()})
    assert infos["m.ns"].url_prefix == "/v1"


def test_update_empty_ctor_path_falls_back_to_name() -> None:
    infos = {"m.ns": _info("")}
    _update_group_prefix(infos, "ns", None, patterns_by_var={"m.ns": _flag_pattern()})
    assert infos["m.ns"].url_prefix == "/ns"


def test_update_empty_mount_path_falls_back_to_name() -> None:
    infos = {"m.ns": _info("/things")}
    _update_group_prefix(infos, "ns", "''", patterns_by_var={"m.ns": _flag_pattern()})
    assert infos["m.ns"].url_prefix == "/ns"


def test_update_no_flag_bare_mount_is_noop() -> None:
    infos = {"m.ns": _info(None)}
    _update_group_prefix(infos, "ns", None, patterns_by_var={"m.ns": _flag_pattern(flag=False)})
    assert infos["m.ns"].url_prefix is None
    assert infos["m.ns"].prefix_gaps == ()


def test_update_dynamic_name_never_defaults() -> None:
    infos = {
        "m.ns": RouterGroupInfo(
            variable_fqn="m.ns",
            constructor_fqn="x.Namespace",
            group=None,
            url_prefix=None,
            group_gaps=(gap,),
            prefix_gaps=(),
        )
    }
    _update_group_prefix(infos, "ns", None, patterns_by_var={"m.ns": _flag_pattern()})
    assert infos["m.ns"].url_prefix is None
    assert infos["m.ns"].group_gaps == (gap,)


def test_update_dynamic_ctor_path_keeps_gap_over_default() -> None:
    infos = {"m.ns": _info(None, gaps=(gap,))}
    _update_group_prefix(infos, "ns", None, patterns_by_var={"m.ns": _flag_pattern()})
    assert infos["m.ns"].url_prefix is None
    assert infos["m.ns"].prefix_gaps == (gap,)


def test_update_dynamic_stack_poisons_default() -> None:
    infos = {"m.ns": _info(None)}
    _update_group_prefix(
        infos,
        "ns",
        None,
        stack_gaps=(gap,),
        patterns_by_var={"m.ns": _flag_pattern()},
    )
    assert infos["m.ns"].url_prefix is None
    assert infos["m.ns"].prefix_gaps == (gap,)
