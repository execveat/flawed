"""External `--rules-dir` loading ergonomics (FLAW-215, FLAW-216).

Rules loaded from a user ``--rules-dir`` must be able to import sibling helper
modules and a shared ``_lib`` package with *plain* imports — no ``sys.path``
shim in the rule file — and rule files must mix freely with helper files in one
directory (a module is a rule iff it carries an ``@detector``). A user rules dir
that resolves to nothing must warn, never silently load zero rules.

These pin the loader mechanics directly:

* the rules dir is placed on ``sys.path`` so ``from _lib import x`` / ``import
  helpers`` resolve when the rule module is imported;
* ``_``-prefixed *directories* are not scanned for rules (but stay importable);
* discovery stays decorator-based, so a decorator-less helper next to rules is
  simply not a rule;
* an empty / nonexistent user rules dir warns;
* the built-in library still loads (regression guard).
"""

from __future__ import annotations

import logging
import os
import sys
import types
from contextlib import contextmanager
from typing import TYPE_CHECKING

import pytest

from flawed._cli.rules import (
    RuleExecutionError,
    discover_rule_files,
    invalidate_rule_modules,
    load_configured_detectors,
    rule_import_closure,
    rule_reload_order,
)
from flawed._config.schema import ResolvedConfig, RuleConfig

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@contextmanager
def _isolated_imports() -> Iterator[None]:
    """Snapshot ``sys.path``/``sys.modules`` and restore them on exit.

    The loader (``_ensure_on_syspath``) intentionally never unwinds ``sys.path``,
    and importing a rule caches its helper modules (``_lib``, ``sharedhelp``, …) in
    ``sys.modules``. Without isolation, a helper cached by one test can satisfy a
    *different* test's import of the same name from a different tmp dir — a silent
    false-pass that masks a real load failure (FLAW-398).
    """
    saved_path = sys.path[:]
    saved_modules = set(sys.modules)
    try:
        yield
    finally:
        sys.path[:] = saved_path
        for name in set(sys.modules) - saved_modules:
            del sys.modules[name]


@pytest.fixture(autouse=True)
def _isolate_rule_imports() -> Iterator[None]:
    """Every loader test in this module runs with import-state isolation."""
    with _isolated_imports():
        yield


def _config_for(rules_dir: Path) -> ResolvedConfig:
    return ResolvedConfig(rules=RuleConfig(paths=(str(rules_dir),)))


def _loaded_ids(rules_dir: Path) -> set[str]:
    config = _config_for(rules_dir)
    detectors = load_configured_detectors(config, discover_rule_files(config))
    return {d.rule_id for d in detectors}


_RULE_USING_LIB = """
from __future__ import annotations
from typing import TYPE_CHECKING
from flawed import detector
from _lib.predicates import marker  # shared package import, NO sys.path shim

if TYPE_CHECKING:
    from collections.abc import Iterator
    from flawed.evidence import Finding
    from flawed.repo import RepoView

# Module-level use: a broken `_lib` import would raise at load time.
_TAG = marker()

@detector("test-rule-uses-lib")
def detect(kb: "RepoView") -> "Iterator[Finding]":
    return iter(())
"""

_RULE_USING_SIBLING = """
from __future__ import annotations
from typing import TYPE_CHECKING
from flawed import detector
from sharedhelp import bonus  # plain sibling-module import, NO shim

if TYPE_CHECKING:
    from collections.abc import Iterator
    from flawed.evidence import Finding
    from flawed.repo import RepoView

_B = bonus()

@detector("test-rule-uses-sibling")
def detect(kb: "RepoView") -> "Iterator[Finding]":
    return iter(())
"""

# A helper module that *also* carries a decorator, placed under `_lib/`. It must
# NOT be discovered as a rule (the `_lib` dir is pruned from discovery), proving
# discovery is decorator-based AND `_`-dirs are skipped.
_SNEAKY_IN_LIB = """
from __future__ import annotations
from flawed import detector

@detector("should-not-be-discovered")
def detect(kb):
    return iter(())
"""

_PLAIN_HELPER = "def bonus() -> int:\n    return 7\n"
_LIB_PREDICATES = "def marker() -> str:\n    return 'ok'\n"


def test_rule_imports_shared_lib_package_without_shim(tmp_path: Path) -> None:
    """A nested rule importing a sibling `_lib` package loads with no shim."""
    rules = tmp_path / "rules"
    (rules / "r04_cardinality").mkdir(parents=True)
    (rules / "r04_cardinality" / "rule_alpha.py").write_text(_RULE_USING_LIB)
    (rules / "_lib").mkdir()
    (rules / "_lib" / "__init__.py").write_text("")
    (rules / "_lib" / "predicates.py").write_text(_LIB_PREDICATES)

    assert "test-rule-uses-lib" in _loaded_ids(rules)


def test_plain_helper_file_mixes_with_rule(tmp_path: Path) -> None:
    """A decorator-less helper.py next to a rule is importable and not a rule."""
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "rule_beta.py").write_text(_RULE_USING_SIBLING)
    (rules / "sharedhelp.py").write_text(_PLAIN_HELPER)

    ids = _loaded_ids(rules)
    assert "test-rule-uses-sibling" in ids
    # sharedhelp.py carries no @detector → contributes nothing.
    assert all("sharedhelp" not in rid for rid in ids)


def test_underscore_dir_is_not_scanned_for_rules(tmp_path: Path) -> None:
    """A decorated module under `_lib/` is importable infra, never a rule."""
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "rule_alpha.py").write_text(_RULE_USING_LIB)
    (rules / "_lib").mkdir()
    (rules / "_lib" / "__init__.py").write_text("")
    (rules / "_lib" / "predicates.py").write_text(_LIB_PREDICATES)
    (rules / "_lib" / "sneaky.py").write_text(_SNEAKY_IN_LIB)

    ids = _loaded_ids(rules)
    assert "test-rule-uses-lib" in ids
    assert "should-not-be-discovered" not in ids


def test_empty_user_rules_dir_warns(tmp_path: Path, caplog) -> None:
    empty = tmp_path / "empty_rules"
    empty.mkdir()
    with caplog.at_level(logging.WARNING, logger="flawed.rules"):
        entries = discover_rule_files(_config_for(empty))
    assert entries == ()
    assert any("empty_rules" in r.message for r in caplog.records)


def test_nonexistent_user_rules_dir_warns(tmp_path: Path, caplog) -> None:
    missing = tmp_path / "does_not_exist"
    with caplog.at_level(logging.WARNING, logger="flawed.rules"):
        entries = discover_rule_files(_config_for(missing))
    assert entries == ()
    assert any("does_not_exist" in r.message for r in caplog.records)


def test_builtin_library_still_loads(caplog) -> None:
    """Regression guard: the built-in ruleset loads unchanged and silently."""
    config = ResolvedConfig()  # default paths = ("builtin",)
    with caplog.at_level(logging.WARNING, logger="flawed.rules"):
        ids = {d.rule_id for d in load_configured_detectors(config, discover_rule_files(config))}
    # A representative spread across rule families must all be present.
    for known in (
        "endpoints",
        "request-inputs",
        "route-guards",
        "value-flow",
        "type-disagreements",
    ):
        assert known in ids
    assert len(ids) == 5  # the 5 built-in rules
    # Built-in discovery must NOT emit the empty-dir warning.
    assert not any(
        r.name == "flawed.rules" and "no rule files" in r.message for r in caplog.records
    )


def test_rules_dir_below_helper_root_gives_actionable_error(tmp_path: Path) -> None:
    """--rules-dir at a subdir (helper `_lib` a level up) → actionable error.

    Reproduces an external rule pack's `scanners/` layout mismatch (FLAW-384): a
    rule nested under the pack imports a shared `_lib` package that lives at the
    pack root, but `--rules-dir` is pointed at the *subdirectory*, so `_lib` is not on
    ``sys.path``. The loader must fail LOUDLY with a message that names the missing
    helper and the --rules-dir root convention — never a bare ``No module named``.
    """
    # A uniquely-named helper package so no other test's cached `_lib` in
    # sys.modules can mask the mismatch (the loader never unwinds sys.path).
    rule_src = _RULE_USING_LIB.replace("_lib.predicates", "_mm_lib.predicates").replace(
        "test-rule-uses-lib", "test-rule-mismatch"
    )
    pack = tmp_path / "pack"
    (pack / "scanners").mkdir(parents=True)
    (pack / "scanners" / "rule_alpha.py").write_text(rule_src)
    (pack / "_mm_lib").mkdir()
    (pack / "_mm_lib" / "__init__.py").write_text("")
    (pack / "_mm_lib" / "predicates.py").write_text(_LIB_PREDICATES)

    # Wrong root: point at the subdir — `_mm_lib` is a sibling one level up.
    config = _config_for(pack / "scanners")
    with pytest.raises(RuleExecutionError) as excinfo:
        load_configured_detectors(config, discover_rule_files(config))
    msg = str(excinfo.value)
    assert "_mm_lib" in msg  # names the missing helper
    assert "--rules-dir" in msg  # explains the root convention
    assert str(pack / "scanners") in msg  # names the current (wrong) root

    # Positive control: pointing at the pack root (helper directly under it) loads.
    assert "test-rule-mismatch" in _loaded_ids(pack)


def test_import_isolation_restores_syspath_and_sysmodules() -> None:
    """FLAW-398: the isolation context restores sys.path and drops leaked modules.

    Directly proves the mechanism the autouse fixture relies on — state mutated
    inside the context (a stray ``sys.path`` entry, a cached module) is gone on
    exit — so a helper cached by one loader test cannot leak into the next and
    silently satisfy its import from the wrong directory.
    """
    saved_path = sys.path[:]
    assert "_flaw398_leak" not in sys.modules
    with _isolated_imports():
        sys.path.append("/tmp/flaw398-fake-root")
        sys.modules["_flaw398_leak"] = types.ModuleType("_flaw398_leak")
    assert sys.path == saved_path
    assert "_flaw398_leak" not in sys.modules


# ── package rules dirs: intra-package relative imports ────────────────────────
#
# A ``--rules-dir`` that is a package (has ``__init__.py``) loads its files as
# submodules of one synthetic package, so ``from .helper import x`` works and each
# file exists once, under one name. A flat dir of loose files is unchanged.

_PKG_BASE = """
from flawed import detector

def helper() -> str:
    return "base-v1"

@detector("pkg-base")
def detect(kb):
    return iter(())
"""

_PKG_DERIVED = """
from flawed import detector
from .base import helper

SEEN = helper()

@detector("pkg-derived")
def detect(kb):
    return iter(())
"""


def _write_pack(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    return root


def _module_named(suffix: str) -> types.ModuleType:
    found = [
        module
        for name, module in sys.modules.items()
        if name.startswith("_flawed_rules_") and name.endswith(f".{suffix}")
    ]
    assert len(found) == 1, (suffix, [m.__name__ for m in found])
    return found[0]


def test_package_rules_dir_supports_relative_imports(tmp_path: Path) -> None:
    pack = _write_pack(
        tmp_path / "pack",
        {"__init__.py": "", "base.py": _PKG_BASE, "derived.py": _PKG_DERIVED},
    )
    assert _loaded_ids(pack) == {"pkg-base", "pkg-derived"}
    derived = _module_named("derived")
    assert derived.__package__ == derived.__name__.rsplit(".", 1)[0]
    assert derived.SEEN == "base-v1"


def test_package_files_are_loaded_once_whatever_the_load_order(tmp_path: Path) -> None:
    """An importer loaded BEFORE its dependency must bind the same module the loader keeps."""
    pack = _write_pack(
        tmp_path / "pack",
        {"__init__.py": "", "base.py": _PKG_BASE, "derived.py": _PKG_DERIVED},
    )
    config = _config_for(pack)
    entries = sorted(discover_rule_files(config), key=lambda e: e.name, reverse=True)
    assert [e.name for e in entries] == ["derived", "base"]  # importer first
    load_configured_detectors(config, entries)
    assert _module_named("derived").helper is _module_named("base").helper


def test_package_subpackages_and_parent_relative_imports(tmp_path: Path) -> None:
    pack = _write_pack(
        tmp_path / "pack",
        {
            "__init__.py": "",
            "base.py": _PKG_BASE,
            "sub/__init__.py": "",
            "sub/inner.py": (
                "from flawed import detector\nfrom ..base import helper\n\n"
                '@detector("pkg-inner")\ndef detect(kb):\n    return iter(())\n'
            ),
        },
    )
    assert _loaded_ids(pack) == {"pkg-base", "pkg-inner"}
    assert _module_named("inner").helper is _module_named("base").helper


def test_package_dir_still_resolves_bare_helper_imports(tmp_path: Path) -> None:
    """Back-compat: the rules dir stays on sys.path, so a pack's ``_lib`` imports still work."""
    pack = _write_pack(
        tmp_path / "pack",
        {
            "__init__.py": "",
            "_lib/__init__.py": "",
            "_lib/predicates.py": _LIB_PREDICATES,
            "uses_lib.py": _RULE_USING_LIB,
        },
    )
    assert _loaded_ids(pack) == {"test-rule-uses-lib"}


def test_package_dir_names_do_not_collide_with_a_real_top_level_package(tmp_path: Path) -> None:
    """A pack directory named like an importable package must not shadow or reuse it."""
    pack = _write_pack(
        tmp_path / "json",  # same name as the stdlib package
        {"__init__.py": "", "base.py": _PKG_BASE, "derived.py": _PKG_DERIVED},
    )
    import json

    assert _loaded_ids(pack) == {"pkg-base", "pkg-derived"}
    assert sys.modules["json"] is json


def test_failing_package_init_is_a_rule_load_error_and_not_left_half_registered(
    tmp_path: Path,
) -> None:
    pack = _write_pack(
        tmp_path / "pack",
        {"__init__.py": "raise RuntimeError('bad init')\n", "base.py": _PKG_BASE},
    )
    config = _config_for(pack)
    with pytest.raises(RuleExecutionError, match="bad init"):
        load_configured_detectors(config, discover_rule_files(config))
    assert not [n for n in sys.modules if n.startswith("_flawed_rules_")]


def test_file_that_cannot_be_named_in_an_import_loads_flat(tmp_path: Path) -> None:
    pack = _write_pack(
        tmp_path / "pack",
        {
            "__init__.py": "",
            "base.py": _PKG_BASE,
            "my-rule.py": (
                "from flawed import detector\n\n"
                '@detector("hyphenated")\ndef detect(kb):\n    return iter(())\n'
            ),
        },
    )
    assert _loaded_ids(pack) == {"pkg-base", "hyphenated"}


# ── rule_reload_order: which files a change drags along ───────────────────────


def _order(pack: Path, changed: list[str]) -> list[str]:
    config = _config_for(pack)
    order = rule_reload_order(
        config, discover_rule_files(config), [pack / f"{name}.py" for name in changed]
    )
    return [path.stem for path in order]


def _chain_pack(tmp_path: Path) -> Path:
    return _write_pack(
        tmp_path / "pack",
        {
            "__init__.py": "",
            "v0.py": "X = 0\n",
            "v1.py": "from .v0 import X\n",
            "v2.py": "from . import v1\n",  # `from . import mod` form
            "unrelated.py": "Y = 1\n",
        },
    )


def test_reload_order_widens_to_transitive_importers_dependencies_first(tmp_path: Path) -> None:
    pack = _chain_pack(tmp_path)
    assert _order(pack, ["v0"]) == ["v0", "v1", "v2"]
    assert _order(pack, ["v1"]) == ["v1", "v2"]
    assert _order(pack, ["v2"]) == ["v2"]
    assert _order(pack, ["unrelated"]) == ["unrelated"]
    assert _order(pack, ["v0", "unrelated"]) == ["unrelated", "v0", "v1", "v2"]


def test_reload_order_follows_parent_relative_and_lazy_imports(tmp_path: Path) -> None:
    pack = _write_pack(
        tmp_path / "pack",
        {
            "__init__.py": "",
            "base.py": "X = 0\n",
            "sub/__init__.py": "",
            "sub/inner.py": "from ..base import X\n",
            "lazy.py": "def f():\n    from .sub import inner\n    return inner\n",
        },
    )
    config = _config_for(pack)
    order = rule_reload_order(config, discover_rule_files(config), [pack / "base.py"])
    assert [p.stem for p in order] == ["base", "inner", "lazy"]


def test_reload_order_follows_bare_sibling_imports_in_a_flat_dir(tmp_path: Path) -> None:
    flat = _write_pack(
        tmp_path / "flat",
        {"helpers.py": "def tag():\n    return 1\n", "loose.py": "from helpers import tag\n"},
    )
    assert _order(flat, ["helpers"]) == ["helpers", "loose"]


def test_reload_order_survives_cycles_and_unparseable_files(tmp_path: Path) -> None:
    pack = _write_pack(
        tmp_path / "pack",
        {
            "__init__.py": "",
            "a.py": "from . import b\n",
            "b.py": "from . import a\n",
            "broken.py": "from . import a\ndef (:\n",
        },
    )
    assert sorted(_order(pack, ["a"])) == ["a", "b"]  # both, once, no hang
    assert _order(pack, ["broken"]) == ["broken"]


def test_invalidation_defeats_stale_bytecode_for_a_same_size_edit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Bytecode is keyed on mtime-in-seconds + size; a same-size quick edit must still win."""
    monkeypatch.setattr(sys, "dont_write_bytecode", False)
    pack = _write_pack(tmp_path / "pack", {"__init__.py": "", "base.py": _PKG_BASE})
    config = _config_for(pack)
    entries = discover_rule_files(config)
    load_configured_detectors(config, entries)
    base = pack / "base.py"
    stat = base.stat()
    base.write_text(base.read_text().replace("base-v1", "base-v2"))  # same size
    os.utime(base, ns=(stat.st_atime_ns, stat.st_mtime_ns))  # same mtime: pyc looks valid

    # Control: dropping only the module re-imports the OLD bytecode.
    for name in [n for n in sys.modules if n.startswith("_flawed_rules_")]:
        if name.endswith(".base"):
            del sys.modules[name]
    load_configured_detectors(config, entries, fresh=False)
    assert _module_named("base").helper() == "base-v1"

    invalidate_rule_modules(config, [base])
    load_configured_detectors(config, entries)
    assert _module_named("base").helper() == "base-v2"


def test_unresolved_relative_import_names_the_missing_file_not_the_synthetic_package(
    tmp_path: Path,
) -> None:
    pack = _write_pack(
        tmp_path / "pack",
        {"__init__.py": "", "derived.py": _PKG_DERIVED.replace(".base", ".nonexistent")},
    )
    config = _config_for(pack)
    with pytest.raises(RuleExecutionError) as caught:
        load_configured_detectors(config, discover_rule_files(config))
    message = str(caught.value)
    assert "no module 'nonexistent'" in message
    assert "_flawed_rules_" not in message


def test_unresolvable_name_from_a_package_sibling_hides_the_synthetic_package(
    tmp_path: Path,
) -> None:
    pack = _write_pack(
        tmp_path / "pack",
        {
            "__init__.py": "",
            "base.py": _PKG_BASE,
            "derived.py": _PKG_DERIVED.replace("import helper", "import no_such_helper"),
        },
    )
    config = _config_for(pack)
    with pytest.raises(RuleExecutionError) as caught:
        load_configured_detectors(config, discover_rule_files(config))
    message = str(caught.value)
    assert "no_such_helper" in message
    assert "_flawed_rules_" not in message


def test_invalidation_never_evicts_an_unrelated_module_that_shares_a_rule_files_name(
    tmp_path: Path,
) -> None:
    """A rule file named like a real top-level module must not evict that module."""
    import json

    flat = _write_pack(tmp_path / "flat", {"json.py": "X = 1\n"})
    config = _config_for(flat)
    discover_rule_files(config)  # puts the rules dir on sys.path, as a shell would
    assert sys.modules["json"] is json
    invalidate_rule_modules(config, [flat / "json.py"])
    assert sys.modules["json"] is json


def test_invalidation_leaves_bytecode_outside_the_user_rules_dirs_alone(tmp_path: Path) -> None:
    """Only user rule files lose their .pyc — never the installed built-in library's."""
    import importlib.util
    import py_compile

    outside = _write_pack(tmp_path / "outside", {"builtinish.py": "X = 1\n"}) / "builtinish.py"
    pyc = type(outside)(importlib.util.cache_from_source(str(outside)))
    py_compile.compile(str(outside), cfile=str(pyc))
    assert pyc.exists()

    user = _write_pack(tmp_path / "user", {"mine.py": "Y = 1\n"})
    config = _config_for(user)
    invalidate_rule_modules(config, [outside])
    assert pyc.exists()  # not under a user rules dir: untouched


def test_default_load_executes_a_package_as_it_is_on_disk_now(tmp_path: Path) -> None:
    """Two loads in one process (two scans, a notebook) must not serve a cached module."""
    pack = _write_pack(
        tmp_path / "pack",
        {"__init__.py": "", "base.py": _PKG_BASE, "derived.py": _PKG_DERIVED},
    )
    config = _config_for(pack)
    load_configured_detectors(config, discover_rule_files(config))
    assert _module_named("derived").SEEN == "base-v1"

    (pack / "base.py").write_text(_PKG_BASE.replace("base-v1", "base-v22"))
    load_configured_detectors(config, discover_rule_files(config))
    assert _module_named("derived").SEEN == "base-v22"
    assert _module_named("derived").helper is _module_named("base").helper  # one copy


def test_import_closure_covers_helpers_inits_and_cycles(tmp_path: Path) -> None:
    pack = _write_pack(
        tmp_path / "pack",
        {
            "__init__.py": "",
            "v0.py": "X = 0\n",
            "v1.py": "from .v0 import X\nfrom ._lib.util import u\n",
            "_lib/__init__.py": "",
            "_lib/util.py": "def u():\n    return 1\n",
            "sub/__init__.py": "",
            "sub/deep.py": "from .. import v0\n",
            "alone.py": "Y = 1\n",
            "a.py": "from . import b\n",
            "b.py": "from . import a\n",
        },
    )
    config = _config_for(pack)

    def closure(name: str) -> list[str]:
        return [
            str(p.relative_to(pack.resolve())) for p in rule_import_closure(config, pack / name)
        ]

    assert closure("v1.py") == ["__init__.py", "_lib/__init__.py", "_lib/util.py", "v0.py"]
    assert closure("sub/deep.py") == ["__init__.py", "sub/__init__.py", "v0.py"]
    assert closure("alone.py") == ["__init__.py"]
    assert closure("a.py") == ["__init__.py", "b.py"]  # a cycle terminates


def test_import_closure_of_a_flat_dir_and_of_files_outside_user_dirs(tmp_path: Path) -> None:
    flat = _write_pack(
        tmp_path / "flat",
        {
            "helpers.py": "T = 1\n",
            "loose.py": "from helpers import T\n",
            "my-rule.py": "import helpers\n",
        },
    )
    outside = _write_pack(tmp_path / "outside", {"x.py": "import helpers\n"})
    config = _config_for(flat)
    assert [p.name for p in rule_import_closure(config, flat / "loose.py")] == ["helpers.py"]
    assert [p.name for p in rule_import_closure(config, flat / "my-rule.py")] == ["helpers.py"]
    assert rule_import_closure(config, outside / "x.py") == ()
