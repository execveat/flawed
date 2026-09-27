"""Detection rule discovery and execution for the CLI pipeline."""

from __future__ import annotations

import ast
import contextlib
import fnmatch
import hashlib
import importlib
import importlib.util
import keyword
import logging
import re
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, cast

from flawed._cli._observability import DeadlineExceededError
from flawed._config.paths import iter_python_source_files, resolve_paths
from flawed.evidence import Finding
from flawed.severity import DEFAULT_SEVERITY, Severity

if TYPE_CHECKING:
    from types import ModuleType

    from flawed._config.schema import ResolvedConfig
    from flawed.repo import RepoView

RuleFunction = Callable[["RepoView"], object]

_log = logging.getLogger("flawed.rules")

# Outside the SHA-256 alphabet: uncertain code identities must never become cache keys.
UNCACHEABLE_CODE_HASH = "<uncacheable-code>"


class RuleExecutionError(Exception):
    """Raised when a rule cannot be imported or run completely."""


@dataclass(frozen=True)
class RuleEntry:
    """A discovered Python rule module."""

    name: str
    path: Path


@dataclass(frozen=True)
class RuleDetector:
    """A detector function loaded from a rule module."""

    rule_id: str
    path: Path
    function: RuleFunction
    code_hash: str | None = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class RuleFinding:
    """A finding annotated with the rule that produced it."""

    rule_id: str
    rule_path: Path
    finding: Finding

    @property
    def fingerprint(self) -> str:
        """Stable fingerprint incorporating the rule ID."""
        h = hashlib.sha256()
        h.update(self.rule_id.encode())
        h.update(b"\x00")
        h.update(self.finding.fingerprint.encode())
        return h.hexdigest()[:16]


@dataclass(frozen=True)
class RuleSummary:
    """Inventory metadata for one detector, for ``flawed rules`` listing."""

    rule_id: str
    description: str
    severity: Severity
    path: Path

    @property
    def stem(self) -> str:
        """The rule module filename stem (underscore form of the id)."""
        return self.path.stem


@dataclass(frozen=True)
class RuleProfile:
    """Per-rule profiling data collected during detector execution."""

    rule_id: str
    wall_ms: float
    finding_count: int
    finding_gap_count: int
    #: Flow-tracer invocations attributable to this rule (FLAW-194). Counts the
    #: *new* (engine-cache-miss) flow queries the rule triggered; a query an
    #: earlier rule already cached costs this rule nothing and is not counted.
    flow_query_count: int = 0
    #: Real BFS traversals (``FunctionFlowIndex.bfs_path``) this rule triggered
    #: (FLAW-194) — the dominant flow cost. ``bfs_count <= flow_query_count``.
    bfs_count: int = 0
    #: True when the rule hit its wall-clock budget instead of completing (FLAW-379).
    #: A timed-out rule contributes no findings; ``wall_ms`` is the budget it burned
    #: (a fresh timeout) or ``0`` (skipped this run via the persisted timeout marker),
    #: so ``--profile`` shows the budget-burner instead of dropping it silently.
    timed_out: bool = False


def flow_query_stats_of(repo: object) -> tuple[int, int]:
    """Read a repo view's scan-cumulative ``(flow_query_count, bfs_count)``.

    Defensive by design (FLAW-194): repo views without flow telemetry — e.g.
    index-only runs or unit-test fakes — report ``(0, 0)`` so the detector loop
    records zero flow cost rather than failing.
    """
    stats = getattr(repo, "flow_query_stats", (0, 0))
    if isinstance(stats, tuple) and len(stats) == 2:
        return (int(stats[0]), int(stats[1]))
    return (0, 0)


def _ensure_on_syspath(directory: Path) -> None:
    """Put a rule search dir on ``sys.path`` so its rules can import siblings.

    A rule loaded from ``--rules-dir DIR`` is exec'd under a synthetic module
    name, so plain ``import helpers`` / ``from _lib import x`` (referring to
    other modules *in DIR*) would otherwise fail — forcing every rule author to
    paste a ``sys.path`` shim. Registering DIR here makes those imports resolve
    naturally. Idempotent; front of path so a rule pack's own helpers win.
    """
    entry = str(directory.resolve())
    if entry not in sys.path:
        sys.path.insert(0, entry)


def _is_rule_path(py_file: Path, search_dir: Path) -> bool:
    """Whether *py_file* under *search_dir* should be scanned for detectors.

    Skips any path with a ``_``-prefixed component *relative to the search dir*
    — both ``_helper.py`` files and whole ``_lib/`` packages. Those remain
    importable (the dir is on ``sys.path``) but are infrastructure, never rules.
    The search dir's own name is not part of the relative path, so a built-in
    library living under ``flawed/_rules`` is unaffected.
    """
    try:
        rel = py_file.relative_to(search_dir)
    except ValueError:
        rel = Path(py_file.name)
    return not any(part.startswith("_") for part in rel.parts)


def discover_rule_files(config: ResolvedConfig) -> tuple[RuleEntry, ...]:
    """Return all Python rule files under the configured rule directories.

    Rules are identified by the ``@detector`` decorator at load time, so a
    discovered file that carries no detector is simply not a rule — rule files
    and helper files mix freely in one directory. Helper packages named with a
    leading ``_`` (e.g. ``_lib/``) are importable but excluded from scanning.
    """
    entries: list[RuleEntry] = []
    seen: set[Path] = set()
    builtin_dirs = {_builtin_rules_dir().resolve(), _smoke_rules_dir().resolve()}

    for search_dir in _rule_search_dirs(config):
        is_user_dir = search_dir.resolve() not in builtin_dirs

        if not search_dir.is_dir():
            if is_user_dir:
                _log.warning(
                    "rules directory %s does not exist — 0 rules loaded from it. "
                    "A relative --rules-dir resolves against the config base dir, "
                    "not your shell's cwd; pass an absolute path.",
                    search_dir,
                )
            continue

        # Rules in this dir must be able to import sibling helpers / _lib.
        if is_user_dir:
            _ensure_on_syspath(search_dir)

        dir_entries: list[RuleEntry] = []
        for py_file in iter_python_source_files(search_dir):
            if not _is_rule_path(py_file, search_dir):
                continue
            resolved = py_file.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            dir_entries.append(RuleEntry(name=py_file.stem, path=resolved))

        if is_user_dir and not dir_entries:
            _log.warning(
                "rules directory %s contains no rule files — 0 rules loaded "
                "from it. (A module is a rule only if it carries an @detector; "
                "check that your rule files define one.)",
                search_dir,
            )
        entries.extend(dir_entries)

    return tuple(entries)


def load_configured_detectors(
    config: ResolvedConfig,
    rule_files: Iterable[RuleEntry],
    *,
    fresh: bool = True,
    pin_code: bool = False,
) -> tuple[RuleDetector, ...]:
    """Import rule modules and return detector functions allowed by config filters.

    With ``fresh`` (the default) the files are executed as they are on disk now, as a
    loose-file rule always was: a package rules dir's modules cached by an earlier load
    in this process (two scans in one interpreter, a notebook) are dropped first, all
    of *rule_files* and their import closures at once so importers and dependencies
    still share one copy. With ``pin_code``, each detector's cache identity is
    captured for all candidates before any import and checked after all imports.
    A changed or unreadable identity makes the detector uncacheable for this run. A
    caller that manages reloads itself (the shell's ``%rerun``, which reloads a
    changed file *and* its importers in dependency order) passes ``fresh=False``.
    """
    rule_files = tuple(rule_files)
    graph = None
    if fresh or pin_code:
        # Importing still reports unreadable source; never pin an optimistic hash.
        with contextlib.suppress(OSError):
            graph = RuleImportGraph(config)
    if fresh:
        paths = [rule_file.path for rule_file in rule_files]
        if graph is None:
            invalidate_rule_modules(config, paths)
        else:
            invalidate_rule_closures(config, paths, graph=graph)
    detectors: list[RuleDetector] = []
    search_dirs = _user_rule_search_dirs(config)
    candidates = tuple(entry for entry in rule_files if _rule_file_might_match(entry.name, config))
    before: dict[Path, str] = {}
    if pin_code:
        before = (
            _rule_code_hashes(config, candidates, graph=graph)
            if graph is not None
            else {entry.path: UNCACHEABLE_CODE_HASH for entry in candidates}
        )
    for rule_file in candidates:
        module = _load_rule_module(rule_file.path, search_dirs)
        detectors.extend(
            replace(detector, code_hash=before[rule_file.path]) if pin_code else detector
            for detector in _module_detectors(module, rule_file.path)
            if _rule_id_matches(detector.rule_id, config)
        )
    if pin_code:
        after = _rule_code_hashes(config, candidates)
        detectors = [
            replace(detector, code_hash=UNCACHEABLE_CODE_HASH)
            if detector.code_hash != after[detector.path]
            else detector
            for detector in detectors
        ]
    return tuple(detectors)


def summarize_rules(config: ResolvedConfig) -> tuple[RuleSummary, ...]:
    """Load every discovered detector and return its inventory metadata.

    Unlike :func:`load_configured_detectors`, this does NOT apply the
    include/exclude filters — ``flawed rules`` is an inventory of everything
    available, not the subset a given scan would run.  Modules that fail to
    import are skipped (a broken third-party rule must not break the listing).
    """
    summaries: list[RuleSummary] = []
    seen: set[str] = set()
    search_dirs = _user_rule_search_dirs(config)
    for entry in discover_rule_files(config):
        try:
            module = _load_rule_module(entry.path, search_dirs)
        except RuleExecutionError:
            continue
        for detector in _module_detectors(module, entry.path):
            if detector.rule_id in seen:
                continue
            seen.add(detector.rule_id)
            fn = detector.function
            description = getattr(fn, "__detector_description__", None) or ""
            severity = getattr(fn, "__detector_severity__", DEFAULT_SEVERITY)
            summaries.append(
                RuleSummary(
                    rule_id=detector.rule_id,
                    description=description,
                    severity=severity,
                    path=detector.path,
                )
            )
    return tuple(sorted(summaries, key=lambda s: s.rule_id))


def all_rule_ids(config: ResolvedConfig) -> tuple[str, ...]:
    """Every built-in rule id, sorted — the data source for shell completion.

    Imports rule modules (no scan / no L1+L2), so it is fast enough to run on
    each TAB press. Defensive by design: a completion callback must NEVER raise
    (an exception there breaks the user's interactive shell), so any failure
    degrades to an empty tuple rather than propagating.
    """
    try:
        return tuple(summary.rule_id for summary in summarize_rules(config))
    except Exception:  # completion must never break the shell
        return ()


@dataclass(frozen=True)
class RuleExplanation:
    """Full explanatory metadata for one rule, for ``flawed explain``."""

    rule_id: str
    severity: Severity
    description: str
    #: The rule module's docstring — the rich, author-written prose (what it
    #: detects, why it matters, see-also). Sourced from the module, never
    #: hard-coded in the CLI, so it stays correct as rules evolve.
    doc: str
    path: Path
    see_also: tuple[str, ...]

    @property
    def stem(self) -> str:
        """The rule module filename stem (underscore form of the id)."""
        return self.path.stem


@dataclass(frozen=True)
class RuleLookup:
    """Result of resolving a rule id for ``explain``: a hit, plus the known ids.

    ``known_ids`` is always populated so the caller can offer did-you-mean
    suggestions when ``explanation`` is ``None``.
    """

    explanation: RuleExplanation | None
    known_ids: tuple[str, ...]


def _rule_family(rule_id: str) -> str:
    """Leading ``<letters><digits>`` family stem of a rule id.

    ``auth2a-strict`` and ``auth2-lenient`` both yield ``auth2`` so sibling
    variants surface as see-also. Falls back to the whole (normalized) id.
    """
    canonical = _normalize_rule_sep(rule_id)
    match = re.match(r"[a-z]+[0-9]+", canonical)
    return match.group(0) if match else canonical


def explain_rule(config: ResolvedConfig, rule_id: str) -> RuleLookup:
    """Resolve *rule_id* to its full explanatory metadata.

    Returns a :class:`RuleLookup`. ``explanation`` is ``None`` when no rule
    matches (the caller offers did-you-mean over ``known_ids``). Matching is
    separator-insensitive (FLAW-122) so ``value-flow`` and ``value_flow`` both resolve.
    Modules that fail to import are skipped, exactly as in
    :func:`summarize_rules` — a broken third-party rule must not break lookup.
    """
    target = _normalize_rule_sep(rule_id)
    known: list[str] = []
    found: tuple[RuleDetector, ModuleType] | None = None
    search_dirs = _user_rule_search_dirs(config)
    for entry in discover_rule_files(config):
        try:
            module = _load_rule_module(entry.path, search_dirs)
        except RuleExecutionError:
            continue
        for detector in _module_detectors(module, entry.path):
            known.append(detector.rule_id)
            if found is None and _normalize_rule_sep(detector.rule_id) == target:
                found = (detector, module)
    known_ids = tuple(sorted(set(known)))
    if found is None:
        return RuleLookup(explanation=None, known_ids=known_ids)

    detector, module = found
    fn = detector.function
    doc = (module.__doc__ or "").strip()
    description = getattr(fn, "__detector_description__", None) or ""
    if not description and doc:
        description = doc.splitlines()[0].strip()
    severity = getattr(fn, "__detector_severity__", DEFAULT_SEVERITY)
    family = _rule_family(detector.rule_id)
    see_also = tuple(
        rid for rid in known_ids if rid != detector.rule_id and _rule_family(rid) == family
    )
    return RuleLookup(
        explanation=RuleExplanation(
            rule_id=detector.rule_id,
            severity=severity,
            description=description,
            doc=doc,
            path=detector.path,
            see_also=see_also,
        ),
        known_ids=known_ids,
    )


def run_detectors(
    repo: RepoView,
    detectors: Iterable[RuleDetector],
) -> tuple[RuleFinding, ...]:
    """Run each detector and return all findings with rule provenance."""
    findings: list[RuleFinding] = []
    for detector in detectors:
        findings.extend(iter_detector_findings(repo, detector))
    return tuple(findings)


def run_detectors_profiled(
    repo: RepoView,
    detectors: Iterable[RuleDetector],
) -> tuple[tuple[RuleFinding, ...], tuple[RuleProfile, ...]]:
    """Run detectors with per-rule wall time and finding/gap counts."""
    all_findings: list[RuleFinding] = []
    profiles: list[RuleProfile] = []
    for detector in detectors:
        q0, b0 = flow_query_stats_of(repo)
        start_ns = time.perf_counter_ns()
        rule_findings = tuple(iter_detector_findings(repo, detector))
        elapsed_ns = time.perf_counter_ns() - start_ns
        q1, b1 = flow_query_stats_of(repo)
        all_findings.extend(rule_findings)
        gap_count = sum(len(rf.finding.gaps) for rf in rule_findings)
        profiles.append(
            RuleProfile(
                rule_id=detector.rule_id,
                wall_ms=(elapsed_ns / 1_000_000),
                finding_count=len(rule_findings),
                finding_gap_count=gap_count,
                flow_query_count=q1 - q0,
                bfs_count=b1 - b0,
            )
        )
    return tuple(all_findings), tuple(profiles)


def iter_detector_findings(repo: RepoView, detector: RuleDetector) -> Iterator[RuleFinding]:
    """Yield validated findings from one detector without materializing them."""
    try:
        detected = detector.function(repo)
    except DeadlineExceededError:
        # A wall-clock deadline (rule/layer/overall) is not a rule *error*: let it
        # propagate so the pipeline's timeout arm attributes it and marks the scan
        # incomplete. Identity-erasing it here is the FLAW-379 fail-open bug.
        raise
    except Exception as exc:
        raise RuleExecutionError(f"{detector.rule_id}: detect() failed: {exc}") from exc

    try:
        iterator = iter(cast("Iterable[object]", detected))
    except TypeError as exc:
        raise RuleExecutionError(
            f"{detector.rule_id}: detect(repo) did not return an iterable"
        ) from exc

    while True:
        try:
            item = next(iterator)
        except StopIteration:
            return
        except DeadlineExceededError:
            # SIGALRM fires the deadline *inside* the detector's iterator, so it
            # surfaces here on the most common path. Re-raise so the pipeline sees
            # RuleTimeoutError (not a re-wrapped generic error) — the crux of the
            # FLAW-379 warm-collapse fix.
            raise
        except Exception as exc:
            raise RuleExecutionError(
                f"{detector.rule_id}: detect() iteration failed: {exc}"
            ) from exc

        if not isinstance(item, Finding):
            raise RuleExecutionError(
                f"{detector.rule_id}: detect(repo) yielded non-Finding object(s): "
                f"{type(item).__name__}"
            )

        yield RuleFinding(rule_id=detector.rule_id, rule_path=detector.path, finding=item)


def _run_detector(repo: RepoView, detector: RuleDetector) -> tuple[RuleFinding, ...]:
    return tuple(iter_detector_findings(repo, detector))


def _rule_search_dirs(config: ResolvedConfig) -> tuple[Path, ...]:
    search_dirs: list[Path] = []
    seen: set[Path] = set()

    def _add(path: Path) -> None:
        key = path.resolve() if path.exists() else path.absolute()
        if key in seen:
            return
        seen.add(key)
        search_dirs.append(path)

    for raw_path in resolve_paths(config.rules.paths, config.rules.base_dir):
        if raw_path == "!reset":
            continue
        if raw_path == "builtin":
            _add(_builtin_rules_dir())
        elif raw_path == "smoke":
            # The smoke set is an id-manifest (FLAW-158): canonical entries live
            # in the built-in library and are referenced by id (see the smoke
            # gate in _rule_id_matches), while the prototype p-rules are physical
            # files in the smoke package. Search both; the gate keeps only the
            # manifest ids, so a smoke scan still imports just the curated set.
            _add(_builtin_rules_dir())
            _add(_smoke_rules_dir())
        else:
            path = Path(raw_path).expanduser()
            if not path.is_absolute() and not path.exists():
                project_relative = _project_root() / path
                if project_relative.exists():
                    path = project_relative
            _add(path)

    return tuple(search_dirs)


def _load_rule_module(path: Path, rule_search_dirs: tuple[Path, ...] = ()) -> ModuleType:
    """Import one rule file and return its module.

    A user ``--rules-dir`` that is a *package* (it has an ``__init__.py``) loads its
    files as submodules of that package, so ``from .helper import x`` and
    ``from .sub.mod import y`` work and each file exists once, under one name (see
    :func:`_load_package_module`). Any other file -- a loose-``.py`` rules dir, a
    built-in rule, or a file whose path is not a valid dotted name -- is exec'd
    standalone under a flat synthetic name, exactly as before; sibling imports there
    are plain absolute ones (the dir is on ``sys.path``).
    """
    member = _package_member(path, rule_search_dirs)
    if member is not None:
        return _load_package_module(path, *member, rule_search_dirs)

    module_name = _module_name(path)
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuleExecutionError(f"{path}: cannot load rule module")

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except ModuleNotFoundError as exc:
        raise RuleExecutionError(_unresolved_helper_message(path, exc, rule_search_dirs)) from exc
    except Exception as exc:
        raise RuleExecutionError(f"{path}: import failed: {exc}") from exc
    return module


def _is_importable(parts: tuple[str, ...]) -> bool:
    """Whether every component can be named in an ``import`` statement."""
    return all(part.isidentifier() and not keyword.iskeyword(part) for part in parts)


def _dotted_parts(
    path: Path, root: Path, *, importable_only: bool = True
) -> tuple[str, ...] | None:
    """The dotted path of *path* below *root*, or ``None`` if it has none.

    ``None`` when *path* is not under *root* or (with ``importable_only``) a
    component is not an identifier (``my-rule.py``), so it cannot be named in an
    ``import`` statement.
    """
    try:
        rel = path.resolve().relative_to(root)
    except ValueError:
        return None
    parts = (*rel.parts[:-1], rel.stem)
    if importable_only and not _is_importable(parts):
        return None
    return parts


def _containing_root(
    path: Path, rule_search_dirs: Iterable[Path], *, importable_only: bool = True
) -> tuple[Path, tuple[str, ...]] | None:
    """The deepest user rules dir holding *path*, with *path*'s dotted parts under it."""
    best: tuple[Path, tuple[str, ...]] | None = None
    for search_dir in rule_search_dirs:
        root = search_dir.resolve()
        parts = _dotted_parts(path, root, importable_only=importable_only)
        if parts is not None and (best is None or len(root.parts) > len(best[0].parts)):
            best = (root, parts)
    return best


def _package_member(
    path: Path, rule_search_dirs: tuple[Path, ...]
) -> tuple[Path, tuple[str, ...]] | None:
    """``(package root, dotted parts)`` when *path* sits in a user rules dir that is a package."""
    member = _containing_root(path, rule_search_dirs)
    if member is None or not (member[0] / "__init__.py").is_file():
        return None
    return member


def _package_name(root: Path) -> str:
    """Unique synthetic top-level name for the rules package rooted at *root*.

    Distinct from any real module (a project's own ``rules`` package, an editable
    install of the same directory), so the loader never shadows or double-imports it.
    """
    digest = hashlib.sha256(str(root).encode()).hexdigest()[:12]
    return f"_flawed_rules_{re.sub(r'\W', '_', root.name)}_{digest}"


def _ensure_rule_package(root: Path, name: str) -> None:
    """Register *root* (a directory with ``__init__.py``) as package *name*, once."""
    if name in sys.modules:
        return
    init = root / "__init__.py"
    spec = importlib.util.spec_from_file_location(
        name, init, submodule_search_locations=[str(root)]
    )
    if spec is None or spec.loader is None:
        raise RuleExecutionError(f"{init}: cannot load rules package")
    package = importlib.util.module_from_spec(spec)
    sys.modules[name] = package
    try:
        spec.loader.exec_module(package)
    except Exception as exc:
        sys.modules.pop(name, None)
        raise RuleExecutionError(f"{init}: import failed: {exc}") from exc


def _load_package_module(
    path: Path,
    root: Path,
    parts: tuple[str, ...],
    rule_search_dirs: tuple[Path, ...],
) -> ModuleType:
    """Import *path* as ``<package>.<dotted parts>`` through the normal import system.

    The import system -- not a hand-rolled ``exec`` -- resolves relative imports and
    parent subpackages, so a rule's ``from .helper import x`` binds to the one module
    registered under that name rather than a second copy. A module already imported
    is returned as is; :func:`invalidate_rule_modules` is how a caller asks for a
    fresh execution after an edit.
    """
    package = _package_name(root)
    fullname = ".".join((package, *parts))
    _ensure_rule_package(root, package)
    if fullname not in sys.modules:
        importlib.invalidate_caches()  # a file created since the last import must be seen
    try:
        return importlib.import_module(fullname)
    except ModuleNotFoundError as exc:
        missing = exc.name or ""
        if missing.startswith(f"{package}."):
            # A relative import named a file the rules package does not have.
            raise RuleExecutionError(
                f"{path}: import failed: no module '{missing[len(package) + 1 :]}' in the "
                f"rules package {root} (check the relative import)"
            ) from exc
        raise RuleExecutionError(_unresolved_helper_message(path, exc, rule_search_dirs)) from exc
    except Exception as exc:
        # The synthetic package name is an implementation detail; show the directory.
        raise RuleExecutionError(
            f"{path}: import failed: {str(exc).replace(package, root.name)}"
        ) from exc


def _module_aliases(path: Path, rule_search_dirs: tuple[Path, ...]) -> tuple[str, ...]:
    """Every ``sys.modules`` name a loaded copy of rule file *path* may live under."""
    names = [_module_name(path)]
    member = _containing_root(path, rule_search_dirs)
    if member is not None:
        root, parts = member
        if path.name == "__init__.py":
            parts = parts[:-1]
        # A sibling's plain ``import helper`` binds a top-level copy (the dir is on sys.path).
        if parts:
            names.append(".".join(parts))
        # Include synthetic aliases even after deletion of a package initializer.
        names.append(".".join((_package_name(root), *parts)))
    return tuple(names)


def _is_rule_module(module: ModuleType, path: Path) -> bool:
    """Whether *module* was loaded from rule file *path* (not a same-named stranger)."""
    origin = getattr(module, "__file__", None)
    if origin is None:
        return False
    try:
        return Path(origin).resolve() == path.resolve()
    except OSError:
        return False


def invalidate_rule_modules(config: ResolvedConfig, paths: Iterable[Path]) -> None:
    """Drop the loaded modules of rule files *paths* so the next load re-executes them.

    Covers each file's package submodule, its flat synthetic module, and the bare
    top-level copy a sibling's ``import helper`` creates (only when that module really
    came from the rule file: a rule named ``json.py`` must not evict the stdlib). The
    submodule is also unbound from its parent package: ``from . import helper``
    consults the parent's attribute *before* ``sys.modules``, so a leftover attribute
    would hand an importer the old module. A module that depends on a dropped one must
    be dropped and reloaded too -- see :func:`rule_reload_order`.
    """
    search_dirs = _user_rule_search_dirs(config)
    for path in paths:
        for name in _module_aliases(path, search_dirs):
            module = sys.modules.get(name)
            if module is None:
                continue
            if name == _module_name(path) or name.startswith("_flawed_rules_"):
                owned = True  # a name only this loader creates
            else:
                owned = _is_rule_module(module, path)
            if not owned:
                continue
            del sys.modules[name]
            parent_name, _, child = name.rpartition(".")
            parent = sys.modules.get(parent_name) if parent_name else None
            if parent is not None and getattr(parent, child, None) is module:
                delattr(parent, child)
        # Bytecode is validated by source mtime (whole seconds) + size, so an edit that
        # keeps the size inside the second of the last compile would re-load the OLD
        # code. Dropping the derived .pyc forces a recompile from source. User rules
        # only: never touch the installed built-in library's bytecode.
        if _containing_root(path, search_dirs) is not None:
            with contextlib.suppress(OSError, NotImplementedError, ValueError):
                Path(importlib.util.cache_from_source(str(path))).unlink(missing_ok=True)
    importlib.invalidate_caches()


def _direct_rule_imports(
    path: Path,
    parts: tuple[str, ...],
    modules: dict[tuple[str, ...], Path],
) -> set[Path]:
    """Rule files (keys of *modules*) that *path* imports, found from its AST.

    Resolves ``from .x import y`` / ``from . import x`` / ``from ..x import y`` against
    the file's package position, and absolute ``import x`` / ``from x import y``
    against the rules root (which is on ``sys.path``). A name imported from a module
    may itself be a submodule, so both ``x`` and ``x.y`` are candidates. Imports
    anywhere in the file count (a lazy import inside a function is still a dependency).
    Unparseable source yields no edges; the caller's own change detection retries it.
    For a package's ``__init__.py`` *parts* are the package's own (see :func:`_module_map`).
    """
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, ValueError):
        return set()
    package_parts = parts if path.name == "__init__.py" else parts[:-1]
    candidates: list[tuple[str, ...]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            candidates.extend(tuple(alias.name.split(".")) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                up = node.level - 1
                if up > len(package_parts):
                    continue
                base = package_parts[: len(package_parts) - up]
            else:
                base = ()
            target = (*base, *(node.module.split(".") if node.module else ()))
            if node.module:
                candidates.append(target)
            candidates.extend((*target, alias.name) for alias in node.names if alias.name != "*")
    found: set[Path] = set()
    for candidate in candidates:
        # ``import a.b.c`` loads a, a.b and a.b.c: each prefix that is a rule file counts.
        for end in range(1, len(candidate) + 1):
            hit = modules.get(candidate[:end])
            if hit is not None and hit != path:
                found.add(hit)
    return found


def _module_map(
    files: Iterable[Path], search_dirs: tuple[Path, ...]
) -> tuple[dict[Path, tuple[Path, tuple[str, ...]]], dict[Path, dict[tuple[str, ...], Path]]]:
    """Locate *files* under the user rules dirs: ``(located, importable)``.

    ``located`` maps each file to ``(root, parts)`` -- a package's ``__init__.py`` gets
    the package's own parts -- and ``importable`` maps, per root, the dotted parts an
    ``import`` statement can name to the file that provides them.
    """
    located: dict[Path, tuple[Path, tuple[str, ...]]] = {}
    importable: dict[Path, dict[tuple[str, ...], Path]] = {}
    for file in files:
        path = file.resolve()
        member = _containing_root(path, search_dirs, importable_only=False)
        if member is None:
            continue
        root, parts = member
        if path.name == "__init__.py":
            parts = parts[:-1]
        located[path] = (root, parts)
        if parts and _is_importable(parts):
            importable.setdefault(root, {})[parts] = path
    return located, importable


class RuleImportGraph:
    """One import-phase snapshot of user rule files with lazily memoized import edges.

    Lists the roots and builds the module map once. Each visited source is parsed
    at most once, on first use; create a new graph to observe subsequent edits.
    """

    def __init__(self, config: ResolvedConfig) -> None:
        search_dirs = _user_rule_search_dirs(config)
        files = [
            found.resolve()
            for search_dir in search_dirs
            if search_dir.is_dir()
            for found in iter_python_source_files(search_dir)
        ]
        self._located, self._importable = _module_map(files, search_dirs)
        self._imports: dict[Path, set[Path]] = {}

    def _dependencies(self, path: Path) -> set[Path]:
        if path not in self._imports:
            root, parts = self._located[path]
            dependencies = _direct_rule_imports(path, parts, self._importable.get(root, {}))
            if (root / "__init__.py") in self._located:
                enclosing = len(parts) if path.name == "__init__.py" else len(parts) - 1
                dependencies.add(root / "__init__.py")
                dependencies.update(
                    root.joinpath(*parts[:depth]) / "__init__.py"
                    for depth in range(1, enclosing + 1)
                )
            self._imports[path] = dependencies
        return self._imports[path]

    def closure(self, path: Path) -> tuple[Path, ...]:
        """Sorted transitive dependencies, excluding *path*; empty outside user roots."""
        start = path.resolve()
        if start not in self._located:
            return ()
        seen = {start}
        frontier = [start]
        while frontier:
            current = frontier.pop()
            for dependency in self._dependencies(current):
                if dependency in self._located and dependency not in seen:
                    seen.add(dependency)
                    frontier.append(dependency)
        return tuple(sorted(seen - {start}))


def rule_import_closure(config: ResolvedConfig, path: Path) -> tuple[Path, ...]:
    """Every file under the user rules dirs that rule file *path* (transitively) imports.

    The result excludes *path* and is sorted. It is the dependency side of the graph
    :func:`rule_reload_order` walks the other way, and it is built from *all* Python
    files under the user rules dirs, so ``_``-prefixed helpers and package
    ``__init__.py`` files count. A package member also depends on the ``__init__.py``
    of every package that encloses it (importing it runs them). Empty for a file
    outside the user rules dirs -- built-in rules have no closure -- and stateless on
    purpose: it re-reads the sources each call, so an edited dependency or a changed
    import is always seen. Imports resolving only against another rules root are
    not tracked.
    """
    return RuleImportGraph(config).closure(path)


def _rule_file_hash(path: Path) -> str:
    """SHA-256 of source bytes, or the uncacheable sentinel if unreadable."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return UNCACHEABLE_CODE_HASH


def rule_code_hash(graph: RuleImportGraph, path: Path) -> str:
    """Content-only cache identity for a rule and its statically resolved closure.

    An import-free rule keeps its historical file-only hash. Closure contents are
    sorted by hash, not path, so relocating a pack leaves its identity unchanged.
    """
    try:
        own = _rule_file_hash(path)
        if own == UNCACHEABLE_CODE_HASH:
            return UNCACHEABLE_CODE_HASH
        dependencies = graph.closure(path)
        if not dependencies:
            return own
        parts = (own, *sorted(_rule_file_hash(dependency) for dependency in dependencies))
        if UNCACHEABLE_CODE_HASH in parts:
            return UNCACHEABLE_CODE_HASH
        return hashlib.sha256("\0".join(parts).encode()).hexdigest()
    except OSError:
        return UNCACHEABLE_CODE_HASH


def _rule_code_hashes(
    config: ResolvedConfig,
    entries: Iterable[RuleEntry],
    *,
    graph: RuleImportGraph | None = None,
) -> dict[Path, str]:
    """Capture all candidate identities with one graph, failing closed on I/O."""
    entries = tuple(entries)
    if graph is None:
        try:
            graph = RuleImportGraph(config)
        except OSError:
            return {entry.path: UNCACHEABLE_CODE_HASH for entry in entries}
    return {entry.path: rule_code_hash(graph, entry.path) for entry in entries}


def invalidate_rule_closures(
    config: ResolvedConfig, paths: Iterable[Path], *, graph: RuleImportGraph | None = None
) -> None:
    """Invalidate *paths* and all their user-rule dependencies in one pass."""
    expanded = set(paths)
    try:
        if graph is None:
            graph = RuleImportGraph(config)
        for path in tuple(expanded):
            expanded.update(graph.closure(path))
    except OSError:
        # The subsequent import reports unreadable source; still drop known modules.
        pass
    invalidate_rule_modules(config, sorted(expanded))


def rule_reload_order(
    config: ResolvedConfig, entries: Iterable[RuleEntry], changed: Iterable[Path]
) -> tuple[Path, ...]:
    """*changed* rule files plus everything that imports them, dependencies first.

    A rule that imported a helper from an edited rule still holds the old helper
    objects until it is re-executed, so a reload pass must widen from "the files
    whose bytes changed" to their transitive importers. Returns resolved paths in an
    order where every file follows the files it imports (ties and import cycles fall
    back to path order), so reloading in that order re-binds each importer to the
    already-fresh module. Only files in *entries* take part; builtin rules and files
    outside a user rules dir are never dependents.
    """
    search_dirs = _user_rule_search_dirs(config)
    located, by_root = _module_map((entry.path for entry in entries), search_dirs)
    imports = {
        path: _direct_rule_imports(path, parts, by_root.get(root, {}))
        for path, (root, parts) in located.items()
    }
    importers: dict[Path, set[Path]] = {path: set() for path in imports}
    for importer, dependencies in imports.items():
        for dependency in dependencies:
            importers[dependency].add(importer)

    affected: set[Path] = set()
    frontier = [path.resolve() for path in changed if path.resolve() in imports]
    while frontier:
        path = frontier.pop()
        if path in affected:
            continue
        affected.add(path)
        frontier.extend(importers[path])

    # Kahn's algorithm over the affected subgraph, dependencies first.
    order: list[Path] = []
    pending = {path: imports[path] & affected for path in affected}
    while pending:
        ready = sorted(path for path, deps in pending.items() if not deps)
        if not ready:  # an import cycle: break it deterministically
            ready = [min(pending)]
        for path in ready:
            del pending[path]
            order.append(path)
        for deps in pending.values():
            deps.difference_update(ready)
    return tuple(order)


def _unresolved_helper_message(
    path: Path, exc: ModuleNotFoundError, rule_search_dirs: tuple[Path, ...]
) -> str:
    """Actionable message for a rule whose import didn't resolve.

    The common cause is a ``--rules-dir`` root mismatch: a shared helper package
    (e.g. ``_lib`` / ``_shared``) is importable only when it sits *directly*
    under a directory passed as ``--rules-dir`` — that root is placed on
    ``sys.path`` and rules may be nested in subdirectories below it. Pointing
    ``--rules-dir`` at a *subdirectory* of the pack, or at a sibling of the
    helper, leaves the helper off ``sys.path`` and the import fails here. A bare
    ``No module named 'X'`` gave no hint of that layout rule; this does.
    """
    missing = exc.name or "the imported module"
    roots = ", ".join(str(d) for d in rule_search_dirs) if rule_search_dirs else "(none)"
    return (
        f"{path}: import failed: No module named '{missing}'. "
        f"'{missing}' resolves only when it is a package/module directly under a "
        f"--rules-dir root (that root is on sys.path; rules may be nested below it). "
        f"Current rule root(s): {roots}. "
        f"If '{missing}' is a shared helper living in a parent directory, point "
        f"--rules-dir at THAT directory, not a subdirectory of it. "
        f"If it is a third-party package, install it into the environment."
    )


def _user_rule_search_dirs(config: ResolvedConfig) -> tuple[Path, ...]:
    """The non-builtin ``--rules-dir`` roots — each placed on ``sys.path``.

    Used to make an unresolved-import error actionable by naming the roots a
    helper package would have to sit directly under.
    """
    builtin_dirs = {_builtin_rules_dir().resolve(), _smoke_rules_dir().resolve()}
    return tuple(d for d in _rule_search_dirs(config) if d.resolve() not in builtin_dirs)


def _module_detectors(module: ModuleType, path: Path) -> tuple[RuleDetector, ...]:
    detectors: list[RuleDetector] = []
    for attr_name in sorted(dir(module)):
        candidate = getattr(module, attr_name)
        rule_id = getattr(candidate, "__detector_name__", None)
        if callable(candidate) and isinstance(rule_id, str):
            detectors.append(
                RuleDetector(
                    rule_id=rule_id,
                    path=path,
                    function=cast("RuleFunction", candidate),
                )
            )
    return tuple(detectors)


def _module_name(path: Path) -> str:
    digest = hashlib.sha256(str(path).encode()).hexdigest()[:12]
    safe_stem = path.stem.replace("-", "_")
    return f"_flawed_cli_rule_{safe_stem}_{digest}"


def _normalize_rule_sep(value: str) -> str:
    """Canonicalize rule separators so ``-`` and ``_`` are interchangeable in filters.

    Rule filenames use underscores (``request_inputs``) while
    ``@detector(...)`` ids use hyphens (``request-inputs``).
    A user naturally copies the filename stem into ``-i``/``--include``; without
    this normalization the glob would never bridge the separator and the rule would
    be silently dropped (FLAW-122). Glob metacharacters (``*?[]``) are unaffected.
    """
    return value.replace("_", "-")


def _rule_file_might_match(stem: str, config: ResolvedConfig) -> bool:
    # Matching is separator-insensitive (see _normalize_rule_sep), so the file-stem
    # prefilter is a single normalized check.
    return _rule_id_matches(stem, config)


@lru_cache(maxsize=1)
def _normalized_smoke_ids() -> frozenset[str]:
    """Smoke manifest ids in canonical (separator-insensitive) form, computed once."""
    from flawed._rules_smoke import SMOKE_RULE_IDS

    return frozenset(_normalize_rule_sep(rule_id) for rule_id in SMOKE_RULE_IDS)


def _smoke_active(config: ResolvedConfig) -> bool:
    """True when the ``"smoke"`` token selects the curated manifest for this scan."""
    return any(
        raw_path == "smoke"
        for raw_path in resolve_paths(config.rules.paths, config.rules.base_dir)
    )


# A single ``-i``/``-e`` value may bundle several patterns: ``-i endpoints,value-flow`` or
# ``-i "endpoints value-flow"``. Splitting on commas and whitespace makes one option value behave
# like the option repeated, and — because both include and exclude flow through this
# helper — keeps ``-i`` and ``-e`` symmetric (FLAW-178).
_SELECTOR_SPLIT = re.compile(r"[,\s]+")


def _expand_selectors(patterns: Iterable[str]) -> list[str]:
    expanded: list[str] = []
    for pattern in patterns:
        expanded.extend(token for token in _SELECTOR_SPLIT.split(pattern) if token)
    return expanded


def _selector_matches(canonical: str, pattern: str) -> bool:
    """Does normalized rule id *canonical* satisfy a single include/exclude *pattern*?

    A pattern carrying glob metacharacters (``*?[``) keeps fnmatch semantics. A bare
    token additionally matches as a *stem*: it selects any id that extends it at a
    separator boundary, so ``value`` selects ``value-flow`` — while
    ``val`` does not, because the boundary is a literal ``-``. Without the stem arm,
    fnmatch demands the whole id and a stem silently selects nothing (FLAW-178).
    """
    normalized = _normalize_rule_sep(pattern)
    if fnmatch.fnmatchcase(canonical, normalized):
        return True
    if any(ch in normalized for ch in "*?["):
        return False
    return canonical.startswith(f"{normalized}-")


def _rule_id_matches(rule_id: str, config: ResolvedConfig) -> bool:
    rules = config.rules
    canonical = _normalize_rule_sep(rule_id)
    # Smoke restricts the (otherwise full) built-in library to the curated
    # manifest ids (FLAW-158). Applied before the user include/exclude filters so
    # `--smoke -i <pat>` narrows *within* the smoke set, exactly as a separate
    # smoke directory used to.
    if _smoke_active(config) and canonical not in _normalized_smoke_ids():
        return False
    includes = _expand_selectors(rules.include or ("*",))
    if not any(_selector_matches(canonical, p) for p in includes):
        return False
    if rules.include_regex and not _matches_any_regex(rule_id, rules.include_regex):
        return False
    if any(_selector_matches(canonical, p) for p in _expand_selectors(rules.exclude)):
        return False
    return not _matches_any_regex(rule_id, rules.exclude_regex)


def _matches_any_regex(rule_id: str, patterns: tuple[str, ...]) -> bool:
    for pattern in patterns:
        try:
            if re.search(pattern, rule_id):
                return True
        except re.error as exc:
            raise RuleExecutionError(f"invalid rule regex {pattern!r}: {exc}") from exc
    return False


def _builtin_rules_dir() -> Path:
    from flawed._rules import builtin_rules_dir

    return builtin_rules_dir()


def _smoke_rules_dir() -> Path:
    from flawed._rules_smoke import smoke_rules_dir

    return smoke_rules_dir()


def smoke_rule_count() -> int:
    """Size of the ``--smoke`` set (fast; for the dashboard).

    Reads the curated id-manifest directly (FLAW-158) rather than walking a
    directory, so the count cannot drift from what a smoke scan actually runs.
    """
    from flawed._rules_smoke import SMOKE_RULE_IDS

    return len(SMOKE_RULE_IDS)


def _project_root() -> Path:
    return Path(__file__).resolve().parents[3]
