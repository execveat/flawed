"""``flawed shell`` — a live-model REPL for authoring and iterating on rules.

The counterpart to ``flawed explore``. Where ``explore`` combs a *finished*
scan document (a post-mortem over a serialized ``FindingCollection``), ``shell``
opens the *live* semantic model of a repo and drops you into an interactive
session with everything a rule author touches already bound: the ``repo`` view,
the rules currently loaded (built-ins, or your ``--rules-dir``), the findings
they produce, and the selector namespaces. It is the single surface for the
whole authoring loop — open → run → inspect a finding → read its source → tweak
a rule → re-run — without leaving the prompt.

Why this exists (FLAW-381): the model is only useful interactively if opening
it is cheap, and FLAW-378 made ``open_repo`` consume the CLI's on-disk caches, so
a repo a ``flawed scan`` already touched opens in roughly CLI-warm time. A Python
*script* was once argued to be a sufficient interface; that rested on the premise
that ``open_repo`` from a fresh process was cheap, which measurement refuted
(28.5s on a 24k-LOC repo). With the warm path in place, a first-class REPL door
is the ergonomic payoff.

Design:

* **Testable core, thin shell.** All the assembly — resolve config, load rules,
  run them, build the namespace + banner — is pure/injectable
  (:func:`open_shell_session`, :func:`build_namespace`); only :func:`run_shell`
  and :func:`_launch` touch IPython or a TTY. The namespace-builder is unit-tested
  by injecting a repo view from committed L1 artifacts, so tests never call
  ``build_index`` (the test-suite convention).
* **One consistent findings type.** ``findings`` is the *same*
  :class:`~flawed.findings.FindingCollection` ``explore`` binds — the live
  ``RuleFinding`` objects are serialized through the CLI's own ``--json`` encoder
  (:func:`flawed._cli.output._finding_to_dict`) and re-parsed by the public
  :func:`flawed.findings.load_findings`, so ``findings.count_by(...)`` /
  ``.by_rule(...)`` / ``[0].detail()`` behave identically across both commands.
* **Fast launch, explicit re-run.** ``run()`` is bound as a zero-arg callable
  that re-runs the loaded detectors against the live ``repo`` and returns a fresh
  collection; ``--no-run`` skips the initial evaluation entirely (for a large
  repo where you want the prompt first). In-session ``%rerun`` magic re-runs
  only *changed* rule files through the per-detector cache;
  :class:`RerunEngine` in this module is the engine behind it.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from flawed._cli.explore import make_show
from flawed._cli.output import _finding_to_dict
from flawed._cli.rules import (
    RuleDetector,
    RuleEntry,
    RuleExecutionError,
    RuleFinding,
    RuleImportGraph,
    discover_rule_files,
    invalidate_rule_closures,
    invalidate_rule_modules,
    load_configured_detectors,
    rule_reload_order,
    run_detectors,
)
from flawed._session import open_repo_view
from flawed.findings import FindingCollection, load_findings
from flawed.severity import Severity

if TYPE_CHECKING:
    from collections.abc import Sequence

    from flawed._config.schema import ResolvedConfig
    from flawed.repo import RepoView


@dataclass(frozen=True)
class ShellSession:
    """Everything needed to launch (or test) a shell, minus the launch itself.

    ``namespace`` is the mapping bound into the REPL; ``banner`` is the text shown
    on entry. Kept as data so :func:`build_namespace` is a pure function testable
    without IPython or a TTY. ``rerun`` is the engine backing the ``%rerun`` magic
    (``None`` only when built by a test that doesn't exercise it).
    """

    namespace: dict[str, object]
    banner: str
    rerun: RerunEngine | None = None


def build_shell_config(
    target: Path,
    rules_dirs: Sequence[Path],
    *,
    config_path: Path | None = None,
    data_dir: Path | None = None,
    smoke: bool = False,
) -> ResolvedConfig:
    """Resolve config for *target*, applying the shell's rule-source overrides.

    Only the overrides the shell actually exposes are applied (rule directories /
    ``--smoke`` / ``--data-dir``); providers and include/exclude filters keep
    their resolved defaults. Uses :func:`dataclasses.replace` on the frozen
    config rather than the CLI's private override helper, so the shell stays
    decoupled from ``app`` command wiring.
    """
    from flawed._config import load_config
    from flawed._config.match import apply_overrides
    from flawed._config.paths import RepoIdentity
    from flawed._config.schema import RuleConfig

    config = load_config(config_path=config_path, repo_path=target)
    if data_dir is not None:
        config = dataclasses.replace(config, data_dir=data_dir.expanduser().resolve())
    config = apply_overrides(config, RepoIdentity.from_path(target))

    rules = config.rules
    if rules_dirs:
        config = dataclasses.replace(
            config,
            rules=RuleConfig(
                base_dir=None,
                paths=tuple(rules_dirs),
                include=rules.include,
                exclude=rules.exclude,
                include_regex=rules.include_regex,
                exclude_regex=rules.exclude_regex,
            ),
        )
    elif smoke:
        config = dataclasses.replace(
            config, rules=dataclasses.replace(rules, base_dir=rules.base_dir, paths=("smoke",))
        )
    return config


@dataclass(frozen=True)
class RuleLoadOutcome:
    """What a shell start-up (or ``%rerun``) load produced: detectors plus failed files.

    ``errors`` pairs each rule file that could not be imported (or run) with its
    message -- the same ``(path, message)`` shape :class:`RerunResult` reports -- so a
    broken rule is *reported, not fatal* at start-up exactly as it is on ``%rerun``.
    ``closure_hashes`` captures source before any import, for race-safe seeding.
    """

    detectors: tuple[RuleDetector, ...]
    errors: tuple[tuple[Path, str], ...]
    closure_hashes: dict[Path, dict[Path, str]] | None = dataclasses.field(
        default=None, compare=False, repr=False
    )


def load_shell_detectors(config: ResolvedConfig) -> RuleLoadOutcome:
    """Discover and import the detectors a shell for *config* should run.

    Files are imported one at a time and a file that fails to import is recorded in
    ``errors`` instead of aborting the load, so one broken rule never costs the
    author the whole shell (``flawed scan`` keeps its fail-closed behaviour; this is
    the interactive loop, where the fix-and-``%rerun`` path must stay reachable).
    """
    for pattern in (*config.rules.include_regex, *config.rules.exclude_regex):
        try:  # a bad filter is one config error, not a failure of every rule file
            re.compile(pattern)
        except re.error as exc:
            raise RuleExecutionError(f"invalid rule regex {pattern!r}: {exc}") from exc
    detectors: list[RuleDetector] = []
    errors: list[tuple[Path, str]] = []
    entries = discover_rule_files(config)
    graph = RuleImportGraph(config)
    closure_hashes = {
        _rule_file_key(entry.path): _rule_closure_hashes(graph, entry.path) for entry in entries
    }
    # A shell start-up always executes the files as they are now: a module cached by an
    # earlier session in this process (tests, a notebook re-opening a pack) would
    # otherwise be reused for a package rules dir.
    invalidate_rule_closures(config, [entry.path for entry in entries], graph=graph)
    for entry in entries:
        try:
            detectors.extend(load_configured_detectors(config, [entry], fresh=False))
        except RuleExecutionError as exc:
            errors.append((entry.path, str(exc)))
    return RuleLoadOutcome(tuple(detectors), tuple(errors), closure_hashes)


def _run_detectors_isolated(
    repo: RepoView, detectors: Sequence[RuleDetector]
) -> tuple[tuple[RuleFinding, ...], tuple[tuple[Path, str], ...]]:
    """Run detectors file by file; a file whose detector raises is reported, not fatal."""
    by_file: dict[Path, list[RuleDetector]] = {}
    for det in detectors:
        by_file.setdefault(_rule_file_key(det.path), []).append(det)
    findings: list[RuleFinding] = []
    errors: list[tuple[Path, str]] = []
    for key, dets in by_file.items():
        try:
            findings.extend(run_detectors(repo, dets))
        except RuleExecutionError as exc:
            errors.append((key, str(exc)))
    return tuple(findings), tuple(errors)


def collection_from_rule_findings(rule_findings: Sequence[RuleFinding]) -> FindingCollection:
    """Convert live ``RuleFinding`` objects into a serialized ``FindingCollection``.

    Routes through the CLI's own ``--json`` encoder and the public
    :func:`load_findings` parser (via a short-lived temp file) so the shell's
    ``findings`` are byte-for-byte the collection ``flawed scan --json | flawed
    explore`` would present — no bespoke live-object collection to drift.
    """
    if not rule_findings:
        return FindingCollection(())
    document = {"findings": [_finding_to_dict(rf) for rf in rule_findings]}
    fd, tmp_name = tempfile.mkstemp(suffix=".flawed.json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(document, handle)
        return load_findings(tmp_name)
    finally:
        Path(tmp_name).unlink()


def _rule_file_key(path: Path) -> Path:
    """Stable identity for a rule file across discovery passes."""
    return path.resolve() if path.exists() else path.absolute()


def _rule_file_signature(path: Path) -> str:
    """Content hash of a rule file — the change signal that drives ``%rerun``.

    Content-based (not mtime) so an editor touch without a real edit is a no-op
    and a real edit is always caught regardless of timestamp resolution. A file
    that vanished hashes to a sentinel, so it reads as "changed" and its
    detectors are dropped on the next pass.
    """
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return "<missing>"


def _rule_closure_hashes(graph: RuleImportGraph, path: Path) -> dict[Path, str]:
    """Content hashes for the rule itself and every statically resolved dependency."""
    return {file: _rule_file_signature(file) for file in (path, *graph.closure(path))}


def _closure_signature(hashes: dict[Path, str]) -> str:
    """Digest paths as well as contents so a changed dependency set is visible."""
    material = "\0".join(
        part for path, digest in sorted(hashes.items()) for part in (str(path), digest)
    )
    return hashlib.sha256(material.encode()).hexdigest()


@dataclass
class _FileState:
    """Per-rule-file state the rerun engine carries between passes."""

    signature: str
    hashes: dict[Path, str]
    detectors: tuple[RuleDetector, ...]
    findings: tuple[RuleFinding, ...]


@dataclass(frozen=True)
class RerunResult:
    """Outcome of one ``%rerun`` pass — what changed, and the fresh collection."""

    findings: FindingCollection
    reran: tuple[str, ...]
    removed: tuple[str, ...]
    errors: tuple[tuple[Path, str], ...]
    before: int
    after: int
    seconds: float

    def summary(self) -> str:
        """One-line (plus per-error) delta for the interactive prompt."""
        if not self.reran and not self.removed:
            head = "%rerun: no rule files changed" if not self.errors else "%rerun: nothing re-ran"
        else:
            parts: list[str] = []
            if self.reran:
                parts.append(f"re-ran {', '.join(self.reran)}")
            if self.removed:
                parts.append(f"dropped {', '.join(self.removed)}")
            head = "%rerun: " + "; ".join(parts)
        lines = [f"{head}  ·  {self.before} → {self.after} findings ({self.seconds:.2f}s)"]
        lines.extend(f"  ⚠ {path.name}: {message}" for path, message in self.errors)
        return "\n".join(lines)


class RerunEngine:
    """Re-discovers a shell's rule dirs and re-runs only the changed rule files.

    The per-detector *disk* cache (``result_cache``) is a pipeline concern; the
    shell runs detectors in-process, so the "only affected detectors" behavior
    lives here. Each rule file carries a content signature covering its static
    import closure, including underscore helpers and package initializers. A
    ``%rerun`` reloads affected files and their importers, dependencies first (see
    :func:`rule_reload_order`), preserves prior findings for the rest, and drops
    findings for deleted files. Dynamic imports, data files, and dependencies
    resolving outside the importing file's own rules root are not tracked.

    A rule file that fails to import/execute mid-edit (a transient syntax error,
    a raising rule) is *reported, not fatal*: its prior findings and old
    signature are kept, so the next ``%rerun`` retries it. The authoring loop
    must survive a broken rule -- including one that never loaded: a file that
    failed at shell start-up has no prior state, so it is retried on every
    ``%rerun`` until it loads.
    """

    def __init__(
        self,
        repo: RepoView,
        config: ResolvedConfig,
        rules_dirs: Sequence[Path],
    ) -> None:
        self._repo = repo
        self._config = config
        self._rules_dirs = tuple(rules_dirs)
        self._files: dict[Path, _FileState] = {}
        # Shared modules keep one identity across new/retrying importers. Only a
        # successful reload advances the record of which source was loaded.
        self._loaded_hashes: dict[Path, str] = {}

    def seed(
        self,
        detectors: Sequence[RuleDetector],
        findings: Sequence[RuleFinding],
        *,
        evaluated: bool,
        failed: Sequence[Path] = (),
        closure_hashes: dict[Path, dict[Path, str]] | None = None,
    ) -> None:
        """Record the initial run so the first ``%rerun`` is a true diff.

        With ``evaluated=False`` (``--no-run``) nothing is recorded, so the first
        ``%rerun`` runs every discovered rule. Files in ``failed`` (they could not be
        imported or run at start-up) are left unrecorded for the same reason: the first
        ``%rerun`` retries them whether or not they were edited.
        Use the loader's pre-import ``closure_hashes`` so edits during startup
        remain visible; only callers without a snapshot hash at seed time.
        """
        if not evaluated:
            return
        if closure_hashes is None:
            graph = RuleImportGraph(self._config)
            closure_hashes = {
                _rule_file_key(entry.path): _rule_closure_hashes(graph, entry.path)
                for entry in discover_rule_files(self._config)
            }
        failed_keys = {_rule_file_key(path) for path in failed}
        dets_by_file: dict[Path, list[RuleDetector]] = {}
        for det in detectors:
            dets_by_file.setdefault(_rule_file_key(det.path), []).append(det)
        finds_by_file: dict[Path, list[RuleFinding]] = {}
        for rf in findings:
            finds_by_file.setdefault(_rule_file_key(rf.rule_path), []).append(rf)
        for key, snapshot in closure_hashes.items():
            if key in failed_keys:
                continue
            hashes = dict(snapshot)
            self._files[key] = _FileState(
                signature=_closure_signature(hashes),
                hashes=hashes,
                detectors=tuple(dets_by_file.get(key, ())),
                findings=tuple(finds_by_file.get(key, ())),
            )
            self._loaded_hashes.update(hashes)

    @property
    def detectors(self) -> tuple[RuleDetector, ...]:
        """Currently-loaded detectors across all tracked files."""
        return tuple(det for state in self._files.values() for det in state.detectors)

    def _collection(self) -> FindingCollection:
        return collection_from_rule_findings(
            [rf for state in self._files.values() for rf in state.findings]
        )

    def rerun(self) -> RerunResult:
        """Reload changed rule files and their importers, re-run them, return the delta.

        A file is *changed* when its own or its static import closure's bytes differ
        from the last good run (or it is new or failed last time). Helpers and package
        initializers are tracked, but dynamic imports, data files, and dependencies
        outside the importing file's own rules root are not. Importers reload
        dependencies-first so each re-binds to
        fresh code. A failed run retains its old hashes and findings for retry.
        """
        start = time.perf_counter()
        before = sum(len(state.findings) for state in self._files.values())
        discovered = {_rule_file_key(e.path): e for e in discover_rule_files(self._config)}
        graph = RuleImportGraph(self._config)
        hashes = {key: _rule_closure_hashes(graph, key) for key in discovered}
        signatures = {key: _closure_signature(values) for key, values in hashes.items()}

        changed = [
            key
            for key in discovered
            if (existing := self._files.get(key)) is None or existing.signature != signatures[key]
        ]
        # A deleted file changes its importers too: they still hold its old code, and
        # on the next start they would fail to import. Keep it in the graph (it has
        # no outgoing edges) so they are found, reloaded, and report that failure.
        deleted = [key for key in self._files if key not in discovered]
        changed.extend(deleted)
        graph_entries = [*discovered.values(), *(RuleEntry(key.stem, key) for key in deleted)]
        reload_order = rule_reload_order(self._config, graph_entries, changed) if changed else ()
        stale_files: set[Path] = set(reload_order)
        candidates: set[Path] = set()
        for key in changed:
            old = self._files[key].hashes if key in self._files else {}
            new = hashes.get(key, {})
            candidates.update(old.keys() | new.keys())
        for path in candidates:
            current = _rule_file_signature(path)
            if current == "<missing>" or current != self._loaded_hashes.get(path):
                stale_files.add(path)
        # An unchanged intermediary helper can still hold stale imported objects.
        # Reload it too, not just the edited dependency and the discovered rule.
        for key in reload_order:
            for path in hashes.get(key, {}):
                if stale_files.intersection(graph.closure(path)):
                    stale_files.add(path)
        invalidate_rule_modules(self._config, sorted(stale_files))

        reran: list[str] = []
        errors: list[tuple[Path, str]] = []
        for key in reload_order:
            if key not in discovered:
                continue  # deleted: dropped below, its modules are already invalidated
            entry = discovered[key]
            try:
                detectors = load_configured_detectors(self._config, [entry], fresh=False)
                findings = run_detectors(self._repo, detectors)
            except RuleExecutionError as exc:
                # Keep old state AND old signature so the next %rerun retries.
                errors.append((entry.path, str(exc)))
                continue
            self._files[key] = _FileState(signatures[key], hashes[key], detectors, findings)
            self._loaded_hashes.update(hashes[key])
            reran.extend(det.rule_id for det in detectors)

        removed: list[str] = []
        for key in list(self._files):
            if key not in discovered:
                dropped = self._files.pop(key)
                removed.extend(sorted({det.rule_id for det in dropped.detectors}))
                invalidate_rule_modules(self._config, [key])

        collection = self._collection()
        return RerunResult(
            findings=collection,
            reran=tuple(reran),
            removed=tuple(removed),
            errors=tuple(errors),
            before=before,
            after=len(collection),
            seconds=time.perf_counter() - start,
        )


def _rules_line(detectors: Sequence[RuleDetector], rules_dirs: Sequence[Path]) -> str:
    n = len(detectors)
    noun = "detector" if n == 1 else "detectors"
    if rules_dirs:
        where = ", ".join(str(d) for d in rules_dirs)
        return f"{n} {noun} from --rules-dir ({where})"
    return f"{n} built-in {noun}"


def build_namespace(
    repo: RepoView,
    detectors: Sequence[RuleDetector],
    findings: FindingCollection,
    *,
    target: Path,
    rules_dirs: Sequence[Path],
    open_seconds: float,
    run_seconds: float | None,
    rerun_engine: RerunEngine | None = None,
    rule_errors: Sequence[tuple[Path, str]] = (),
) -> ShellSession:
    """Assemble the REPL namespace and banner. Pure — no I/O, no launch.

    The single place that decides what a rule author finds pre-bound, so the
    contract is unit-testable and stable. ``run_seconds`` is ``None`` when the
    initial evaluation was skipped (``--no-run``). ``rerun_engine`` backs the
    ``%rerun`` magic (registered at launch); when present it is advertised in the
    banner. ``rule_errors`` lists rule files that failed to import or run at start-up;
    the banner reports them (a broken rule is reported, never fatal) and points at
    ``%rerun`` as the way to retry once fixed.
    """
    import flawed
    from flawed import checks, effects, inputs, route

    detectors = tuple(detectors)

    def run() -> FindingCollection:
        """Re-run the loaded detectors against the live model → FindingCollection."""
        return collection_from_rule_findings(run_detectors(repo, detectors))

    namespace: dict[str, object] = {
        "repo": repo,
        "findings": findings,
        "rules": detectors,
        "run": run,
        "show": make_show(target),
        "flawed": flawed,
        "Severity": Severity,
        "open_repo": flawed.open_repo,
        "load_findings": load_findings,
        "FindingCollection": FindingCollection,
        "inputs": inputs,
        "effects": effects,
        "checks": checks,
        "route": route,
    }

    route_count = len(repo.routes)
    fn_count = len(repo.functions)
    rules_line = _rules_line(detectors, rules_dirs)
    timing = f"model opened in {open_seconds:.1f}s"
    if run_seconds is not None:
        timing += f" · {len(findings)} findings from {rules_line} in {run_seconds:.1f}s"
    else:
        timing += f" · {rules_line} loaded (run not yet evaluated)"

    findings_hint = (
        f"FindingCollection ({len(findings)}) — .by_rule(id), .min_severity('high'), "
        ".count_by('rule_id'), [0].detail()"
        if run_seconds is not None
        else "empty — call run() to evaluate the loaded rules"
    )

    lines = [
        f"flawed shell — {target.name}  ({route_count} routes, {fn_count} functions)",
        timing,
        "",
        "  repo       the live model — repo.routes, repo.functions,",
        "             repo.routes.with_path('/login'); a route/finding has .source(context=N)",
        f"  findings   {findings_hint}",
        "  rules      loaded detectors — [r.rule_id for r in rules]",
        "  run()      re-run all rules against repo → FindingCollection  (findings = run())",
        "  show(f)    source-context listing, e.g. show(findings.min_severity('high'))",
    ]
    if rerun_engine is not None:
        lines.append(
            "  %rerun     reload edited rule files & re-run only changed detectors "
            "(updates findings)"
        )
    if rule_errors:
        noun = "file" if len(rule_errors) == 1 else "files"
        lines += ["", f"⚠ {len(rule_errors)} rule {noun} failed to load or run (shell is up):"]
        lines.extend(f"  ⚠ {path.name}: {message}" for path, message in rule_errors)
        if rerun_engine is not None:
            lines.append("  fix the file(s), then %rerun retries them")
    lines += [
        "",
        "  flawed.*   the rule API   ·   inputs effects checks route  — selector namespaces",
        "  Severity · open_repo · load_findings · FindingCollection",
        "",
        "Ctrl-D to exit.",
    ]
    banner = "\n".join(lines)
    return ShellSession(namespace=namespace, banner=banner, rerun=rerun_engine)


def open_shell_session(
    target: Path,
    rules_dirs: Sequence[Path],
    *,
    config: ResolvedConfig | None = None,
    repo_view: RepoView | None = None,
    run_rules: bool = True,
    config_path: Path | None = None,
    data_dir: Path | None = None,
    smoke: bool = False,
) -> ShellSession:
    """Open *target*, load its rules, optionally run them, and build the session.

    ``config`` and ``repo_view`` are injection seams for tests: injecting
    ``repo_view`` (built from committed L1 artifacts) is what lets the unit test
    exercise the real config→discover→load→namespace path without calling
    ``build_index``. In production both are ``None`` and resolved here — the view
    through the warm-cache path (:func:`flawed._session.open_repo_view`).
    """
    cfg = (
        config
        if config is not None
        else build_shell_config(
            target, rules_dirs, config_path=config_path, data_dir=data_dir, smoke=smoke
        )
    )
    loaded = load_shell_detectors(cfg)
    detectors = loaded.detectors

    open_start = time.perf_counter()
    view = repo_view if repo_view is not None else open_repo_view(target, config=cfg)
    open_seconds = time.perf_counter() - open_start

    findings = FindingCollection(())
    raw_findings: tuple[RuleFinding, ...] = ()
    run_errors: tuple[tuple[Path, str], ...] = ()
    run_seconds: float | None = None
    if run_rules:
        run_start = time.perf_counter()
        raw_findings, run_errors = _run_detectors_isolated(view, detectors)
        findings = collection_from_rule_findings(raw_findings)
        run_seconds = time.perf_counter() - run_start

    rule_errors = (*loaded.errors, *run_errors)
    engine = RerunEngine(view, cfg, rules_dirs)
    engine.seed(
        detectors,
        raw_findings,
        evaluated=run_rules,
        failed=[path for path, _message in rule_errors],
        closure_hashes=loaded.closure_hashes,
    )

    return build_namespace(
        view,
        detectors,
        findings,
        target=target,
        rules_dirs=rules_dirs,
        open_seconds=open_seconds,
        run_seconds=run_seconds,
        rerun_engine=engine,
        rule_errors=rule_errors,
    )


def _install_rerun_magic(shell: object, engine: RerunEngine) -> None:
    """Register ``%rerun`` on *shell*: reload edited rules, refresh bound state.

    Deliberately shadows IPython's built-in ``%rerun`` (which re-executes prior
    *input* lines) — in a rule-authoring shell, "rerun" means re-run the rules,
    which is the dominant action of the whole loop. The magic is a thin wrapper:
    all logic is in :meth:`RerunEngine.rerun`, and it rebinds ``findings`` +
    ``rules`` in the live namespace so a follow-up expression sees fresh values.
    """

    def rerun(line: str) -> None:  # noqa: ARG001 — IPython line-magic signature
        result = engine.rerun()
        user_ns = shell.user_ns  # type: ignore[attr-defined]
        user_ns["findings"] = result.findings
        user_ns["rules"] = engine.detectors
        print(result.summary())

    shell.register_magic_function(  # type: ignore[attr-defined]
        rerun, magic_kind="line", magic_name="rerun"
    )


def _launch(session: ShellSession) -> None:
    """Drop into IPython with the session bound, falling back to the stdlib REPL.

    IPython is a declared dependency, but a defensive fallback keeps ``flawed
    shell`` working on a minimal/partial install rather than crashing — a missing
    optional nicety must never deny access to the model. The banner is printed
    here (IPython's own is suppressed) so the launch needs no ``traitlets``
    config object — one fewer runtime dependency to declare. Building the shell
    instance directly (rather than ``start_ipython``) is what lets us register
    the ``%rerun`` magic before the prompt appears.
    """
    print(session.banner)  # the shell's entry banner
    try:
        from IPython.terminal.interactiveshell import TerminalInteractiveShell
    except ImportError:
        import code

        code.interact(
            banner="(install IPython for tab-completion, highlighting & %rerun)\n",
            local=dict(session.namespace),
            exitmsg="",
        )
        return

    # register_magic_function / mainloop are untyped in IPython's public surface
    # (no stubs), hence the ignore on the mainloop call.
    shell = TerminalInteractiveShell.instance(user_ns=dict(session.namespace))
    if session.rerun is not None:
        _install_rerun_magic(shell, session.rerun)
    shell.mainloop()  # type: ignore[no-untyped-call]


def run_shell(
    target: Path,
    rules_dirs: Sequence[Path],
    *,
    config_path: Path | None = None,
    data_dir: Path | None = None,
    smoke: bool = False,
    run_rules: bool = True,
) -> None:
    """Top-level entry: open the session for *target* and launch the REPL."""
    try:
        session = open_shell_session(
            target,
            rules_dirs,
            run_rules=run_rules,
            config_path=config_path,
            data_dir=data_dir,
            smoke=smoke,
        )
    except RuleExecutionError as exc:
        # Only a rule-FILTER configuration error reaches here (file failures are
        # reported in the banner): exit with the message, not a traceback.
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    _launch(session)
