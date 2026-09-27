# CLI

How to run flawed and read its output — and, past a one-off scan, the surface
for *iterating*. flawed is built for a tight authoring loop: write a rule, run
it, inspect the reconstructed model and the findings, see why something did (or
did not) match, adjust, and re-run — all through one consistent set of verbs.
`scan` runs the pipeline; `routes` and `explore` inspect what it produced;
`shell` opens the live model to author and re-run rules against it without ever
leaving the prompt.

## Running a scan

```bash
flawed scan TARGET        # scan a repository (TARGET is a filesystem path)
flawed scan .             # scan the current directory
flawed .                  # shorthand for `flawed scan .`
```

A scan runs the full pipeline — structural extraction (Layer 1), framework
interpretation (Layer 2), and rule execution (Layer 3) — and prints findings.
The bundled rules (`endpoints`, `request-inputs`, `route-guards`,
`value-flow`, `type-disagreements`) run by default; point `--rules-dir` at your
own rule modules to run those instead.

Findings print to **stdout**; progress and the run summary go to **stderr**, so
`flawed scan TARGET > findings.txt` captures only the findings.

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | no finding at or above `--fail-on` (default: `medium`) |
| `1` | a finding at or above `--fail-on` exists |
| `2` | usage / configuration error |
| `3` | internal / analysis error |
| `124` | a layer or the overall scan timed out |

On scan failure with `--json` or `--sarif`, stdout still carries a parseable
`flawed/error/v1` JSON document (never an empty redirect artifact); stderr
messages and exit codes are unchanged (`3` internal, `124` timeout).

`--fail-on` governs exit `1` independently of what is displayed:

```bash
flawed scan . --fail-on high      # exit 1 only on high+ findings
```

## Choosing which rules run

```bash
flawed scan TARGET --rules-dir ./my_rules   # run your own rule modules instead
flawed scan TARGET --smoke                  # fast curated subset (quick iteration)
flawed rules                                # list the loaded rules
flawed scan TARGET -i "value-*"             # only rules whose id matches a glob
flawed scan TARGET -e endpoints             # exclude rules by glob
flawed scan TARGET -I '^value' -E 'flow$'   # include/exclude by regex
```

`--rules-dir` is repeatable and overrides the built-in set, so one run can
combine several custom rule roots. Rule-id matching is separator-insensitive
(`-` and `_` are interchangeable). A rules directory with an `__init__.py` loads as
a Python package, so its rule files can use relative imports
(`from .helpers import label`); a directory of loose `.py` files loads each file
standalone. See [Writing rules](writing-rules.md#running-your-own-rules) to author
your own.

## Providers

Providers supply the framework knowledge that turns raw structure into routes,
inputs, effects, and checks. Selection is automatic from detected imports; you
can override it:

```bash
flawed providers list                       # available providers
flawed providers show <id>                  # one provider's patterns
flawed providers coverage TARGET            # which providers activated on a repo
flawed scan TARGET --provider <id>          # force-enable (repeatable)
flawed scan TARGET --no-provider <id>       # force-disable (repeatable)
```

See [Authoring a provider](provider-authoring.md) to teach the engine a new
framework.

## Output formats

```bash
flawed scan TARGET                          # human-readable text (default)
flawed scan TARGET --json > out.json        # machine-readable findings
flawed scan TARGET --sarif > out.sarif      # SARIF 2.1.0 for code scanning
flawed scan TARGET --output-format json     # equivalent to --json
flawed scan TARGET --summary                # per-rule breakdown after the scan
flawed -v scan TARGET                       # phase timing + per-finding evidence
```

A `--json` capture carries severity, location, evidence chains, analysis gaps,
and `metadata.timing.*`. It is the document the
[Python API](python-api.md#exploring-findings) and `flawed explore` read back.

## Reviewing results

```bash
flawed explore out.json                     # REPL / one-shot summary over findings
flawed explore out.json --group-by rule     # counts by rule | severity | file
flawed explore out.json --rule <rule-id>    # list one rule's findings
flawed explore out.json --diff baseline.json # added / removed vs a baseline
flawed explore out.json --min-severity high # filter by severity ladder (also --severity X)
flawed explore out.json --path api/ -C 3    # filter by path + show 3 source-context lines
flawed explain <rule-id>                     # what a rule detects and why
```

Triage filters compose: `--severity` / `--min-severity` (over the severity ladder),
`--path` (substring match), and `-C/--context N` (render N source lines around each
finding, resolved against `--source-root`, default `.`). Any filter or non-zero
context switches from the summary to a per-finding listing. The same filters exist on
the Python `FindingCollection` (`.by_severity`/`.min_severity`/`.in_file`/`.in_dir`).

`flawed explore` opens a Python REPL with the findings preloaded as `findings`
when run on a TTY, and prints a summary otherwise. The REPL also binds `show(f)` —
the same source-context listing the `flawed shell` prompt offers, resolved against
`--source-root` — so `show(findings.min_severity('high'))` triages inline without a
per-finding `.source()` call. The programmatic equivalent is `load_findings()` —
see [Python API](python-api.md#exploring-findings).

## Inspecting the route model

`flawed explore` reads back *findings*; `flawed routes` reads back the *model* —
the expanded set of HTTP routes the engine reconstructed. It is how you see the
route inventory directly, and how you measure recall:

```bash
flawed routes TARGET                        # aligned table: methods, URL, handler, gaps
flawed routes TARGET --json > routes.json   # machine-readable route model
flawed scan TARGET && flawed routes TARGET  # warm: reuses the scan's cache
```

Every reconstructed route is listed, sorted by URL. A route the model could only
partially resolve is shown **with** its analysis gaps (e.g. an unresolved
namespace prefix) rather than hidden — so the listing is a faithful measure of
true route recall (detected URLs / actual URLs), the fidelity frontier the engine
is most explicit about. The `--json` payload carries one object per route
(`methods`, `url_rule`, `endpoint`, `handler`, `group`, `location`) with its
`gaps` array, so recall and gap coverage are scriptable. `flawed routes` reads
through the same warm read-only view as `flawed shell`: on a repo a prior
`flawed scan` touched it loads the cached model instead of re-scanning.

## Authoring rules interactively

### Scaffold a starter rule

```bash
flawed new-rule my-rule-id --dir ./rules   # writes rules/my_rule_id.py
```

The generated file is a commented, ready-to-run rule module: it loads via
`--rules-dir` with no edits and flags mutating HTTP routes so a first scan
produces visible output. Edit the `detect` body, then re-run.

`flawed new-rule` refuses to overwrite an existing file — pick a different rule
id or `--dir` if the target path is already taken.

### Interactive shell

`flawed explore` reads back a *finished* scan; `flawed shell` opens the *live*
model so you can author and iterate on rules against it:

```bash
flawed shell TARGET                     # open TARGET's model in an IPython REPL
flawed shell TARGET --rules-dir ./rules # load your own rule modules (replaces built-ins)
flawed shell TARGET --no-run            # reach the prompt first, then call run()
flawed shell TARGET --smoke             # load only the fast built-in rule subset
```

The session binds the whole author→run→inspect→tweak loop on one prompt:

| Name | What it is |
|------|------------|
| `repo` | the live model — `repo.routes`, `repo.functions`, `repo.routes.with_path('/login')` |
| `findings` | the rules' results as a `FindingCollection` (the same type `explore` binds) — `.by_rule(id)`, `.min_severity('high')`, `[0].detail()` |
| `rules` | the loaded detectors — `[r.rule_id for r in rules]` |
| `run()` | re-run all loaded rules against `repo`, returning a fresh `FindingCollection` |
| `%rerun` | reload edited rule files and re-run **only the changed** detectors, refreshing `findings` in place — the tight edit→rerun pivot (prints a `before → after` delta; needs IPython) |
| `show(f)` | print a source-context listing over a collection — `show(findings.min_severity('high').in_dir('api/'))` — the same renderer as `explore --context`, resolved against the scanned repo |
| `flawed.*`, `inputs`, `effects`, `checks`, `route`, `Severity` | the rule-authoring API, pre-imported |

A repo a prior `flawed scan` touched opens from its on-disk cache in roughly
CLI-warm time (the model, L1 + L2, is loaded rather than rebuilt). The loop is:
edit a rule file, then `%rerun` — it reloads only the files whose bytes changed
and re-runs just those detectors, so a single-rule edit stays proportional to
that one rule even as a pack grows. A file that *imports* an edited rule file is
reloaded and re-run too (dependencies first), including edits to helpers and
package `__init__.py` files. Tracking covers static imports within the importing
file's own `--rules-dir` root, not dynamic imports, data files a rule reads,
modules outside the rules dirs, or imports resolving only against another
`--rules-dir` root. Restart the shell after changing those dependencies.
A rule that fails to import is reported (not fatal) — mid-edit on
`%rerun`, and equally at shell start-up, where the banner lists the failing files
and the session comes up with the rest — keeping the session alive; `%rerun`
retries it. `run()` re-runs everything.
IPython powers the prompt (tab-completion, highlighting, `%rerun`) — install it
with the `flawed[shell]` extra; without it the session degrades to the stdlib
REPL (no `%rerun`, so iterate with `findings = run()`).

## Incremental and CI scanning

```bash
flawed scan TARGET --baseline-commit main   # only findings new since a git ref
flawed scan TARGET --strict                 # require a reason on every inline ignore
flawed scan TARGET --no-ignore              # ignore a .flawedignore file
flawed scan TARGET --refresh                # recompute, ignoring the results cache
flawed scan TARGET --no-cache               # do not read or write the results cache
```

`--baseline-commit` matches on a location-stable key, so a pure line shift does
not resurface a finding. Inline `# flawed: ignore -- <reason>` directives suppress
a finding at a site; `--strict` rejects unreasoned ones.

## Layers and timeouts

```bash
flawed scan TARGET --no-semantic            # Layer 1 only (structure, no providers/rules)
flawed scan TARGET --timeout 600            # overall budget (seconds)
flawed scan TARGET --layer-timeout 300      # per-layer budget
flawed scan TARGET --rule-timeout 60        # per-rule budget
flawed scan TARGET --profile profile.json   # structured timing/telemetry report
```

## Configuration

Resolved configuration lives at `~/.config/flawed/config.yaml`:

```yaml
data_dir: <path>            # Layer 1 cache location
repo_local: false           # use a per-repo cache directory
type_enrichment:
  enable_mypy_batch: false  # opt-in mypy batch as a second type oracle
providers:
  base_dir: <path>          # base for relative provider paths
  paths: []                 # additional provider module locations
```

Inspect and validate it:

```bash
flawed config show          # fully resolved configuration
flawed config show --repo TARGET
flawed config check         # validate all config files
```

Layer 1 results are cached by content hash, so repeat scans of an unchanged tree
skip extraction. The per-rule results cache (`flawed cache status|clear`) is a
separate, content-hash-keyed memo for detector outputs.

**Results cache:** a detector's key covers its rule file and every statically
imported file resolving under its own `--rules-dir` root, including helpers,
`_`-prefixed packages, and package `__init__.py` files. Dynamic imports
(`importlib`, `__import__`, `exec`), project/third-party modules outside those
roots, data files a rule reads (config, wordlists, JSON), and imports resolving
only against another `--rules-dir` root are not tracked.
After changing those, use `--no-cache` (no reads/writes) or `--refresh` (recompute and repopulate).
