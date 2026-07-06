"""Built-in rules shipped with flawed (the default rule set).

This package holds flawed's built-in rules — endpoints, request inputs, route
guards, type disagreements, and value flow — the ones that run when you run a
bare ``flawed scan``. Rules are Python files discovered at runtime by the CLI
rule-loading machinery — they are NOT imported as regular Python modules. To run
your own rules instead, point ``--rules-dir`` (or the ``rules.paths``
configuration) at a directory of rule modules.

The ``"builtin"`` token in the ``rules.paths`` configuration resolves to this
directory. The fast ``--smoke`` set (the ``"smoke"`` token) is an id-manifest
over these rules — see :mod:`flawed._rules_smoke` — so its entries cannot drift
from the rules maintained here.
"""

from __future__ import annotations

from pathlib import Path


def builtin_rules_dir() -> Path:
    """Return the filesystem path to the built-in rules directory."""
    return Path(__file__).resolve().parent
