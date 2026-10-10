"""Repository source lines, read the way L1 extraction reads them.

Every L1 span (``SourceSpan.line``/``end_line``) is minted by a parser that
reads a file as UTF-8 with ``errors="replace"`` and counts lines the way
Python's tokenizer does: only ``\\n``, ``\\r\\n`` and ``\\r`` end a line.
A consumer that slices a file's lines by such a span must read and split it
the same way, or the slice silently shifts: :meth:`str.splitlines` also
breaks on form feed, ``\\x1c``-``\\x1e``, ``\\x85``, ``\\u2028`` and ``\\u2029``,
and a locale-dependent ``read_text()`` can fail or decode differently.

:class:`SourceLines` is the one per-file reader/cache for that purpose.
"""

from __future__ import annotations

import re
from pathlib import Path

__all__ = ["SourceLines", "read_source_lines", "split_source_lines"]

_LINE_BREAK = re.compile(r"\r\n|\r|\n")


def split_source_lines(text: str) -> tuple[str, ...]:
    """Split *text* into lines exactly where Python's tokenizer counts a new line.

    Like :meth:`str.splitlines`, a trailing line terminator does not produce
    an extra empty line.
    """
    lines = _LINE_BREAK.split(text)
    if lines[-1] == "":
        lines.pop()
    return tuple(lines)


def read_source_lines(path: Path) -> tuple[str, ...] | None:
    """The lines of *path* as L1 extraction parsed them, or ``None`` if unreadable."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return split_source_lines(text)


class SourceLines:
    """Per-file source lines under one repository root, read at most once each."""

    __slots__ = ("_lines", "_repo_root")

    def __init__(self, repo_root: Path | str) -> None:
        self._repo_root = Path(repo_root)
        self._lines: dict[str, tuple[str, ...] | None] = {}

    def lines(self, file: str) -> tuple[str, ...] | None:
        """Lines of the repo-relative *file*, or ``None`` when it cannot be read."""
        if file not in self._lines:
            self._lines[file] = read_source_lines(self._repo_root / file)
        return self._lines[file]
