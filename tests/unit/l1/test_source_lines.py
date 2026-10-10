"""One source-line reader for every L1 consumer that slices a file by a span.

L1 spans count lines the way Python's tokenizer does and are minted from a
UTF-8 (``errors="replace"``) read.  A reader that splits with
``str.splitlines`` or decodes with the locale default shifts or loses the
slice silently; these tests pin the shared reader to the extraction contract.
"""

from __future__ import annotations

import ast
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

import pytest

import flawed._index._bindings as bindings_module
from flawed._index import CodeIndex
from flawed._index._bindings import NameScopes
from flawed._index._source import SourceLines, read_source_lines, split_source_lines
from flawed._index._types import SourceSpan

if TYPE_CHECKING:
    from pathlib import Path

    from flawed._index._types import FunctionRecord


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a\nb\n", ("a", "b")),
        ("a\r\nb\rc", ("a", "b", "c")),
        ("", ()),
        ("\n", ("",)),
        # Not line breaks to Python's tokenizer, but str.splitlines splits them.
        ("a\x0cb\nc", ("a\x0cb", "c")),
        ("x = '\x85\u2028\u2029\x1c'\ny", ("x = '\x85\u2028\u2029\x1c'", "y")),
    ],
)
def test_split_matches_tokenizer_line_breaks(text: str, expected: tuple[str, ...]) -> None:
    assert split_source_lines(text) == expected


def test_split_agrees_with_ast_line_numbers() -> None:
    source = "import os\n\x0c\ndef target():\n    return 1\n"
    function = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.FunctionDef))
    assert split_source_lines(source)[function.lineno - 1] == "def target():"


def test_read_decodes_like_extraction(tmp_path: Path) -> None:
    (tmp_path / "latin.py").write_bytes(b"x = '\xe9'\ny = 1\n")
    lines = read_source_lines(tmp_path / "latin.py")
    assert lines == ("x = '�'", "y = 1")
    assert read_source_lines(tmp_path / "missing.py") is None


def test_source_lines_reads_each_file_once(tmp_path: Path) -> None:
    (tmp_path / "m.py").write_text("a = 1\n")
    source = SourceLines(tmp_path)
    first = source.lines("m.py")
    (tmp_path / "m.py").write_text("changed = 2\n")
    assert source.lines("m.py") is first
    assert source.lines("absent.py") is None


def test_code_index_source_uses_tokenizer_lines(tmp_path: Path) -> None:
    (tmp_path / "m.py").write_text("import os\n\x0c\ndef target():\n    return 1\n")
    index = CodeIndex.empty(tmp_path)
    span = SourceSpan(file="m.py", line=3, column=0, end_line=4, end_column=12)
    assert index.source(span) == "def target():\n    return 1"
    assert (
        index.source(SourceSpan(file="gone.py", line=1, column=0, end_line=1, end_column=0)) == ""
    )


def _record(fqn: str, line: int, end_line: int) -> FunctionRecord:
    return cast(
        "FunctionRecord",
        SimpleNamespace(
            fqn=fqn,
            parent_function=None,
            location=SourceSpan(file="m.py", line=line, column=0, end_line=end_line, end_column=0),
        ),
    )


def test_name_scopes_parse_each_function_once_and_share_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "m.py").write_text(
        "\x0c\ndef first():\n    a = 1\n    return a\n\ndef second():\n    b = 2\n    return b\n"
    )
    parses: list[int] = []
    real = bindings_module.function_bindings_at

    def counting(lines: object, span: SourceSpan) -> object:
        parses.append(span.line)
        return real(lines, span)  # type: ignore[arg-type]

    monkeypatch.setattr(bindings_module, "function_bindings_at", counting)
    source = SourceLines(tmp_path)
    scopes = NameScopes(
        [_record("m.first", 2, 4), _record("m.second", 6, 8)], tmp_path, source=source
    )
    for _ in range(3):
        assert scopes.owner("m.first", "a") == "m.first"
        first = scopes.bindings("m.first")
        assert first is not None
        assert first.only_assigned("a")
        second = scopes.bindings("m.second")
        assert second is not None
        assert second.only_assigned("b")
    assert sorted(parses) == [2, 6]
    assert source.lines("m.py") is source.lines("m.py")
