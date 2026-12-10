# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: Apache-2.0

import argparse

import pytest

from gallia.cli.gallia import HelpFormatter

LONG_WORDS = 30


def test_help_formatter(monkeypatch: pytest.MonkeyPatch) -> None:
    # Python 3.14+ colors help output on terminals; escape codes break the width check.
    monkeypatch.setenv("PYTHON_COLORS", "0")
    long_line = " ".join(["word"] * LONG_WORDS)
    parser = argparse.ArgumentParser(
        prog="test",
        description=f"first\nsecond\n{long_line}",
        formatter_class=lambda prog: HelpFormatter(prog, width=60),
    )
    parser.add_argument("--opt", help=f"one\ntwo\n{long_line}")

    lines = parser.format_help().splitlines()

    # Explicit line breaks are kept ...
    assert "first" in lines
    assert "second" in lines
    assert any(line.strip().endswith("one") for line in lines)
    assert any(line.strip() == "two" for line in lines)
    # ... and long lines are still wrapped.
    assert all(len(line) <= 60 for line in lines)
    assert sum("word" in line for line in lines) > 2
