"""Lexical utilities that strip comments/strings while preserving 1:1 line numbers."""

from __future__ import annotations

from typing import Tuple


def strip_c_style(text: str, strip_strings: bool = True) -> str:
    """Strip // and /* ... */ comments (and optionally string literals) preserving newlines.

    Line numbers in the returned string match the original source 1:1.
    """
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        # Line comment //
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Block comment /* ... */
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue

        # String literals ", ', `
        if ch in ('"', "'", "`"):
            quote = ch
            out.append(ch if not strip_strings else " ")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and quote != "`" and i + 1 < n:
                    out.append("\n" if text[i + 1] == "\n" else "  ")
                    i += 2
                    continue
                if c == quote:
                    out.append(c if not strip_strings else " ")
                    i += 1
                    break
                if c == "\n":
                    out.append("\n")
                else:
                    out.append(c if not strip_strings else " ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def strip_hash_comments(text: str) -> str:
    """Strip # line comments outside quotes while preserving newlines."""
    out: list[str] = []
    for line in text.splitlines(keepends=True):
        in_quote: str | None = None
        buf: list[str] = []
        i = 0
        while i < len(line):
            ch = line[i]
            if in_quote:
                buf.append(ch)
                if ch == "\\" and i + 1 < len(line):
                    buf.append(line[i + 1])
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = None
            else:
                if ch in ('"', "'"):
                    in_quote = ch
                    buf.append(ch)
                elif ch == "#":
                    if line.endswith("\n"):
                        buf.append("\n")
                    break
                else:
                    buf.append(ch)
            i += 1
        out.append("".join(buf))
    return "".join(out)


def line_number_at(text: str, offset: int) -> int:
    """1-indexed line number for a character offset."""
    return text.count("\n", 0, offset) + 1


def line_snippet(raw_lines: Tuple[str, ...], line_no: int) -> str:
    """Return trimmed single-line source evidence."""
    if 1 <= line_no <= len(raw_lines):
        return raw_lines[line_no - 1].strip()[:180]
    return ""
