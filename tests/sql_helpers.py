"""Helpers for the tests that run the repository's SQL files on SQLite."""
from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterable, Mapping
from contextlib import closing
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType

# Constructs that tie a query to one SQL dialect. The SQL files must avoid them.
NON_PORTABLE_PATTERNS = (
    r"\bINTERVAL\b", r"::", r"\bjulianday\b", r"\bDATE_?ADD\b", r"\bDATE_?SUB\b",
    r"\bDATE_?DIFF\b", r"\bILIKE\b", r"\bQUALIFY\b", r"\bRANGE\s+BETWEEN\b", r"\bLIMIT\b",
    r"\bTOP\s+\d", r"\bNOW\s*\(", r"\bCURRENT_DATE\b", r"\bGETDATE\b", r"\bIIF\s*\(",
    r"\bIFNULL\b", r"\bNVL\b", r"\bTRUE\b", r"\bFALSE\b",
)

Rows = Iterable[Mapping[str, object]]


@lru_cache(maxsize=None)
def load_named_queries(path: Path) -> Mapping[str, str]:
    """Split a SQL file on '-- name: <id>' markers; keep each statement up to its ';'."""
    text = path.read_text(encoding="utf-8")
    parts = re.split(r"^--\s*name:\s*([a-z0-9_]+)\s*$", text, flags=re.MULTILINE)
    queries = {}
    for name, body in zip(parts[1::2], parts[2::2]):
        statement_end = body.rfind(";")
        if statement_end == -1:
            raise ValueError(f"{path.name}: query {name} has no terminating ';'")
        queries[name] = body[: statement_end + 1].strip()
    return MappingProxyType(queries)


def strip_comments(sql: str) -> str:
    return re.sub(r"--[^\n]*", "", sql)


def run_query(sql: str, schema: str, tables: Mapping[str, Rows]) -> list[dict]:
    """Run ``sql`` against a fresh in-memory database holding ``tables``."""
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.row_factory = sqlite3.Row
        conn.executescript(schema)
        for table, rows in tables.items():
            _insert_rows(conn, table, list(rows))
        return [dict(row) for row in conn.execute(sql)]


def _insert_rows(conn: sqlite3.Connection, table: str, rows: list[Mapping[str, object]]) -> None:
    if not rows:
        return
    columns = list(rows[0])
    placeholders = ", ".join(f":{column}" for column in columns)
    conn.executemany(f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({placeholders})", rows)
