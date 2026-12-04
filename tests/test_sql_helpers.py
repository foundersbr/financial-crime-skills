"""The SQL test helpers fail loudly on a malformed SQL file, even under python -O."""
from __future__ import annotations

import pytest

from sql_helpers import load_named_queries


def test_query_without_a_terminating_semicolon_is_rejected(tmp_path):
    sql_file = tmp_path / "unterminated.sql"
    sql_file.write_text("-- name: unterminated_query\nSELECT 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unterminated_query"):
        load_named_queries(sql_file)


def test_each_named_query_ends_at_its_semicolon(tmp_path):
    sql_file = tmp_path / "two.sql"
    sql_file.write_text("-- name: first\nSELECT 1;\n-- trailing note\n-- name: second\nSELECT 2;\n",
                        encoding="utf-8")
    assert dict(load_named_queries(sql_file)) == {"first": "SELECT 1;", "second": "SELECT 2;"}
