"""The repository is meant to be public: no personal paths, harness text or placeholders."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCANNED_SUFFIXES = {".md", ".py", ".sql", ".yml", ".yaml", ".ini", ".txt", ""}
SKIPPED_DIRS = {".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox",
                "node_modules"}
FORBIDDEN = {
    "absolute Windows user path": re.compile(r"[A-Za-z]:\\+Users\\+", re.IGNORECASE),
    "absolute macOS/Linux home path": re.compile(r"(?<![\w.])/(?:Users|home)/[A-Za-z]"),
    "agent harness text": re.compile(r"GateGuard|Fact-Forcing|verbatim instruction"),
    "placeholder repository URL": re.compile(r"yourusername|your-org/|<your-repo>", re.IGNORECASE),
    "personal email address": re.compile(r"[\w.+-]+@(?!example\.(?:com|org)\b)[\w-]+\.[\w.]+"),
}


def _published_files(root: Path = REPO) -> list[Path]:
    virtualenvs = {marker.parent for marker in root.rglob("pyvenv.cfg")}
    return sorted(
        path for path in root.rglob("*")
        if path.is_file()
        and path.suffix in SCANNED_SUFFIXES
        and not SKIPPED_DIRS & set(path.relative_to(root).parts)
        and virtualenvs.isdisjoint(path.parents)
        and path.resolve() != Path(__file__).resolve()
    )


def test_virtual_environments_and_tool_caches_are_not_scanned(tmp_path):
    # A virtual environment can have any name; pyvenv.cfg marks its root.
    for folder, name in (("myenv/bin", "activate"), ("myenv", "pyvenv.cfg"), (".ruff_cache", "notes.txt"),
                         (".mypy_cache", "cache.txt"), (".tox", "log.txt"), ("node_modules", "readme.md")):
        (tmp_path / folder).mkdir(parents=True, exist_ok=True)
        (tmp_path / folder / name).write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "SKILL.md").write_text("# skill\n", encoding="utf-8")
    assert _published_files(tmp_path) == [tmp_path / "SKILL.md"]


@pytest.mark.parametrize("label,pattern", FORBIDDEN.items(), ids=list(FORBIDDEN))
def test_no_private_or_placeholder_content(label, pattern):
    hits = [
        f"{path.relative_to(REPO)}:{number}"
        for path in _published_files()
        for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1)
        if pattern.search(line)
    ]
    assert not hits, f"{label}: {hits}"
