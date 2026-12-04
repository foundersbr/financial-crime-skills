"""Frontmatter and link checks for the revised skills.

Claude Code discovers a skill by its frontmatter: `name` must match the folder
and `description` (at most 1024 characters) must say when to use the skill.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from ruamel.yaml import YAML

REPO = Path(__file__).resolve().parents[1]
REVISED_SKILLS = ("aml-detection-rules", "sar-filing-guidelines", "crypto-transaction-tracing")
MAX_DESCRIPTION = 1024
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


def _skill_text(skill: str) -> str:
    return (REPO / skill / "SKILL.md").read_text(encoding="utf-8")


def _frontmatter(skill: str) -> dict:
    match = re.match(r"---\n(.*?)\n---\n", _skill_text(skill), re.DOTALL)
    assert match, f"{skill}/SKILL.md must start with YAML frontmatter"
    return YAML(typ="safe", pure=True).load(match.group(1))


@pytest.mark.parametrize("skill", REVISED_SKILLS)
def test_name_matches_folder(skill):
    name = _frontmatter(skill)["name"]
    assert name == skill
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name) and len(name) <= 64


@pytest.mark.parametrize("skill", REVISED_SKILLS)
def test_description_states_when_to_use(skill):
    description = _frontmatter(skill)["description"]
    assert description.startswith("Use when")
    assert len(description) <= MAX_DESCRIPTION


@pytest.mark.parametrize("skill", REVISED_SKILLS)
def test_relative_links_resolve(skill):
    targets = [t for t in LINK.findall(_skill_text(skill)) if not re.match(r"[a-z]+:", t) and not t.startswith("#")]
    missing = [t for t in targets if not (REPO / skill / t.split("#")[0]).exists()]
    assert not missing, f"broken relative links: {missing}"


@pytest.mark.parametrize("skill", REVISED_SKILLS)
def test_skill_stays_within_size_budget(skill):
    assert len(_skill_text(skill).splitlines()) <= 500, "move heavy reference into a supporting file"
