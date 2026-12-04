"""Structural checks for the Sigma rules shipped with the skills (Sigma 2.x).

Not a substitute for converting the rules with sigma-cli/pySigma: these checks
catch what made the earlier rules invalid or silently useless (arithmetic or
comparisons inside `condition`, invented keys such as `aggregation`, numeric
thresholds written as strings, non-UUID ids, dangling correlation references).
"""
from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest
from ruamel.yaml import YAML

REPO = Path(__file__).resolve().parents[1]
RULE_FILES = sorted(
    list((REPO / "aml-detection-rules" / "sigma").glob("*.yml"))
    + list((REPO / "crypto-transaction-tracing" / "sigma").glob("*.yml"))
)

REQUIRED_DETECTION_KEYS = {
    "title", "id", "status", "description", "references", "author", "date",
    "logsource", "detection", "falsepositives", "level",
}
REQUIRED_CORRELATION_KEYS = {
    "title", "id", "status", "description", "references", "author", "date",
    "correlation", "falsepositives", "level",
}
ALLOWED_STATUS = {"stable", "test", "experimental", "deprecated", "unsupported"}
ALLOWED_LEVEL = {"informational", "low", "medium", "high", "critical"}
ALLOWED_MODIFIERS = {
    "contains", "startswith", "endswith", "all", "base64", "base64offset", "wide",
    "utf16le", "utf16be", "utf16", "windash", "re", "i", "m", "s", "cidr",
    "lt", "lte", "gt", "gte", "expand", "fieldref", "exists", "cased",
}
NUMERIC_MODIFIERS = {"lt", "lte", "gt", "gte"}
CORRELATION_TYPES = {"event_count", "value_count", "temporal", "temporal_ordered", "value_sum", "value_avg"}
FIELD_CORRELATIONS = {"value_count", "value_sum", "value_avg"}
CONDITION_COMPARATORS = {"gt", "gte", "lt", "lte", "eq", "neq"}
CONDITION_KEYWORDS = {"and", "or", "not", "of", "them", "all"}
KNOWN_TOP_LEVEL_KEYS = {
    "title", "id", "name", "related", "taxonomy", "status", "description", "license",
    "references", "author", "date", "modified", "tags", "logsource", "detection",
    "fields", "falsepositives", "level", "scope", "correlation", "generate",
}


def _load(path: Path) -> list[dict]:
    yaml = YAML(typ="safe", pure=True)
    return [doc for doc in yaml.load_all(path.read_text(encoding="utf-8")) if doc is not None]


DOCUMENTS = [(f"{path.name}#{index}", doc) for path in RULE_FILES for index, doc in enumerate(_load(path))]
DETECTION_RULES = [(label, doc) for label, doc in DOCUMENTS if "correlation" not in doc]
CORRELATION_RULES = [(label, doc) for label, doc in DOCUMENTS if "correlation" in doc]
RULE_NAMES = {doc["name"] for _, doc in DETECTION_RULES if "name" in doc}


def _ids(pairs):
    return [label for label, _ in pairs]


def _selections(detection: dict):
    for key, value in detection.items():
        if key == "condition":
            continue
        for block in value if isinstance(value, list) else [value]:
            if isinstance(block, dict):
                yield key, block


def test_rule_files_exist():
    assert len(RULE_FILES) >= 4
    assert CORRELATION_RULES, "expected at least one correlation rule"


def test_ids_are_unique_uuids():
    ids = [str(doc["id"]) for _, doc in DOCUMENTS]
    assert len(ids) == len(set(ids))
    for value in ids:
        assert str(uuid.UUID(value)) == value


@pytest.mark.parametrize("label,doc", DOCUMENTS, ids=_ids(DOCUMENTS))
def test_only_sigma_keys_are_used(label, doc):
    assert set(doc) <= KNOWN_TOP_LEVEL_KEYS, set(doc) - KNOWN_TOP_LEVEL_KEYS


@pytest.mark.parametrize("label,doc", DOCUMENTS, ids=_ids(DOCUMENTS))
def test_metadata_values_are_valid(label, doc):
    assert doc["status"] in ALLOWED_STATUS
    assert doc["level"] in ALLOWED_LEVEL
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(doc["date"]))
    assert doc["references"] and all(str(ref).startswith("https://") for ref in doc["references"])
    assert not any(str(tag).startswith("attack.") for tag in doc.get("tags", [])), \
        "no MITRE ATT&CK technique describes money laundering typologies"


@pytest.mark.parametrize("label,doc", DETECTION_RULES, ids=_ids(DETECTION_RULES))
def test_detection_rule_has_required_keys(label, doc):
    assert REQUIRED_DETECTION_KEYS <= set(doc)
    assert {"product", "category"} & set(doc["logsource"])


@pytest.mark.parametrize("label,doc", DETECTION_RULES, ids=_ids(DETECTION_RULES))
def test_condition_only_combines_defined_selections(label, doc):
    detection = doc["detection"]
    condition = detection["condition"]
    assert isinstance(condition, str)
    assert not re.search(r"[<>=+*/|]|\.\.|\bin\s+\d", condition.replace("_*", "")), condition
    identifiers = set(detection) - {"condition"}
    referenced = set()
    for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]*\*?", condition):
        if token.lower() in CONDITION_KEYWORDS:
            continue
        pattern = re.compile(re.escape(token).replace(r"\*", ".*") + "$")
        matches = {name for name in identifiers if pattern.match(name)}
        assert matches, f"undefined identifier {token}"
        referenced |= matches
    assert referenced == identifiers, f"selections never used by the condition: {identifiers - referenced}"


@pytest.mark.parametrize("label,doc", DETECTION_RULES, ids=_ids(DETECTION_RULES))
def test_field_modifiers_and_values_are_valid(label, doc):
    for _, block in _selections(doc["detection"]):
        for key, value in block.items():
            field, *modifiers = key.split("|")
            assert field and set(modifiers) <= ALLOWED_MODIFIERS, key
            if NUMERIC_MODIFIERS & set(modifiers):
                assert isinstance(value, (int, float)) and not isinstance(value, bool), key
            if "expand" in modifiers:
                assert re.fullmatch(r"%[a-z0-9_]+%", str(value)), key
            for item in value if isinstance(value, list) else [value]:
                assert not re.match(r"\s*[<>]=?\s*\d", str(item)), f"comparison in a value: {key}"
                assert not re.search(r"\d\s*\.\.\s*\d", str(item)), f"range in a value: {key}"


@pytest.mark.parametrize("label,doc", CORRELATION_RULES, ids=_ids(CORRELATION_RULES))
def test_correlation_rule_is_well_formed(label, doc):
    assert REQUIRED_CORRELATION_KEYS <= set(doc)
    correlation = doc["correlation"]
    assert correlation["type"] in CORRELATION_TYPES
    assert correlation["rules"] and set(correlation["rules"]) <= RULE_NAMES
    assert correlation["group-by"] and all(isinstance(f, str) for f in correlation["group-by"])
    assert re.fullmatch(r"\d+[smhdwMy]", str(correlation["timespan"]))
    condition = correlation["condition"]
    comparators = set(condition) - {"field"}
    assert comparators and comparators <= CONDITION_COMPARATORS
    assert all(isinstance(condition[c], (int, float)) for c in comparators)
    if correlation["type"] in FIELD_CORRELATIONS:
        assert isinstance(condition.get("field"), str)


def test_correlated_base_rules_are_named():
    referenced = {name for _, doc in CORRELATION_RULES for name in doc["correlation"]["rules"]}
    assert referenced <= RULE_NAMES
