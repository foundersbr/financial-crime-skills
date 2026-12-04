"""Tests for crypto-transaction-tracing/screening.sql, executed on SQLite.

Days are integers (days since 1970-01-01), as in aml-detection-rules. Every
address below is synthetic: none belongs to a real person or service.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from itertools import count
from pathlib import Path

import pytest

from sql_helpers import NON_PORTABLE_PATTERNS, load_named_queries, run_query, strip_comments

SCREENING_PATH = Path(__file__).resolve().parents[1] / "crypto-transaction-tracing" / "screening.sql"
EXPECTED_QUERIES = {"watchlist_exposure"}
DAY0 = 20_500
LOOKBACK_DAYS = 1825

EVM_MIXED_CASE = "0x52bA6f1C3e0D9a7B48c2E5f61D0a9B3c7E8f4A21"  # written in mixed case, like EIP-55
EVM_LOWERCASE = EVM_MIXED_CASE.lower()
BECH32_LOWER = "bc1qw8x3k7m2p9d4s6f0g5h8j3l2z7x9c4v6t5n0q"
BECH32_UPPER = BECH32_LOWER.upper()
BASE58 = "TXy7Rk2mPq9Lw4Vn8Jd3Hs6Gf5Cb1ZaQeE"

SCHEMA = """
CREATE TABLE crypto_transfers (
    transfer_id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    chain_family TEXT NOT NULL,
    txid TEXT NOT NULL,
    transfer_day INTEGER NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('IN', 'OUT')),
    counterparty_address TEXT NOT NULL,
    asset TEXT NOT NULL,
    amount_usd NUMERIC NOT NULL CHECK (amount_usd >= 0)
);
CREATE TABLE crypto_watchlist (
    chain_family TEXT NOT NULL,
    address TEXT NOT NULL,
    list_name TEXT NOT NULL,
    valid_from_day INTEGER NOT NULL,
    valid_to_day INTEGER
);
"""

_transfer_ids = count(1)


def transfer(address: str, day: int = DAY0, *, direction: str = "OUT", chain: str = "evm") -> dict:
    number = next(_transfer_ids)
    return {
        "transfer_id": f"X{number}",
        "customer_id": "C1",
        "chain_family": chain,
        "txid": f"tx{number:064d}",
        "transfer_day": day,
        "direction": direction,
        "counterparty_address": address,
        "asset": "ETH" if chain == "evm" else "BTC",
        "amount_usd": 2500,
    }


def listing(address: str, *, valid_from: int = DAY0 - 400, valid_to: int | None = None,
            chain: str = "evm", list_name: str = "OFAC SDN") -> dict:
    return {
        "chain_family": chain,
        "address": address,
        "list_name": list_name,
        "valid_from_day": valid_from,
        "valid_to_day": valid_to,
    }


def load_queries() -> Mapping[str, str]:
    return load_named_queries(SCREENING_PATH)


def screen(transfers=(), watchlist=()) -> list[dict]:
    return run_query(load_queries()["watchlist_exposure"], SCHEMA, {
        "crypto_transfers": transfers,
        "crypto_watchlist": watchlist,
    })


def flagged_days(rows: list[dict]) -> list[int]:
    return [row["transfer_day"] for row in rows]


# --- file-level contract -----------------------------------------------------

def test_file_defines_exactly_the_documented_queries():
    assert set(load_queries()) == EXPECTED_QUERIES


@pytest.mark.parametrize("name", sorted(EXPECTED_QUERIES))
def test_query_runs_on_empty_tables(name):
    assert run_query(load_queries()[name], SCHEMA, {}) == []


@pytest.mark.parametrize("name", sorted(EXPECTED_QUERIES))
def test_query_starts_with_a_params_cte(name):
    assert re.match(r"\s*WITH\s+params\s+AS\s*\(", strip_comments(load_queries()[name]), flags=re.IGNORECASE)


@pytest.mark.parametrize("name", sorted(EXPECTED_QUERIES))
def test_query_avoids_dialect_specific_syntax(name):
    body = strip_comments(load_queries()[name])
    assert [p for p in NON_PORTABLE_PATTERNS if re.search(p, body, flags=re.IGNORECASE)] == []


# --- what counts as exposure -------------------------------------------------

def test_withdrawal_to_a_listed_address_is_flagged():
    rows = screen([transfer(EVM_MIXED_CASE, direction="OUT")], [listing(EVM_MIXED_CASE)])
    assert [(r["direction"], r["list_name"], r["customer_id"]) for r in rows] == [("OUT", "OFAC SDN", "C1")]


def test_deposit_from_a_listed_address_is_flagged():
    rows = screen([transfer(EVM_MIXED_CASE, direction="IN")], [listing(EVM_MIXED_CASE)])
    assert [r["direction"] for r in rows] == ["IN"]


def test_unlisted_counterparty_is_not_flagged():
    other = "0x" + "1f" * 20
    assert screen([transfer(other)], [listing(EVM_MIXED_CASE)]) == []


def test_only_transfers_made_while_the_address_was_listed_are_flagged():
    # Listed on DAY0-300, delisted after DAY0-100 (as Tornado Cash was in 2025).
    # Both boundary days count; the screening runs later, on DAY0.
    days = [DAY0 - 301, DAY0 - 300, DAY0 - 200, DAY0 - 100, DAY0 - 99, DAY0]
    rows = screen([transfer(EVM_MIXED_CASE, day) for day in days],
                  [listing(EVM_MIXED_CASE, valid_from=DAY0 - 300, valid_to=DAY0 - 100)])
    assert flagged_days(rows) == [DAY0 - 300, DAY0 - 200, DAY0 - 100]


def test_new_designation_reaches_back_to_earlier_transfers():
    # The transfer happened before the screening run but after the listing date.
    rows = screen([transfer(EVM_MIXED_CASE, DAY0 - 30), transfer("0x" + "2e" * 20, DAY0)],
                  [listing(EVM_MIXED_CASE, valid_from=DAY0 - 45)])
    assert flagged_days(rows) == [DAY0 - 30]


def test_transfers_older_than_the_lookback_are_ignored():
    days = [DAY0 - LOOKBACK_DAYS, DAY0 - LOOKBACK_DAYS + 1, DAY0]
    rows = screen([transfer(EVM_MIXED_CASE, day) for day in days],
                  [listing(EVM_MIXED_CASE, valid_from=DAY0 - 4000)])
    assert flagged_days(rows) == [DAY0 - LOOKBACK_DAYS + 1, DAY0]


def test_one_row_per_matching_list():
    rows = screen([transfer(EVM_MIXED_CASE)],
                  [listing(EVM_MIXED_CASE, list_name="OFAC SDN"),
                   listing(EVM_MIXED_CASE, list_name="Internal ransomware")])
    assert sorted(r["list_name"] for r in rows) == ["Internal ransomware", "OFAC SDN"]


# --- address matching ----------------------------------------------------------

@pytest.mark.parametrize("listed,observed,chain", [
    (EVM_MIXED_CASE, EVM_LOWERCASE, "evm"),
    (EVM_LOWERCASE, EVM_MIXED_CASE, "evm"),
    (BECH32_LOWER, BECH32_UPPER, "bitcoin"),
    (BECH32_UPPER, BECH32_LOWER, "bitcoin"),
], ids=["mixed-case-list", "lowercase-list", "bech32-upper-seen", "bech32-upper-listed"])
def test_case_insensitive_formats_match_in_either_case(listed, observed, chain):
    assert len(screen([transfer(observed, chain=chain)], [listing(listed, chain=chain)])) == 1


def test_surrounding_spaces_are_ignored():
    assert len(screen([transfer(f" {EVM_MIXED_CASE} ")], [listing(f"{EVM_LOWERCASE}  ")])) == 1


def test_base58_address_is_reported_exactly_as_seen_on_chain():
    rows = screen([transfer(BASE58, chain="tron")], [listing(BASE58, chain="tron")])
    assert [r["counterparty_address"] for r in rows] == [BASE58]


def test_listing_on_another_chain_family_does_not_match():
    assert screen([transfer(EVM_MIXED_CASE, chain="evm")], [listing(EVM_MIXED_CASE, chain="tron")]) == []
