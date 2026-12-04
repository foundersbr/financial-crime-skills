"""Tests for aml-detection-rules/scenarios.sql, executed on SQLite.

Each test plants a positive case or a near-miss negative and runs one named
scenario. Days are integers (days since 1970-01-01), as the data contract in
scenarios.sql requires, so the queries need no dialect-specific date functions.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from itertools import count
from pathlib import Path

import pytest

from sql_helpers import NON_PORTABLE_PATTERNS, load_named_queries, run_query, strip_comments

SCENARIOS_PATH = Path(__file__).resolve().parents[1] / "aml-detection-rules" / "scenarios.sql"
DAY0 = 20_500  # 2026-02-15; any integer works because scenarios use relative windows

EXPECTED_SCENARIOS = {
    "structuring_same_day",
    "structuring_below_threshold_pattern",
    "rapid_movement",
    "funnel_account",
    "new_account_pass_through",
    "high_risk_jurisdiction_flows",
    "profile_deviation",
}

SCHEMA = """
CREATE TABLE tm_transactions (
    txn_id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    branch_id TEXT,
    conductor_id TEXT,
    business_day INTEGER NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('IN', 'OUT')),
    channel TEXT NOT NULL,
    amount NUMERIC NOT NULL CHECK (amount > 0),
    counterparty_id TEXT,
    counterparty_country TEXT
);
CREATE TABLE tm_accounts (
    account_id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    opened_day INTEGER NOT NULL
);
CREATE TABLE tm_customers (
    customer_id TEXT PRIMARY KEY,
    expected_monthly_amount NUMERIC
);
CREATE TABLE ref_high_risk_jurisdictions (
    country_code TEXT NOT NULL,
    list_name TEXT NOT NULL,
    valid_from_day INTEGER NOT NULL,
    valid_to_day INTEGER
);
"""

_txn_ids = count(1)


def load_scenarios() -> Mapping[str, str]:
    return load_named_queries(SCENARIOS_PATH)


def txn(customer, day, amount, *, direction="IN", channel="CASH", account=None,
        branch="B1", conductor=None, counterparty=None, country=None) -> dict:
    return {
        "txn_id": f"T{next(_txn_ids)}",
        "customer_id": customer,
        "account_id": account or f"{customer}-ACC",
        "branch_id": branch,
        "conductor_id": conductor,
        "business_day": day,
        "direction": direction,
        "channel": channel,
        "amount": amount,
        "counterparty_id": counterparty,
        "counterparty_country": country,
    }


def run_scenario(name, transactions=(), accounts=(), customers=(), jurisdictions=()) -> list[dict]:
    return run_query(load_scenarios()[name], SCHEMA, {
        "tm_transactions": transactions,
        "tm_accounts": accounts,
        "tm_customers": customers,
        "ref_high_risk_jurisdictions": jurisdictions,
    })


# --- file-level contract -----------------------------------------------------

def test_file_defines_exactly_the_documented_scenarios():
    assert set(load_scenarios()) == EXPECTED_SCENARIOS


@pytest.mark.parametrize("name", sorted(EXPECTED_SCENARIOS))
def test_scenario_runs_on_empty_tables(name):
    assert run_scenario(name) == []


@pytest.mark.parametrize("name", sorted(EXPECTED_SCENARIOS))
def test_scenario_starts_with_a_params_cte(name):
    body = strip_comments(load_scenarios()[name])
    assert re.match(r"\s*WITH\s+params\s+AS\s*\(", body, flags=re.IGNORECASE)


@pytest.mark.parametrize("name", sorted(EXPECTED_SCENARIOS))
def test_scenario_avoids_dialect_specific_syntax(name):
    body = strip_comments(load_scenarios()[name])
    hits = [p for p in NON_PORTABLE_PATTERNS if re.search(p, body, flags=re.IGNORECASE)]
    assert hits == []


# --- TM-01a structuring_same_day -----------------------------------------------

def test_same_day_split_cash_across_branches_and_accounts_is_flagged():
    rows = run_scenario("structuring_same_day", [
        txn("C1", DAY0, 4000, account="A1", branch="B1"),
        txn("C1", DAY0, 3500, account="A2", branch="B2"),
        txn("C1", DAY0, 3000, account="A1", branch="B3"),
    ])
    assert len(rows) == 1
    row = rows[0]
    assert (row["customer_id"], row["direction"], row["txn_count"], row["daily_total"]) == ("C1", "IN", 3, 10500)
    assert (row["branch_count"], row["account_count"]) == (3, 2)


def test_same_day_total_of_exactly_the_ctr_threshold_is_not_flagged():
    # A CTR is required only for MORE than $10,000 (31 CFR 1010.311).
    assert run_scenario("structuring_same_day", [txn("C1", DAY0, 5000), txn("C1", DAY0, 5000)]) == []


def test_single_cash_deposit_above_threshold_is_not_structuring():
    assert run_scenario("structuring_same_day", [txn("C1", DAY0, 12000)]) == []


def test_split_over_different_business_days_is_not_same_day_structuring():
    assert run_scenario("structuring_same_day", [txn("C1", DAY0, 6000), txn("C1", DAY0 + 1, 6000)]) == []


def test_cash_withdrawals_are_aggregated_separately_from_deposits():
    rows = run_scenario("structuring_same_day", [
        txn("C1", DAY0, 6000, direction="OUT"),
        txn("C1", DAY0, 5000, direction="OUT"),
        txn("C1", DAY0, 4000, direction="IN"),
    ])
    assert [(r["direction"], r["daily_total"]) for r in rows] == [("OUT", 11000)]


def test_non_cash_channels_are_ignored_by_cash_structuring():
    rows = run_scenario("structuring_same_day", [
        txn("C1", DAY0, 6000, channel="WIRE"), txn("C1", DAY0, 6000, channel="WIRE"),
    ])
    assert rows == []


# --- TM-01b structuring_below_threshold_pattern ----------------------------------

def test_repeated_daily_totals_just_below_threshold_are_flagged():
    rows = run_scenario("structuring_below_threshold_pattern", [
        txn("C2", DAY0, 9500),
        txn("C2", DAY0 + 2, 9800),
        txn("C2", DAY0 + 4, 5000),
        txn("C2", DAY0 + 4, 4200),  # same-day split: daily total 9,200 is in the band
    ])
    assert len(rows) == 1
    assert (rows[0]["customer_id"], rows[0]["near_threshold_days"], rows[0]["window_total"]) == ("C2", 3, 28500)


def test_band_edges_are_inclusive():
    rows = run_scenario("structuring_below_threshold_pattern", [
        txn("C2", DAY0, 8000), txn("C2", DAY0 + 1, 10000), txn("C2", DAY0 + 2, 9000),
    ])
    assert [r["near_threshold_days"] for r in rows] == [3]


def test_daily_total_above_threshold_is_outside_the_band():
    rows = run_scenario("structuring_below_threshold_pattern", [
        txn("C2", DAY0, 9000), txn("C2", DAY0 + 1, 9000), txn("C2", DAY0 + 2, 10000.01),
    ])
    assert rows == []


def test_two_near_threshold_days_are_not_enough():
    rows = run_scenario("structuring_below_threshold_pattern", [txn("C2", DAY0, 9500), txn("C2", DAY0 + 1, 9600)])
    assert rows == []


def test_pattern_older_than_the_lookback_window_is_ignored():
    rows = run_scenario("structuring_below_threshold_pattern", [
        txn("C2", DAY0, 9500), txn("C2", DAY0 + 1, 9500), txn("C2", DAY0 + 2, 9500),
        txn("OTHER", DAY0 + 30, 100),  # moves the as-of day 30 days later
    ])
    assert rows == []


# --- TM-02 rapid_movement ----------------------------------------------------------

def test_inflow_that_mostly_leaves_within_the_window_is_flagged():
    rows = run_scenario("rapid_movement", [
        txn("C3", DAY0, 50000, channel="WIRE", account="A3"),
        txn("C3", DAY0 + 2, 30000, direction="OUT", channel="WIRE", account="A3"),
        txn("C3", DAY0 + 3, 17000, direction="OUT", channel="WIRE", account="A3"),
    ])
    assert len(rows) == 1
    assert (rows[0]["account_id"], rows[0]["window_start"]) == ("A3", DAY0)
    assert rows[0]["outflow_ratio"] == pytest.approx(0.94)


def test_partial_outflow_is_not_flagged():
    rows = run_scenario("rapid_movement", [
        txn("C3", DAY0, 50000, channel="WIRE", account="A3"),
        txn("C3", DAY0 + 1, 30000, direction="OUT", channel="WIRE", account="A3"),
    ])
    assert rows == []


def test_outflow_after_the_window_is_not_flagged():
    rows = run_scenario("rapid_movement", [
        txn("C3", DAY0, 50000, channel="WIRE", account="A3"),
        txn("C3", DAY0 + 10, 49000, direction="OUT", channel="WIRE", account="A3"),
    ])
    assert rows == []


def test_amounts_below_minimum_inflow_are_ignored():
    rows = run_scenario("rapid_movement", [
        txn("C3", DAY0, 10000, channel="WIRE", account="A3"),
        txn("C3", DAY0 + 1, 10000, direction="OUT", channel="WIRE", account="A3"),
    ])
    assert rows == []


def test_overlapping_windows_produce_a_single_alert_per_account():
    rows = run_scenario("rapid_movement", [
        txn("C3", DAY0, 30000, channel="WIRE", account="A3"),
        txn("C3", DAY0 + 1, 30000, channel="WIRE", account="A3"),
        txn("C3", DAY0 + 2, 58000, direction="OUT", channel="WIRE", account="A3"),
    ])
    assert [(r["account_id"], r["window_start"]) for r in rows] == [("A3", DAY0)]


# --- TM-03 funnel_account ------------------------------------------------------------

def _funnel_out(amount=22000):
    return txn("C4", DAY0 + 4, amount, direction="OUT", channel="WIRE", account="F1")


def test_cash_from_many_depositors_and_branches_then_wired_out_is_flagged():
    deposits = [
        txn("C4", DAY0, 6000, account="F1", branch="B1", conductor="P1"),
        txn("C4", DAY0 + 1, 6000, account="F1", branch="B2", conductor="P2"),
        txn("C4", DAY0 + 2, 6000, account="F1", branch="B3", conductor="P3"),
        txn("C4", DAY0 + 3, 6000, account="F1", branch="B3", conductor="P4"),
    ]
    rows = run_scenario("funnel_account", deposits + [_funnel_out()])
    assert len(rows) == 1
    assert (rows[0]["account_id"], rows[0]["deposit_branches"], rows[0]["depositors"]) == ("F1", 3, 4)


def test_funnel_pattern_without_outflow_is_not_flagged():
    deposits = [txn("C4", DAY0 + i, 6000, account="F1", branch=f"B{i}", conductor=f"P{i}") for i in range(4)]
    assert run_scenario("funnel_account", deposits) == []


def test_single_depositor_at_single_branch_is_not_a_funnel():
    deposits = [txn("C4", DAY0 + i, 6000, account="F1", branch="B1", conductor="P1") for i in range(4)]
    assert run_scenario("funnel_account", deposits + [_funnel_out()]) == []


def test_many_depositors_at_one_branch_is_flagged():
    deposits = [txn("C4", DAY0 + i, 6000, account="F1", branch="B1", conductor=f"P{i}") for i in range(4)]
    rows = run_scenario("funnel_account", deposits + [_funnel_out()])
    assert [r["account_id"] for r in rows] == ["F1"]


# --- TM-04 new_account_pass_through ----------------------------------------------------

def _mule_activity(exit_amounts=(100000, 150000), prior=()):
    inbound = txn("C5", DAY0 + 10, 300000, channel="WIRE", account="N1", branch=None, counterparty="PAYER-1")
    exits = [
        txn("C5", DAY0 + 11 + i, amount, direction="OUT", channel="WIRE", account="N1")
        for i, amount in enumerate(exit_amounts)
    ]
    return list(prior) + [inbound] + exits


def _account(opened_day):
    return [{"account_id": "N1", "customer_id": "C5", "opened_day": opened_day}]


def test_first_time_large_wire_into_new_account_that_leaves_quickly_is_flagged():
    rows = run_scenario("new_account_pass_through", _mule_activity(), accounts=_account(DAY0))
    assert len(rows) == 1
    assert (rows[0]["account_id"], rows[0]["inbound_amount"], rows[0]["counterparty_id"]) == ("N1", 300000, "PAYER-1")
    assert rows[0]["exit_ratio"] == pytest.approx(250000 / 300000)


def test_established_account_is_not_flagged():
    rows = run_scenario("new_account_pass_through", _mule_activity(), accounts=_account(DAY0 - 400))
    assert rows == []


def test_previously_seen_counterparty_is_not_flagged():
    prior = [txn("C5", DAY0 + 5, 1000, channel="ACH", account="N1", counterparty="PAYER-1")]
    rows = run_scenario("new_account_pass_through", _mule_activity(prior=prior), accounts=_account(DAY0))
    assert rows == []


def test_funds_that_stay_in_the_account_are_not_flagged():
    rows = run_scenario("new_account_pass_through", _mule_activity(exit_amounts=(100000,)), accounts=_account(DAY0))
    assert rows == []


# --- TM-05 high_risk_jurisdiction_flows -----------------------------------------------
# XA/XB are ISO 3166 user-assigned codes: real lists are data maintained outside the rule.

LISTS = [
    {"country_code": "XA", "list_name": "TEST_HIGH_RISK", "valid_from_day": DAY0 - 100, "valid_to_day": None},
    {"country_code": "XB", "list_name": "TEST_HIGH_RISK", "valid_from_day": DAY0 - 100, "valid_to_day": DAY0 + 5},
]


def _wire(day, amount, country):
    return txn("C7", day, amount, direction="OUT", channel="WIRE", country=country, counterparty="BEN-1")


def test_wires_to_a_listed_jurisdiction_are_aggregated_and_flagged():
    rows = run_scenario("high_risk_jurisdiction_flows",
                        [_wire(DAY0 + 10, 6000, "XA"), _wire(DAY0 + 11, 6000, "XA")], jurisdictions=LISTS)
    assert [(r["customer_id"], r["country_code"], r["txn_count"], r["total_amount"]) for r in rows] == [
        ("C7", "XA", 2, 12000)]


def test_jurisdiction_delisted_before_the_transaction_is_not_flagged():
    rows = run_scenario("high_risk_jurisdiction_flows", [_wire(DAY0 + 10, 15000, "XB")], jurisdictions=LISTS)
    assert rows == []


def test_transaction_made_while_the_jurisdiction_was_listed_is_flagged():
    rows = run_scenario("high_risk_jurisdiction_flows", [_wire(DAY0 + 3, 15000, "XB")], jurisdictions=LISTS)
    assert [r["country_code"] for r in rows] == ["XB"]


def test_flows_below_the_minimum_are_ignored():
    rows = run_scenario("high_risk_jurisdiction_flows", [_wire(DAY0 + 10, 5000, "XA")], jurisdictions=LISTS)
    assert rows == []


# The same country on the same list twice, with overlapping periods (for example a
# list rebuilt from snapshots): each transaction must still count once.
OVERLAPPING = LISTS + [{"country_code": "XA", "list_name": "TEST_HIGH_RISK",
                        "valid_from_day": DAY0 - 50, "valid_to_day": None}]


def test_overlapping_listing_periods_do_not_double_count():
    rows = run_scenario("high_risk_jurisdiction_flows",
                        [_wire(DAY0 + 10, 6000, "XA"), _wire(DAY0 + 11, 6000, "XA")], jurisdictions=OVERLAPPING)
    assert [(r["txn_count"], r["total_amount"]) for r in rows] == [(2, 12000)]


def test_overlapping_listing_periods_do_not_lift_flows_over_the_minimum():
    rows = run_scenario("high_risk_jurisdiction_flows", [_wire(DAY0 + 10, 6000, "XA")], jurisdictions=OVERLAPPING)
    assert rows == []


def test_flows_are_reported_only_under_the_lists_in_force_on_the_day():
    # XA joined a second list after the wire: the wire belongs to the first list only.
    two_lists = LISTS + [{"country_code": "XA", "list_name": "TEST_SECOND_LIST",
                          "valid_from_day": DAY0 + 100, "valid_to_day": None}]
    rows = run_scenario("high_risk_jurisdiction_flows", [_wire(DAY0 + 10, 12000, "XA")], jurisdictions=two_lists)
    assert [r["list_name"] for r in rows] == ["TEST_HIGH_RISK"]


# --- TM-06 profile_deviation ------------------------------------------------------------

AS_OF = DAY0 + 300


def _baseline(monthly=10000):
    # Six payments spread over the 180 days before the 30-day recent window.
    return [txn("C6", AS_OF - 45 - 30 * i, monthly, channel="ACH", account="P1") for i in range(6)]


def _recent(amount):
    return [txn("C6", AS_OF, amount, channel="ACH", account="P1")]


def test_turnover_far_above_the_customers_own_baseline_is_flagged():
    rows = run_scenario("profile_deviation", _baseline() + _recent(45000))
    assert len(rows) == 1
    row = rows[0]
    assert (row["customer_id"], row["exceeds_baseline"], row["exceeds_kyc_profile"]) == ("C6", 1, 0)
    assert row["baseline_per_period"] == pytest.approx(10000)


def test_turnover_within_baseline_and_kyc_profile_is_not_flagged():
    customers = [{"customer_id": "C6", "expected_monthly_amount": 20000}]
    assert run_scenario("profile_deviation", _baseline() + _recent(25000), customers=customers) == []


def test_new_customer_far_above_kyc_expected_activity_is_flagged():
    customers = [{"customer_id": "C6", "expected_monthly_amount": 5000}]
    rows = run_scenario("profile_deviation", _recent(25000), customers=customers)
    assert [(r["exceeds_baseline"], r["exceeds_kyc_profile"], r["baseline_per_period"]) for r in rows] == [(0, 1, None)]


def test_activity_below_the_minimum_is_ignored():
    customers = [{"customer_id": "C6", "expected_monthly_amount": 1000}]
    assert run_scenario("profile_deviation", _recent(15000), customers=customers) == []


def _opened(day):
    return [{"account_id": "P1", "customer_id": "C6", "opened_day": day}]


def test_customer_younger_than_the_baseline_window_is_compared_with_kyc_only():
    # Opened 40 days ago: dividing 10 days of history by 180 would understate the baseline 18-fold.
    customers = [{"customer_id": "C6", "expected_monthly_amount": 20000}]
    activity = [txn("C6", AS_OF - 35, 10000, channel="ACH", account="P1")] + _recent(30000)
    rows = run_scenario("profile_deviation", activity, accounts=_opened(AS_OF - 40), customers=customers)
    assert rows == []


@pytest.mark.parametrize("opened_day,flagged", [(AS_OF - 209, True), (AS_OF - 208, False)])
def test_baseline_needs_history_from_the_first_day_of_the_window(opened_day, flagged):
    # The baseline window is the 180 days ending 30 days before AS_OF: AS_OF - 209 to AS_OF - 30.
    rows = run_scenario("profile_deviation", _baseline() + _recent(45000), accounts=_opened(opened_day))
    assert bool(rows) is flagged
