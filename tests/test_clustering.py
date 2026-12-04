"""Tests for crypto-transaction-tracing/clustering.py (conservative address clustering)."""
from __future__ import annotations

import dataclasses
import importlib.util
import sys
from pathlib import Path

import pytest

MODULE_PATH = Path(__file__).resolve().parents[1] / "crypto-transaction-tracing" / "clustering.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("clustering", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules["clustering"] = module  # dataclasses resolve their module through sys.modules
    spec.loader.exec_module(module)
    return module


clustering = _load_module()


def tx(txid, inputs, outputs):
    return clustering.Transaction(
        txid=txid,
        input_addresses=tuple(inputs),
        outputs=tuple(clustering.TxOutput(address, value) for address, value in outputs),
    )


def lookup(*transactions):
    """Worst-case lookup: returns every transaction touching the address, as input OR output."""
    def transactions_of(address):
        return [t for t in transactions
                if address in t.input_addresses or any(o.address == address for o in t.outputs)]
    return transactions_of


PAYMENT = tx("t1", ["bc1qseed", "bc1qa", "bc1qb"], [("bc1qmerchant", 50_000), ("bc1qchange", 12_345)])


# --- common-input-ownership --------------------------------------------------------

def test_co_spent_inputs_join_the_cluster_with_per_link_evidence():
    result = clustering.expand_cluster("bc1qseed", lookup(PAYMENT))
    assert result.members == frozenset({"bc1qseed", "bc1qa", "bc1qb"})
    assert [(l.address, l.linked_to, l.txid, l.heuristic, l.confidence) for l in result.links] == [
        ("bc1qa", "bc1qseed", "t1", "common-input-ownership", "high"),
        ("bc1qb", "bc1qseed", "t1", "common-input-ownership", "high"),
    ]


def test_receiving_in_a_multi_input_transaction_does_not_merge_the_senders():
    received = tx("t1", ["bc1qx", "bc1qy"], [("bc1qseed", 100_000)])
    result = clustering.expand_cluster("bc1qseed", lookup(received))
    assert result.members == frozenset({"bc1qseed"})
    assert result.links == ()


def test_counterparties_are_never_members():
    result = clustering.expand_cluster("bc1qseed", lookup(PAYMENT))
    assert not {"bc1qmerchant", "bc1qchange"} & result.members


def test_expansion_is_transitive_across_transactions():
    first = tx("t1", ["bc1qseed", "bc1qa"], [("bc1qm", 10_000)])
    second = tx("t2", ["bc1qa", "bc1qc"], [("bc1qn", 20_000)])
    result = clustering.expand_cluster("bc1qseed", lookup(first, second))
    assert result.members == frozenset({"bc1qseed", "bc1qa", "bc1qc"})
    assert ("bc1qc", "bc1qa", "t2") in [(l.address, l.linked_to, l.txid) for l in result.links]


def test_transaction_seen_first_as_a_receipt_is_used_once_its_input_joins():
    first = tx("t1", ["bc1qseed", "bc1qa"], [("bc1qm", 10_000)])
    second = tx("t2", ["bc1qa", "bc1qc"], [("bc1qseed", 5_000)])  # seed only receives here
    result = clustering.expand_cluster("bc1qseed", lookup(first, second))
    assert "bc1qc" in result.members


def test_each_transaction_produces_links_once():
    result = clustering.expand_cluster("bc1qseed", lookup(PAYMENT))
    assert len(result.links) == 2


def test_inputs_without_an_address_are_never_members_or_bridges():
    # "" stands for an input whose script has no decodable address.
    first = tx("t1", ["bc1qseed", ""], [("bc1qm", 10_000)])
    second = tx("t2", ["", "bc1qstranger"], [("bc1qn", 20_000)])
    result = clustering.expand_cluster("bc1qseed", lookup(first, second))
    assert result.members == frozenset({"bc1qseed"})


# --- exclusions and stop conditions ------------------------------------------------

def test_coinjoin_like_transactions_are_excluded_and_recorded():
    coinjoin = tx("cj", ["bc1qseed", "bc1qp1", "bc1qp2", "bc1qp3"],
                  [(f"bc1qo{i}", 100_000) for i in range(4)])
    result = clustering.expand_cluster("bc1qseed", lookup(coinjoin))
    assert result.members == frozenset({"bc1qseed"})
    assert [e.txid for e in result.exclusions] == ["cj"]
    assert result.exclusions[0].reason.startswith("possible CoinJoin")


def test_equal_outputs_from_a_single_input_address_are_not_a_coinjoin():
    batch = tx("b", ["bc1qseed"], [(f"bc1qo{i}", 50_000) for i in range(3)])
    assert not clustering.looks_like_coinjoin(batch)


def test_coinjoin_detection_needs_repeated_output_values():
    assert not clustering.looks_like_coinjoin(tx("t", ["bc1qa", "bc1qb"], [("bc1qo1", 50_000), ("bc1qo2", 70_000)]))
    assert clustering.looks_like_coinjoin(tx("t", ["bc1qa", "bc1qb"], [("bc1qo1", 50_000), ("bc1qo2", 50_000)]))


def test_transactions_spending_known_service_addresses_are_not_merged():
    services = {"bc1qexchangehot": "Example Exchange hot wallet"}
    sweep = tx("sweep", ["bc1qseed", "bc1qexchangehot", "bc1qotheruser"], [("bc1qexchangecold", 900_000)])
    result = clustering.expand_cluster("bc1qseed", lookup(sweep), known_services=services)
    assert result.members == frozenset({"bc1qseed"})
    assert result.exclusions[0].txid == "sweep"
    assert "Example Exchange hot wallet" in result.exclusions[0].reason


def test_seed_that_is_a_known_service_is_not_clustered():
    services = {"bc1qseed": "Example Exchange deposit address"}
    result = clustering.expand_cluster("bc1qseed", lookup(PAYMENT), known_services=services)
    assert result.members == frozenset({"bc1qseed"})
    assert "Example Exchange deposit address" in result.stop_reason


def test_service_labels_match_bech32_addresses_written_in_capitals():
    services = {"BC1QEXCHANGEHOT": "Example Exchange hot wallet", "BC1QSEED2": "Example deposit address"}
    sweep = tx("sweep", ["bc1qseed", "bc1qexchangehot"], [("bc1qexchangecold", 900_000)])
    result = clustering.expand_cluster("bc1qseed", lookup(sweep), known_services=services)
    assert (result.members, [e.txid for e in result.exclusions]) == (frozenset({"bc1qseed"}), ["sweep"])
    assert "Example deposit address" in clustering.expand_cluster("bc1qseed2", lookup(), known_services=services).stop_reason


def test_bech32_seed_in_capitals_expands_like_the_canonical_address():
    # BIP 173 suggests capitals in QR codes; chain data uses the canonical lower case.
    result = clustering.expand_cluster("BC1QSEED", lookup(PAYMENT))
    assert (result.seed, result.members) == ("bc1qseed", frozenset({"bc1qseed", "bc1qa", "bc1qb"}))


def test_case_variants_of_one_bech32_address_are_one_member():
    mixed = tx("t1", ["bc1qseed", "BC1QSEED", "bc1qb"], [("bc1qm", 10_000)])
    assert clustering.expand_cluster("bc1qseed", lookup(mixed)).members == frozenset({"bc1qseed", "bc1qb"})


def test_base58_service_labels_stay_case_sensitive():
    # A case variant of a base58 address is a different address, not the labelled one.
    services = {"1examplehot": "Example Exchange hot wallet"}
    payment = tx("t1", ["bc1qseed", "1ExampleHot"], [("bc1qm", 10_000)])
    result = clustering.expand_cluster("bc1qseed", lookup(payment), known_services=services)
    assert "1ExampleHot" in result.members


def test_expansion_stops_at_the_cluster_size_cap():
    big = tx("t1", ["bc1qseed"] + [f"bc1qa{i}" for i in range(10)], [("bc1qm", 1)])
    result = clustering.expand_cluster("bc1qseed", lookup(big), max_cluster_size=5)
    assert len(result.members) == 5
    assert "max_cluster_size" in result.stop_reason


def test_complete_expansion_has_no_stop_reason():
    assert clustering.expand_cluster("bc1qseed", lookup(PAYMENT)).stop_reason is None


def test_cluster_that_reaches_the_cap_exactly_completes():
    result = clustering.expand_cluster("bc1qseed", lookup(PAYMENT), max_cluster_size=3)
    assert (len(result.members), result.stop_reason) == (3, None)


def test_an_excluded_transaction_is_recorded_once():
    link = tx("t1", ["bc1qseed", "bc1qa"], [("bc1qm", 10_000)])
    coinjoin = tx("cj", ["bc1qseed", "bc1qa", "bc1qp"], [("bc1qo1", 100_000), ("bc1qo2", 100_000)])
    result = clustering.expand_cluster("bc1qseed", lookup(link, coinjoin))
    assert [e.txid for e in result.exclusions] == ["cj"]


def test_min_equal_outputs_is_applied_when_expanding():
    two_equal = tx("t1", ["bc1qseed", "bc1qa"], [("bc1qo1", 100_000), ("bc1qo2", 100_000)])
    assert clustering.expand_cluster("bc1qseed", lookup(two_equal)).members == frozenset({"bc1qseed"})
    assert "bc1qa" in clustering.expand_cluster("bc1qseed", lookup(two_equal), min_equal_outputs=3).members


def test_zero_value_outputs_are_not_coinjoin_denominations():
    data_carrier = tx("t", ["bc1qa", "bc1qb"], [("", 0), ("", 0), ("bc1qo", 1_234)])
    assert not clustering.looks_like_coinjoin(data_carrier)


# --- result contract ---------------------------------------------------------------

def test_result_does_not_depend_on_lookup_order():
    first = tx("t1", ["bc1qseed", "bc1qa"], [("bc1qm", 10_000)])
    second = tx("t2", ["bc1qseed", "bc1qc"], [("bc1qn", 20_000)])
    forward = clustering.expand_cluster("bc1qseed", lookup(first, second))
    backward = clustering.expand_cluster("bc1qseed", lookup(second, first))
    assert forward == backward


def test_result_is_immutable():
    result = clustering.expand_cluster("bc1qseed", lookup())
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.members = frozenset()


@pytest.mark.parametrize("kwargs", [
    {"seed": ""},
    {"seed": "bc1qseed", "max_cluster_size": 0},
    {"seed": "bc1qseed", "min_equal_outputs": 1},
])
def test_invalid_arguments_are_rejected(kwargs):
    with pytest.raises(ValueError):
        clustering.expand_cluster(spends_of=lookup(), **kwargs)


# --- change-output candidates ----------------------------------------------------------

def test_change_output_with_two_agreeing_signals_is_medium_confidence():
    payment = tx("t", ["bc1qinput"], [("3PaymentAddress", 5_000_000), ("bc1qchangeaddress", 1_234_567)])
    candidates = clustering.change_candidates(payment)
    assert [(c.address, c.confidence, len(c.signals)) for c in candidates] == [("bc1qchangeaddress", "medium", 2)]


def test_single_signal_gives_low_confidence():
    payment = tx("t", ["bc1qinput"], [("bc1qpayment", 5_000_000), ("bc1qchange", 1_234_567)])
    assert [(c.address, c.confidence) for c in clustering.change_candidates(payment)] == [("bc1qchange", "low")]


def test_conflicting_signals_give_no_candidate():
    ambiguous = tx("t", ["bc1qinput"], [("bc1qsametype", 5_000_000), ("3OtherType", 1_234_567)])
    assert clustering.change_candidates(ambiguous) == ()


def test_change_heuristic_only_applies_to_two_output_transactions():
    # bc1qa would be a clear candidate (only type match, only non-round) if the rule ran on 3 outputs
    three = tx("t", ["bc1qinput"], [("bc1qa", 1_234_567), ("3b", 5_000_000), ("3c", 7_000_000)])
    assert clustering.change_candidates(three) == ()


def test_unknown_input_script_type_gives_no_type_signal():
    unknown_inputs = tx("t", ["0xinput"], [("0xpayment", 1_234_567), ("bc1qother", 7_654_321)])
    assert clustering.change_candidates(unknown_inputs) == ()


def test_two_outputs_to_the_same_address_give_no_candidate():
    split = tx("t", ["bc1qinput"], [("bc1qpay", 5_000_000), ("bc1qpay", 1_234_567)])
    assert clustering.change_candidates(split) == ()


def test_output_back_to_an_input_address_gives_no_candidate():
    # The change returns to bc1qinput (already a member); the non-round output is the payment.
    reuse = tx("t", ["bc1qinput"], [("bc1qinput", 1_000_000), ("bc1qpayee", 1_234_567)])
    assert clustering.change_candidates(reuse) == ()


@pytest.mark.parametrize("input_address,change_address", [("BC1QA", "bc1qa"), ("bc1qa", "BC1QA")])
def test_change_back_to_an_input_written_in_another_case_gives_no_candidate(input_address, change_address):
    reuse = tx("t", [input_address], [(change_address, 1_234_567), ("bc1qpay", 5_000_000)])
    assert clustering.change_candidates(reuse) == ()


def test_data_carrier_output_is_neither_payment_nor_change():
    # One payment plus an OP_RETURN output (no address, value 0): there is no change.
    payment_with_data = tx("t", ["bc1qinput"], [("bc1qpayee", 1_234_567), ("", 0)])
    assert clustering.change_candidates(payment_with_data) == ()


def test_zero_value_anchor_output_is_ignored():
    # A pay-to-anchor output carries no value; it only lets a child transaction pay the fee.
    with_anchor = tx("t", ["bc1qinput"], [("bc1qpayee", 1_234_567), ("bc1pfeessrawgf", 0)])
    assert clustering.change_candidates(with_anchor) == ()


def test_output_without_an_address_is_never_proposed_as_change():
    bare_script = tx("t", ["1Input"], [("", 1_234_567), ("bc1qpayee", 5_000_000)])
    assert clustering.change_candidates(bare_script) == ()


def test_data_carrier_output_does_not_hide_the_change():
    payment_with_data = tx("t", ["bc1qinput"], [("1Payee", 5_000_000), ("bc1qchange", 1_234_567), ("", 0)])
    (candidate,) = clustering.change_candidates(payment_with_data)
    assert (candidate.address, candidate.confidence) == ("bc1qchange", "medium")


@pytest.mark.parametrize("address,expected", [
    ("bc1qexample", "segwit-v0"), ("BC1QEXAMPLE", "segwit-v0"), ("tb1qexample", "segwit-v0"),
    ("bc1pexample", "taproot"), ("3Example", "p2sh"), ("2Example", "p2sh"),
    ("1Example", "p2pkh"), ("mExample", "p2pkh"), ("0xabc", "unknown"),
])
def test_address_type_from_prefix(address, expected):
    assert clustering.address_type(address) == expected
