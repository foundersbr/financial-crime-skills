"""Conservative Bitcoin address clustering for AML investigations.

Implements the common-input-ownership heuristic (CIOH) with the safeguards that
make its output defensible as investigative evidence:

* an address joins the cluster only by being spent as an input together with a
  member: receiving funds says nothing about who controls the senders;
* transactions that look like CoinJoins are excluded and recorded, never merged;
* transactions spending a known service address (exchange, custodian, payment
  processor) are not merged: those inputs belong to the service's wallet;
* expansion stops at ``max_cluster_size``: a cluster that keeps growing has
  almost always absorbed a service or crossed a heuristic failure;
* counterparties (outputs) are never members;
* every link records the transaction and heuristic that justify it.

CIOH is strong but not certain: PayJoin transactions break it and cannot be
detected. Corroborate the links that matter with off-chain evidence.
Change-output detection is separate (``change_candidates``) and never merged
automatically.

No dependencies. ``spends_of`` can wrap any source that returns the
transactions an address appears in: an address index such as Esplora/Electrs
or Fulcrum, or a warehouse table. Bitcoin Core's ``-txindex`` is not enough:
it finds transactions by txid, not by address.
"""
from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

CIOH = "common-input-ownership"
ROUND_AMOUNT_SATS = 100_000  # payments are often round in BTC (0.001 steps); change rarely is
BECH32_PREFIXES = ("bc1", "tb1", "bcrt1")  # mainnet, testnet, regtest


@dataclass(frozen=True)
class TxOutput:
    address: str
    value_sats: int


@dataclass(frozen=True)
class Transaction:
    txid: str
    input_addresses: tuple[str, ...]
    outputs: tuple[TxOutput, ...]


@dataclass(frozen=True)
class Link:
    """Why ``address`` is in the cluster: co-spent with ``linked_to`` in ``txid``."""

    address: str
    linked_to: str
    txid: str
    heuristic: str
    confidence: str


@dataclass(frozen=True)
class Exclusion:
    """A transaction deliberately not used for clustering, and why."""

    txid: str
    reason: str


@dataclass(frozen=True)
class ClusterResult:
    seed: str
    members: frozenset[str]
    links: tuple[Link, ...]
    exclusions: tuple[Exclusion, ...]
    stop_reason: str | None  # None when the expansion completed


@dataclass(frozen=True)
class ChangeCandidate:
    address: str
    signals: tuple[str, ...]
    confidence: str


TransactionLookup = Callable[[str], Iterable[Transaction]]


def address_type(address: str) -> str:
    """Script type implied by the address prefix (mainnet, testnet, regtest)."""
    lowered = address.lower()
    if lowered.startswith(("bc1q", "tb1q", "bcrt1q")):
        return "segwit-v0"
    if lowered.startswith(("bc1p", "tb1p", "bcrt1p")):
        return "taproot"
    if address.startswith(("3", "2")):
        return "p2sh"
    if address.startswith(("1", "m", "n")):
        return "p2pkh"
    return "unknown"


def _canonical_address(address: str) -> str:
    """Bech32 is case-insensitive and canonically lower case (BIP 173); base58 is case-sensitive."""
    lowered = address.lower()
    return lowered if lowered.startswith(BECH32_PREFIXES) else address


def _most_repeated_value(tx: Transaction) -> tuple[int, int]:
    """The most repeated positive output value and how often it occurs; (0, 0) if none."""
    counts = Counter(output.value_sats for output in tx.outputs if output.value_sats > 0)
    return counts.most_common(1)[0] if counts else (0, 0)


def looks_like_coinjoin(tx: Transaction, min_equal_outputs: int = 2) -> bool:
    """Several input addresses and at least ``min_equal_outputs`` outputs of one value.

    Deliberately broad: it also flags batch payouts funded by several addresses
    and Stonewall-style transactions. Excluding those only costs recall, while
    merging a real CoinJoin fuses unrelated people into one "owner". Zero-value
    outputs (data carriers such as OP_RETURN) are not denominations and are ignored.
    """
    if len(set(tx.input_addresses)) < 2:
        return False
    return _most_repeated_value(tx)[1] >= min_equal_outputs


def _exclusion_reason(tx: Transaction, services: Mapping[str, str], min_equal_outputs: int) -> str | None:
    labels = sorted({services[key] for key in map(_canonical_address, tx.input_addresses) if key in services})
    if labels:
        return "spends known service address(es): " + ", ".join(labels)
    if looks_like_coinjoin(tx, min_equal_outputs):
        value, repeats = _most_repeated_value(tx)
        return f"possible CoinJoin: {repeats} outputs of {value} sats"
    return None


def _result(seed: str, members: set[str], links: list[Link], exclusions: list[Exclusion],
            stop_reason: str | None) -> ClusterResult:
    return ClusterResult(seed, frozenset(members), tuple(links), tuple(exclusions), stop_reason)


def _check_expansion_arguments(seed: str, max_cluster_size: int, min_equal_outputs: int) -> None:
    if not seed:
        raise ValueError("seed address is required")
    if max_cluster_size < 1:
        raise ValueError("max_cluster_size must be at least 1")
    if min_equal_outputs < 2:
        raise ValueError("min_equal_outputs must be at least 2")


def expand_cluster(
    seed: str,
    spends_of: TransactionLookup,
    *,
    known_services: Mapping[str, str] | None = None,
    max_cluster_size: int = 500,
    min_equal_outputs: int = 2,
) -> ClusterResult:
    """Grow the cluster of ``seed`` by common-input-ownership, conservatively.

    ``spends_of(address)`` returns transactions involving ``address``; only
    those where it is an input are used. ``known_services`` maps addresses to
    labels (exchange, custodian...) whose wallets must never be merged. Inputs
    without an address (empty strings) are never members. Addresses are
    compared and returned in canonical form: bech32 in lower case, base58 as given.
    """
    _check_expansion_arguments(seed, max_cluster_size, min_equal_outputs)
    services = {_canonical_address(address): label for address, label in (known_services or {}).items()}
    canonical_seed = _canonical_address(seed)
    if canonical_seed in services:
        return _result(canonical_seed, {canonical_seed}, [], [],
                       f"seed is a known service address ({services[canonical_seed]}): "
                       "request the service's records instead of clustering")
    members, links, exclusions = {canonical_seed}, [], []
    processed: set[str] = set()
    queue = deque([canonical_seed])
    while queue:
        address = queue.popleft()
        for tx in sorted(spends_of(address), key=lambda t: t.txid):
            inputs = {_canonical_address(a) for a in tx.input_addresses if a}
            if address not in inputs or tx.txid in processed:
                continue
            processed.add(tx.txid)
            reason = _exclusion_reason(tx, services, min_equal_outputs)
            if reason:
                exclusions.append(Exclusion(tx.txid, reason))
                continue
            for other in sorted(inputs - members):
                if len(members) >= max_cluster_size:
                    return _result(canonical_seed, members, links, exclusions,
                                   f"stopped at max_cluster_size={max_cluster_size}: "
                                   "review for a merged service or a heuristic failure")
                members.add(other)
                links.append(Link(other, address, tx.txid, CIOH, "high"))
                queue.append(other)
    return _result(canonical_seed, members, links, exclusions, None)


def change_candidates(tx: Transaction) -> tuple[ChangeCandidate, ...]:
    """Likely change output of a two-output payment, with the signals behind it.

    Signals: the only output whose script type matches all inputs; the only
    non-round output when the other is round. Two agreeing signals give medium
    confidence, one gives low, disagreeing signals give nothing. Wallets that
    randomise change and fiat-denominated payments defeat these signals, so
    candidates are leads to corroborate, never automatic cluster members.

    Outputs without an address or value (OP_RETURN data) are neither payment
    nor change and are ignored. Nothing is proposed when both remaining outputs
    pay one address, or when an output pays back to an input address: that
    output is the change and is already a member, so the other one is the payment.
    Addresses are compared, and the candidate returned, in canonical form.
    """
    outputs = [TxOutput(_canonical_address(o.address), o.value_sats)
               for o in tx.outputs if o.address and o.value_sats > 0]
    if len(outputs) != 2:
        return ()
    output_addresses = {output.address for output in outputs}
    input_addresses = {_canonical_address(a) for a in tx.input_addresses}
    if len(output_addresses) < 2 or output_addresses & input_addresses:
        return ()
    signals: dict[str, list[str]] = {output.address: [] for output in outputs}
    input_types = {address_type(a) for a in tx.input_addresses}
    if input_types != {"unknown"}:
        matching = [o for o in outputs if {address_type(o.address)} == input_types]
        if len(matching) == 1:
            signals[matching[0].address].append("only output whose script type matches the inputs")
    round_outputs = [o for o in outputs if o.value_sats % ROUND_AMOUNT_SATS == 0]
    if len(round_outputs) == 1:
        other = next(o for o in outputs if o is not round_outputs[0])
        signals[other.address].append("only non-round output")
    flagged = {address: tuple(found) for address, found in signals.items() if found}
    if len(flagged) != 1:
        return ()
    address, found = next(iter(flagged.items()))
    return (ChangeCandidate(address, found, "medium" if len(found) >= 2 else "low"),)
