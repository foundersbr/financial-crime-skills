---
name: crypto-transaction-tracing
description: Use when tracing cryptocurrency funds on UTXO chains such as Bitcoin or on account chains such as Ethereum, other EVM networks and Tron; when clustering addresses or judging how far a clustering or attribution can be trusted; when screening wallet addresses or transfers against sanctions lists or other watchlists; when funds pass through mixers, CoinJoin, bridges, swaps or peel chains; when investigating ransomware payments, pig-butchering or other scam proceeds, or address poisoning; or when preparing blockchain evidence for a SAR, a Travel Rule question or a records request to a virtual asset service provider.
---

# Crypto Transaction Tracing

A blockchain records every transfer but not who controls an address. Tracing
follows value from transaction to transaction. Clustering and attribution
infer who controls which addresses, so each inference needs evidence and a
confidence level. The costly mistakes are merging people who are not linked
(a CoinJoin, an exchange wallet), screening against the wrong version of a
list, and losing the exact on-chain data that a SAR or a records request
depends on.

## Files

| File | What it gives you |
|------|-------------------|
| [clustering.py](clustering.py) | Common-input-ownership clustering for Bitcoin. It skips CoinJoin-like and known-service transactions, stops at a size cap, records the transaction behind every link, and proposes change outputs without merging them. Standard library only |
| [screening.sql](screening.sql) | Point-in-time screening of deposits and withdrawals against dated watchlists, in portable SQL |
| [sigma/watchlist_counterparty.yml](sigma/watchlist_counterparty.yml) | The same screening as a Sigma rule for a SIEM; the list is injected at conversion time |

The repository's tests cover all three. The SQL has run on SQLite only.

## Quick reference

| Question | Short answer |
|----------|--------------|
| Do inputs spent together have one owner? | Usually (common-input-ownership), but not in a CoinJoin, a PayJoin or a service's batch |
| Is the change output the sender's? | Maybe. Treat it as a lead, never as a cluster member |
| Is Tornado Cash sanctioned? | Not since 21 March 2025. Transfers made while it was listed are still exposure for that period |
| How do I compare addresses? | Fold case on both sides to match; store and report the exact on-chain string |
| Which version of a list applies? | The one in force on the day of the transfer |
| SAR threshold for a US crypto exchange (an MSB)? | $2,000, filed within 30 calendar days of initial detection |
| Travel Rule threshold? | US $3,000; FATF USD/EUR 1,000; EU none |

## UTXO and account chains

| | UTXO: Bitcoin, Litecoin, Bitcoin Cash | Account: Ethereum and other EVM chains, Tron |
|---|---|---|
| What moves | A transaction spends whole earlier outputs and creates new ones, including change back to the spender | A transfer debits one account and credits another |
| Data you need | Each transaction, with the addresses and values of the outputs it spends, and an address index (Esplora/Electrs, Fulcrum) to find an address's transactions | Transactions, plus internal transfers made by contracts (execution traces from an archive node) and token transfers (event logs) |
| Ownership signal | Common-input-ownership; change detection | No co-spending. Weaker signals: several senders using one exchange deposit address, one address funding the gas of several others |
| Where tracing breaks | CoinJoin, PayJoin, custodial mixers, peel chains | Mixer contracts, swaps, bridges, address poisoning |

On account chains, value often moves where a plain transaction view does not
show it. ETH sent by a contract appears only in execution traces. Token
transfers appear only as `Transfer` events in the logs, with topic
`0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef`.
ERC-721 (NFT) transfers share that topic: an ERC-20 transfer has three
topics, an ERC-721 transfer has four. Token amounts are integers in the
token's own base unit, so read its `decimals` before converting.

## Clustering

| Heuristic | Rule | Confidence | Fails when |
|-----------|------|------------|------------|
| Common-input-ownership | Addresses spent as inputs of one transaction are controlled by one entity | High | CoinJoin (several people sign one transaction); PayJoin (the recipient adds an input, designed to be undetectable). A custodial service that sweeps customer deposits together does hold all the keys, so the cluster is the service, not a customer |
| Change output | In a two-output payment, the output whose script type matches the inputs, or the only non-round amount, is probably change | Low with one signal, medium when two agree | Wallets that randomise change; fiat-denominated payments; outputs of the same type |
| Known service | A label says the address belongs to an exchange, custodian, mixer or payment processor | As good as the label's source and date | Stale or wrong labels. Never merge a service's addresses into a customer's cluster |
| Exchange deposit address (account chains) | Addresses that send to the same exchange deposit address belong to one customer of that exchange | Medium | Shared or reused deposit addresses |
| Off-chain evidence | Records from a VASP, a signed message, seized devices, the subject's own statements | High when documentary | Documents that cannot be tied to the address |

Run the conservative expansion in `clustering.py`:

```python
from clustering import expand_cluster

# spends_of(address) returns the transactions the address appears in, built as
# clustering.Transaction objects:
#   Transaction(txid, input_addresses=(...), outputs=(TxOutput(address, value_sats), ...))
# It needs an address index (Esplora/Electrs, Fulcrum) or a warehouse table: Bitcoin
# Core's -txindex finds transactions by txid, not by address. Pass inputs and outputs
# whose script has no address (OP_RETURN, bare multisig) as "": they are never merged
# and never read as change. Keep amounts in integer satoshis. A bech32 seed in capitals
# (as in QR codes) is matched and reported in lower case, its canonical form.
result = expand_cluster(
    seed_address,
    spends_of,
    known_services=service_labels,  # address -> label; these wallets are never merged
    max_cluster_size=500,
)
evidence = [(link.address, link.linked_to, link.txid, link.heuristic, link.confidence)
            for link in result.links]                          # one row per member except the seed
skipped = [(item.txid, item.reason) for item in result.exclusions]  # CoinJoin-like or service txs
```

- `result.stop_reason` is set when the expansion reached `max_cluster_size`
  or the seed is a known service. A cluster that keeps growing has usually
  absorbed a service or crossed a heuristic failure: review the last links
  before using any of it.
- Every member has a `Link` naming the transaction that justifies it. A
  reviewer must be able to open that transaction and see the co-spend.
- `result.exclusions` belongs in the case file. It shows which transactions
  you chose not to use, and why.
- `change_candidates(tx)` returns at most one candidate, with its signals and
  confidence. It returns none when an output pays back to an input address:
  that output is the change, already in the cluster. The best corroboration
  is a later transaction that spends the candidate together with a cluster
  member, which makes it a common-input-ownership link.

## Tracing workflow

1. **Scope.** Record the seed addresses or transactions, the chain, the time
   window, the suspected source of the funds (ransomware, fraud, sanctions
   evasion) and the question: where did the funds go, or who controls them.
2. **Collect.** Use your own node, or two independent sources. Keep every
   raw response with its source, retrieval time and SHA-256 hash.
3. **Trace hop by hop.** Write one evidence row per hop (table below). Where
   traced funds mix with other funds, state the allocation rule you applied
   (for example first-in-first-out, or proportional) and use it consistently.
4. **Stop at services.** An exchange, custodian, mixer, bridge or payment
   processor ends the on-chain trace. Record the deposit, then continue with
   the service's records.
5. **Cluster and attribute.** Run `clustering.py` on the addresses that
   matter. Record each label's provider and date, and corroborate it with
   off-chain evidence.
6. **Report.** The narrative summarises the path; the hop table goes in the
   SAR's CSV attachment.

| Evidence field | Example | Why |
|----------------|---------|-----|
| Chain and txid | bitcoin, the full 64-character txid | Anyone can re-check the hop |
| Block height and UTC time | The block's height and timestamp | Orders the hops; fixes the list version and the price that apply |
| From and to | Exact on-chain strings | Base58 is case-sensitive: a lowercased address is another address |
| Amount | Integer base units (satoshis, wei, token units) and the asset | Floating point loses precision; tokens have their own decimals |
| USD value | Amount × price at the block time, with the price source | SAR thresholds and narrative totals |
| Rule | "Only output", "common-input-ownership link", "FIFO allocation", "bridge deposit matched to release" | Shows why the trace took this path |
| Confidence | High, medium or low | Separates observation from inference |
| Source | Node version or API, retrieval time, SHA-256 of the raw response | Chain of custody |

## Mixers and privacy services (status as of December 2026)

Mixer exposure is a risk indicator, not proof of laundering. Sanctions status
is a separate question that changes over time, so screen each transfer
against the list as it stood on the day of the transfer.

| Service | Chain | Status |
|---------|-------|--------|
| Tornado Cash | Ethereum and other EVM chains | Designated by OFAC in August 2022 and removed on 21 March 2025 ([Treasury](https://home.treasury.gov/news/press-releases/sb0057)), after the Fifth Circuit's *Van Loon* decision. Co-founder Roman Storm was convicted in August 2025 of conspiring to operate an unlicensed money transmitting business; the jury did not reach a verdict on the money laundering and sanctions counts ([DOJ](https://www.justice.gov/usao-sdny/pr/founder-tornado-cash-crypto-mixing-service-convicted-knowingly-transmitting-criminal)) |
| Samourai Wallet (Whirlpool) | Bitcoin | Seized in April 2024. Its founders were sentenced in November 2025 to five and four years for conspiring to operate an unlicensed money transmitting business ([DOJ](https://www.justice.gov/usao-sdny/pr/founders-samourai-wallet-cryptocurrency-mixing-service-sentenced-five-and-four-years)) |
| Wasabi Wallet | Bitcoin | zkSNACKs shut down its CoinJoin coordinator in June 2024; the wallet can still use other coordinators |
| Sinbad.io | Bitcoin | Designated by OFAC in November 2023 ([Treasury](https://home.treasury.gov/news/press-releases/jy1933)) |
| Blender.io | Bitcoin | Designated by OFAC in May 2022, the first mixer to be sanctioned ([Treasury](https://home.treasury.gov/news/press-releases/jy0768)) |
| ChipMixer, Bitcoin Fog, Helix | Bitcoin | Closed. ChipMixer was taken down in March 2023, Bitcoin Fog's operator was convicted in 2024, and Helix's operator pleaded guilty in 2021 |

- **Mixer contracts.** Load contract addresses from a maintained list with
  dates (the OFAC entry, for sanctioned ones), never from blog posts. Tornado
  Cash runs a separate pool contract per asset and denomination. A deposit
  and a withdrawal of the same denomination close in time are a lead, not a
  link.
- **CoinJoin.** Several inputs and several outputs of one value.
  `looks_like_coinjoin` in `clustering.py` is deliberately broad.
- **Custodial mixers.** Deposits to addresses labelled as the service. The
  output side cannot be linked on chain.

## Screening against watchlists

- **Sources.** OFAC SDN entries list digital currency addresses with their
  asset (for example XBT, ETH, USDT, TRX). Add your own lists: ransomware,
  scams, darknet markets. Keep for each entry the chain family, the address,
  the list, and the first and last day it was listed.
- **Matching.** Fold case on both sides. A checksummed EVM address (EIP-55
  mixed case) and its lowercase form are the same address, and bech32 may be
  written in capitals. A case variant of a base58 address is a different
  address that nobody controls, so folding cannot create a real false match.
  Never store or report the folded form.
- **EVM chains.** An externally owned address is the same key on every EVM
  chain: screen it on all the chains you support, and record the chain of
  each transfer. A contract address is different: on another chain the same
  address can hold another contract, deployed by someone else, so review
  cross-chain matches on listed contracts before acting on them.
- **Point in time.** A transfer is exposure if the address was listed on the
  day of the transfer. Re-screen the whole lookback whenever a list changes:
  an entry can reach you days after its listing date, and your own lists may
  date an address from its first use in a crime. A delisting does not erase
  exposure from the period when the address was listed.
- **Both directions.** Deposits from listed addresses, and withdrawals to them.
- **Indirect exposure.** Funds that reach a customer through intermediaries
  need tracing or a provider's risk score. Record the number of hops and the
  method.
- **Sanctions match.** It means blocking or rejecting, and a report to OFAC
  within 10 business days, on top of any SAR (see
  [sar-filing-guidelines](../sar-filing-guidelines/SKILL.md)).

[screening.sql](screening.sql) implements direct exposure. The Sigma rule
does the same in a SIEM. Sigma compares strings case-insensitively unless the
`cased` modifier is used, which suits EVM and bech32 addresses. Validate the
rule with `sigma check`. At conversion, a pySigma processing pipeline must
replace the `%crypto_watchlist%` placeholder with the list's addresses or with
a lookup in your SIEM; how depends on the backend. The rule has no listing
dates, so it suits real-time alerts on the current lists, and the SQL suits
look-backs.

## Typologies

| Typology | On chain | What to check |
|----------|----------|---------------|
| Peel chain | A large output is spent again and again: a small payment out, the rest to a new address, for many hops | Follow the large output. The small payments often reach exchange deposit addresses, which lead to records requests |
| Chain hopping | Funds bridged or swapped into another chain or asset (bridges, swap protocols, instant exchangers) | Match the deposit on the source chain to the release on the destination chain: by the bridge's deposit or message ID where it publishes one, otherwise by amount and time. Record the bridge as a hop with its own evidence |
| Address poisoning | Tiny or zero-value transfers from an address that copies the first and last characters of one the victim uses, so the victim later copies the wrong one from the history | Compare whole addresses, never prefixes. For withdrawals, warn when the destination shares the first and last characters of a recent counterparty but is a different address |
| Pig butchering | A victim groomed over weeks buys crypto at a regulated exchange and sends it to a fake investment platform; withdrawals are refused until "fees" are paid | FinCEN alert FIN-2023-Alert005, key term `FIN-2023-PIGBUTCHERING` |
| Ransomware | A payment to a new address, then fast movement through mixers, swaps and exchanges | FinCEN advisory FIN-2021-A004, key term `CYBER FIN-2021-A004`. A ransom paid to a sanctioned person can violate OFAC rules |

## Reporting

- **Thresholds.** A US crypto exchange or kiosk operator that is a money
  services business files a SAR at $2,000; a bank generally at $5,000. Both
  have 30 calendar days from initial detection. A bank that has not
  identified a suspect may take up to 30 more days; an MSB may not. See
  [sar-filing-guidelines](../sar-filing-guidelines/SKILL.md).
- **Key terms.** `CVC FIN-2019-A003` in field 2 and in the narrative, plus
  the typology's key term when one applies.
- **Narrative.** Chain, txids, exact addresses, amounts in base units and in
  USD with the price time, the path in brief, and each attribution with its
  source and confidence. Then what the institution did: blocked, rejected,
  restricted or closed.
- **Attachment.** The hop table, as the single CSV of up to 1 MB, described
  in the narrative.
- **Facts, not requests.** A SAR reports what happened; it does not ask for a
  subpoena or a freeze. If funds must be stopped urgently, also call law
  enforcement.
- **Information sharing.** In the US, financial institutions registered with
  FinCEN under section 314(b) may share information about possible money
  laundering with each other, for example to ask another exchange about a
  deposit address.
- **Travel Rule.** In the US, originator and beneficiary information travels
  with transmittals of $3,000 or more (31 CFR 1010.410(f)), which FinCEN
  applies to virtual currency in FIN-2019-G001. FATF Recommendation 16 uses
  USD/EUR 1,000. The EU has had no threshold since 30 December 2024 (see
  [jurisdictions.md](../sar-filing-guidelines/jurisdictions.md)).

## Real case: BitClub Network

BitClub Network was a $722 million fraud that ran from April 2014 to December
2019, selling shares in purported cryptocurrency mining pools and paying
investors to recruit others. Gordon Brad Beckstead, a former CPA, pleaded
guilty on 24 March 2022 (D.N.J.) to conspiracy to commit money laundering and
to aiding the preparation of a false tax return. He admitted that, at the
operator's direction, he set up entities to hide the operator's link to
BitClub, controlled their bank accounts, directed more than $50 million of
transfers to and from them, and gave financial institutions false
information about where the money came from. The operator's 2017 and 2018
tax returns, which Beckstead helped prepare, left out more than $60 million
of income
([DOJ](https://www.justice.gov/usao-nj/pr/nevada-man-admits-money-laundering-and-tax-offenses-related-bitclub-network-fraud-scheme)).
The laundering ran through entities, bank accounts and a professional, not a
mixer: when crypto proceeds reach fiat, follow the entities, the accounts and
the people who set them up.

## Common mistakes

- Merging every input of a CoinJoin, or of an exchange's batched withdrawal,
  into one owner.
- Treating a change candidate as a cluster member.
- Counting counterparties (outputs) as members of the sender's cluster.
- Letting a cluster grow into an exchange: a sudden jump in size usually
  means a service was absorbed.
- Screening old transfers against today's list, or dropping a delisted
  address from history.
- Comparing EVM addresses case-sensitively, or putting a lowercased base58
  address in a report or a records request.
- Reading only the top-level ETH value and missing internal transfers and
  token events, or counting NFT transfers as token amounts.
- Copying mixer or bridge contract addresses from blog posts into rules
  instead of loading them from a maintained, dated list.
- Presenting a commercial label as proof, without its provider, date and
  corroboration.
- Using the bank SAR threshold ($5,000) for a crypto exchange that is an
  MSB ($2,000).
- Asking for a subpoena or a freeze in the SAR narrative instead of
  reporting facts.

## References

- Meiklejohn et al., "A Fistful of Bitcoins: Characterizing Payments Among
  Men with No Names", IMC 2013.
- Harrigan and Fretter, "The Unreasonable Effectiveness of Address
  Clustering", 2016.
- Victor, "Address Clustering Heuristics for Ethereum", Financial
  Cryptography 2020.
- Möser and Narayanan, "Resurrecting Address Clustering in Bitcoin",
  Financial Cryptography 2022.
- Kappos et al., "How to Peel a Million: Validating and Expanding Bitcoin
  Clusters", USENIX Security 2022.
- FATF, "Updated Guidance for a Risk-Based Approach to Virtual Assets and
  Virtual Asset Service Providers", October 2021.
- FinCEN, FIN-2019-G001 (virtual currency business models) and FIN-2019-A003
  (illicit activity involving convertible virtual currency), May 2019.

## Related skills

- [aml-detection-rules](../aml-detection-rules/SKILL.md): fiat transaction monitoring, including flows to high-risk jurisdictions
- [sar-filing-guidelines](../sar-filing-guidelines/SKILL.md): thresholds, deadlines, key terms and the narrative
