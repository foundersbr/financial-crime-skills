---
name: crypto-transaction-tracing
description: "Blockchain analysis methodology for tracing cryptocurrency transactions. Covers address clustering, entity attribution, cross-chain tracing, mixer/tumbler detection, and investigative workflows for financial crime cases."
---

# Crypto Transaction Tracing Skill

## When to Use

- Tracing illicit funds through blockchain networks
- Investigating ransomware payments, darknet market proceeds, or fraud proceeds
- Building transaction monitoring for crypto exchanges and VASPs
- Supporting SAR/STR filings with blockchain evidence
- Conducting due diligence on crypto addresses/entities
- Training investigators on blockchain forensics

## When NOT to Use

- **Facilitating money laundering** — this skill is purely defensive/investigative
- **Evading law enforcement tracing** — do not use to test obfuscation techniques
- **Investment analysis** — consult qualified financial advisors
- **Legal advice** — consult qualified counsel for regulatory matters

## Core Concepts

### Address vs. Entity

**Addresses** are pseudonymous identifiers on a blockchain. **Entities** are real-world actors (exchanges, mixers, darknet markets, individuals) that control clusters of addresses.

**Clustering Heuristics:**
| Heuristic | Description | Reliability |
|-----------|-------------|-------------|
| **Common Spend** | Multiple input addresses in one transaction = same owner | High |
| **Change Address** | Output sent back to sender = same owner | High |
| **Dusting/Poisoning** | Tiny amounts sent to link addresses | Medium (adversarial) |
| **Behavioral** | Timing, amounts, counterparties | Medium |
| **Off-chain Intelligence** | KYC data, forum posts, leaks | Variable |

### UTXO Model (Bitcoin, Litecoin, BCH, etc.)

```
Transaction:
  Inputs:  [UTXO from prev tx] + [UTXO from prev tx] → Proves common control
  Outputs: [Recipient] + [Change] → Change returns to sender
```

### Account Model (Ethereum, EVM chains, Solana, etc.)

- Externally Owned Accounts (EOA): Controlled by private key
- Contract Accounts: Controlled by code
- Trace via `eth_call`, `debug_traceTransaction`, event logs

## Investigation Workflow

### Phase 1: Address Identification (Hours 1-4)

```mermaid
graph TD
    A[Seed Address/Hash] --> B{Chain?}
    B -->|BTC| C[Blockchair/Blockstream/Blockchain.com]
    B -->|ETH| D[Etherscan/Alchemy/Infura]
    B -->|Multi| E[Chainalysis/TrM/CipherTrace/Scorechain]
    C --> F[Collect: TXs, Counterparties, Timestamps, Amounts]
    D --> F
    E --> F
    F --> G[Build Address Cluster]
    G --> H[Entity Attribution]
```

**Tools:**
- **Free**: Blockchain explorers, OXT.me, Walletexplorer.com, BitcoinAbuse.com
- **Professional**: Chainalysis Reactor, TRM Forensics, CipherTrace Investigator, Scorechain, Elliptic
- **Open Source**: BlockSci, GraphSense, Bitcoin-UTXO-Dump, Ethereum-ETL

### Phase 2: Cluster Expansion (Hours 4-24)

```python
def expand_cluster(seed_addresses, max_hops=3, min_confidence=0.7):
    """
    Expand address cluster using common-spend and change heuristics.
    
    Returns:
        dict: {address: {'cluster_id', 'confidence', 'heuristics', 'first_seen', 'last_seen'}}
    """
    cluster = {}
    frontier = set(seed_addresses)
    visited = set()
    cluster_id = 0
    
    for hop in range(max_hops):
        new_frontier = set()
        for addr in frontier:
            if addr in visited:
                continue
            visited.add(addr)
            
            # Get transactions
            txs = get_transactions(addr)
            
            for tx in txs:
                # Common spend: all inputs same owner
                if len(tx.inputs) > 1:
                    for inp in tx.inputs:
                        if inp.address not in cluster:
                            cluster[inp.address] = {
                                'cluster_id': cluster_id,
                                'confidence': 0.9,
                                'heuristics': ['common_spend'],
                                'via_tx': tx.hash
                            }
                            new_frontier.add(inp.address)
                
                # Change detection
                change_addr = identify_change_output(tx, addr)
                if change_addr and change_addr not in cluster:
                    cluster[change_addr] = {
                        'cluster_id': cluster_id,
                        'confidence': 0.85,
                        'heuristics': ['change_address'],
                        'via_tx': tx.hash
                    }
                    new_frontier.add(change_addr)
                
                # Counterparties
                for out in tx.outputs:
                    if out.address not in cluster and out.address not in seed_addresses:
                        cluster[out.address] = {
                            'cluster_id': cluster_id,
                            'confidence': 0.4,  # Lower - just counterparty
                            'heuristics': ['counterparty'],
                            'via_tx': tx.hash
                        }
        
        frontier = new_frontier
        if not frontier:
            break
        cluster_id += 1
    
    return cluster
```

### Phase 3: Entity Attribution (Hours 24-72)

**Attribution Sources:**

| Source | Coverage | Access |
|--------|----------|--------|
| **Exchange KYC** | Major CEXs | Subpoena / cooperation |
| **OXT.me / Walletexplorer** | Known clusters | Public |
| **Chainalysis/TrM labels** | 100M+ addresses | Subscription |
| **OFAC SDN List** | Sanctioned addresses | Public |
| **Ransomware trackers** | Known ransom addresses | Public (Ransomwhere, etc.) |
| **Darknet market scrapes** | Market deposit addresses | Research |
| **Forum/social media** | Self-disclosed addresses | OSINT |

**Attribution Confidence Levels:**
- **HIGH**: Direct KYC, signed message, dusting confirmation
- **MEDIUM**: Multiple heuristic convergence, reputable label provider
- **LOW**: Single heuristic, behavioral match only

### Phase 4: Cross-Chain Tracing

**Bridges & Swaps:**
```
BTC → [Bridge/WBTC] → ETH → [DEX Swap] → USDT → [CEX Deposit] → KYC
```

**Detection:**
- Monitor known bridge contracts (Multichain, Wormhole, cBridge, etc.)
- Track wrapped asset mint/burn events
- Correlate amounts/timestamps across chains
- DEX swaps: trace via router contracts (Uniswap, Curve, 1inch)

**Tools:**
- **Cross-chain explorers**: Chainalysis, TRM, Nansen, Arkham
- **Bridge analytics**: L2Beat, Wormhole Scan, LayerZero Scan
- **DEX analytics**: Dune Analytics, Nansen, Arkham

### Phase 5: Mixer/Tumbler Detection

**Known Mixers:**
| Mixer | Chain | Status | Detection |
|-------|-------|--------|-----------|
| Tornado Cash | ETH/BSC/Polygon | Sanctioned | Contract interaction |
| Wasabi Wallet | BTC | Active | CoinJoin txs (many inputs/outputs) |
| Samourai Whirlpool | BTC | Seized | CoinJoin, specific coord. |
| Sinbad | BTC | Active | Centralized mixing |
| FixedFloat / ChangeNOW | Multi | Active | Instant swap, no KYC |
| Railgun | ETH | Active | ZK-based privacy |

**Mixer Indicators:**
```yaml
# Sigma rule for Tornado Cash interaction
title: Tornado Cash Deposit/Withdrawal
id: crypto-mixer-tornado-001
status: experimental
description: Detects interaction with Tornado Cash contracts
logsource:
  category: blockchain
  product: ethereum
detection:
  selection:
    to_address: 
      - '0x722122dF12D4e14e13Ac3b6895a86e84145b6967'  # Tornado Cash 0.1 ETH
      - '0x910Cbd523D972eb0A6f4cA84817AfD7a171C8BC9'  # Tornado Cash 1 ETH
      - '0xA598C9b30C8C9Dd8cB5f1D8B4A1E5C8E5C7A9E8D'  # Tornado Cash 10 ETH
      - '0x47CE0C6eD5B0Ce3d3A51fdb1C52D668519728D0A'  # Tornado Cash 100 ETH
  condition: selection
fields:
  - from_address
  - to_address
  - value
  - tx_hash
  - block_number
level: critical
```

### Phase 6: Exchange Deposit Identification (Off-ramp)

**Goal:** Find where funds enter a KYC'd exchange for subpoena.

**Methods:**
1. **Cluster intersects known exchange deposit addresses** (from label providers)
2. **Behavioral**: Regular deposits to same address, round numbers, business hours
3. **Direct**: Victim reports exchange, or exchange freezes funds

**Exchange Deposit Patterns:**
- High-frequency, similar amounts
- Deposit address reuse (some exchanges)
- Memo/tag for destination-tag chains (XRP, XLM, EOS, etc.)

## Investigation Artifacts

### 1. Transaction Graph Export

**Format:** GraphML / JSON for Gephi, Maltego, Linkurious

```json
{
  "nodes": [
    {"id": "addr1", "type": "address", "cluster": 0, "entity": "Unknown", "balance": "1.23 BTC"},
    {"id": "addr2", "type": "address", "cluster": 0, "entity": "Unknown", "balance": "0.00 BTC"},
    {"id": "exch1", "type": "entity", "name": "Binance", "category": "CEX", "jurisdiction": "Cayman"}
  ],
  "edges": [
    {"source": "addr1", "target": "addr2", "tx_hash": "abc...", "value": "0.5 BTC", "timestamp": "2024-01-15T10:30:00Z", "heuristic": "common_spend"},
    {"source": "addr2", "target": "exch1", "tx_hash": "def...", "value": "0.5 BTC", "timestamp": "2024-01-16T14:22:00Z", "heuristic": "exchange_deposit"}
  ]
}
```

### 2. Funds Flow Summary

| Stage | Address/Entity | Inflow | Outflow | Net | Notes |
|-------|---------------|--------|---------|-----|-------|
| 1. Source | Victim wallet | — | 10 BTC | -10 BTC | Ransom payment |
| 2. Layer 1 | 3 addresses | 10 BTC | 9.8 BTC | -0.2 BTC | Mixer entry |
| 3. Mixer | Tornado Cash | 9.8 BTC | 9.5 BTC | -0.3 BTC | Fees |
| 4. Layer 2 | 12 addresses | 9.5 BTC | 9.3 BTC | -0.2 BTC | Peel chains |
| 5. Off-ramp | Binance deposit | 9.3 BTC | — | +9.3 BTC | **SUBPOENA TARGET** |

### 3. Attribution Evidence Package

For each attributed address:
- **Source**: Label provider / method
- **Confidence**: HIGH/MEDIUM/LOW
- **Supporting TXs**: Hashes proving link
- **Date Range**: First/last activity
- **Jurisdiction**: Entity's legal jurisdiction (for subpoena)

## Regulatory Reporting

### SAR/STR Narrative Template (Crypto)

```
SUSPICIOUS ACTIVITY REPORT - CRYPTOCURRENCY

Subject: [Entity/Individual Name if known, else "Unknown - Blockchain Address Cluster"]

Blockchain: [Bitcoin/Ethereum/Tron/etc.]
Cluster Size: [X addresses]
Total Value Traced: [USD equivalent]
Time Period: [Start date] to [End date]

KEY FINDINGS:
1. Funds originated from [source: ransomware/darknet/fraud/etc.]
2. Traced through [X] hops including [mixer/bridge/DEX]
3. Ultimately deposited at [Exchange Name] deposit address [address]
4. Exchange is [jurisdiction]-regulated [or unregulated/offshore]

EVIDENCE:
- Transaction graph attached (GraphML)
- Address cluster with attribution confidence levels
- Exchange deposit TX: [hash] on [date] for [amount]
- OFAC/Sanctions screening: [results]

REQUESTED ACTION:
- Subpoena to [Exchange] for account holder KYC
- Freeze of funds at deposit address
- International cooperation if exchange offshore
```

### FinCEN CTR Equivalent (US)

- **Form 8300** equivalent: No direct crypto CTR yet (proposed)
- **SAR Filing**: Required for ≥$5,000 suspicious crypto activity (FinCEN guidance)
- **BSA E-Filing**: Use "Virtual Currency" checkbox

## Tools Reference

### Open Source
| Tool | Purpose | Link |
|------|---------|------|
| **BlockSci** | Bitcoin analytics platform | github.com/citp/BlockSci |
| **GraphSense** | Multi-chain clustering | graphsense.info |
| **Ethereum-ETL** | Export Ethereum data to CSV/Parquet | github.com/blockchain-etl/ethereum-etl |
| **Bitcoin-UTXO-Dump** | UTXO set analysis | github.com/BlockchainCommons |
| **OXT.me** | Address clustering explorer | oxt.me |

### Commercial (Law Enforcement/Regulated Entity Access)
| Platform | Strengths |
|----------|-----------|
| **Chainalysis Reactor** | Best UI, largest label DB, court-accepted |
| **TRM Forensics** | Strong cross-chain, real-time monitoring |
| **CipherTrace** | Strong on DeFi, NFTs, regulatory reporting |
| **Elliptic** | Strong on risk scoring, compliance |
| **Scorechain** | Good EU coverage, cost-effective |
| **Nansen** | Smart money labeling, DeFi focus |
| **Arkham Intelligence** | Entity-focused, dossier building |

### Data Providers (Raw Data)
- **Alchemy / Infura / QuickNode**: RPC nodes
- **Dune Analytics**: SQL on decoded blockchain data
- **Flipside Crypto**: Similar to Dune
- **Allium**: Multi-chain decoded data

## Case Study: Gordon Beckstead ($50M+ Crypto Laundering)

**Flow:**
1. Business Email Compromise → USD wires to Kraken
2. Kraken → BTC → Multiple peel chains
3. BTC → Wasabi CoinJoin (3 rounds)
4. Post-mix → ETH via THORChain
5. ETH → DeFi (Uniswap) → USDT
6. USDT → Tron → Multiple exchanges (Binance, Huobi, OKX)
7. Exchanges → Fiat off-ramp to shell companies

**Detection Points:**
- Kraken deposit (KYC available)
- Wasabi CoinJoin fingerprint (equal output amounts)
- THORChain cross-chain swap (on-chain visible)
- Tron USDT cluster (exchange deposit addresses known)

**Result:** 14-month investigation, $32M recovered, 3 convictions

## Best Practices

### Evidence Preservation
- [ ] Hash all raw data (SHA-256)
- [ ] Store original RPC responses
- [ ] Screenshot explorer views with timestamps
- [ ] Chain of custody log for every artifact
- [ ] Export graphs in immutable format

### Operational Security
- [ ] Use dedicated investigation infrastructure
- [ ] Never use personal exchange accounts
- [ ] VPN/Tor for public explorer access
- [ ] Separate wallets per case
- [ ] Document tool versions used

### Quality Control
- [ ] Peer review cluster expansion
- [ ] Verify attribution with second source
- [ ] Test alternative hypotheses
- [ ] Document confidence levels explicitly
- [ ] Update as new data arrives

## References

- FATF Guidance on Virtual Assets and VASPs (2021, updated 2023)
- FinCEN Advisory FIN-2019-A003 (Crypto CTR/SAR guidance)
- Chainalysis Crypto Crime Reports (annual)
- TRM Labs Research Publications
- "Bitcoin Transaction Graph Analysis" — Harrigan & Fretter (2016)
- "An Analysis of Anonymity in Bitcoin" — Reid & Harrigan (2013)
- DOJ Press Releases: USAO cases (Beckstead, Lichtenstein/Morgan, etc.)
- OFAC Virtual Currency Guidance

## Related Skills

- `aml-detection-rules` — SIEM rules for crypto monitoring
- `payroll-tax-monitoring` — If float funds moved to crypto
- `ponzi-scheme-detection` — Crypto Ponzi tracing
- `sar-filing-guidelines` — Regulatory reporting procedures