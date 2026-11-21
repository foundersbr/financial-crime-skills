---
name: aml-detection-rules
description: "Sigma rules, Splunk queries, and SQL detection logic for identifying money laundering patterns in financial transaction data. Covers structuring, layering, integration, and scheme-specific indicators (Ponzi, payroll float, shell companies, crypto mixing)."
---

# AML Detection Rules Skill

## When to Use

- Building SIEM detection rules for AML transaction monitoring
- Writing Sigma rules for log sources (banking cores, SWIFT, ACH, wire transfers, crypto exchanges)
- Creating Splunk/Elastic queries for suspicious activity alerts
- Developing SQL logic for transaction monitoring systems
- Tuning existing AML rule sets to reduce false positives

## When NOT to Use

- **Executing or facilitating money laundering** — this skill is purely defensive
- **Evading detection** — do not use to test evasion techniques
- **Legal advice** — consult qualified counsel for regulatory compliance

## Core Detection Patterns

Based on analysis of 10 real-world accountant money laundering cases (US DOJ prosecutions 2015-2024), the following patterns emerge:

### 1. Payroll Tax Float Abuse (John Bean Pattern — $133M+)

**Indicators:**
- Employer withholding taxes collected but not remitted within statutory period
- Payroll account balances significantly exceeding expected tax liability
- Frequent intra-account transfers between payroll and operating accounts
- Delayed tax deposits correlating with cash flow pressure

**Sigma Rule:**
```yaml
title: Payroll Tax Float Abuse - Delayed Remittance
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
status: experimental
description: Detects payroll tax withholdings held beyond statutory deadline with unusual account activity
author: AML Detection Rules Skill
date: 2024-11-21
tags:
  - attack.t1589
  - aml.layering
logsource:
  category: financial
  product: banking_core
detection:
  selection:
    transaction_type: 'tax_withholding'
    days_since_collection: '>30'
  condition: selection and (account_balance > expected_liability * 3)
fields:
  - account_id
  - employer_ein
  - amount_withheld
  - days_outstanding
  - transfer_count
falsepositives:
  - Legitimate cash flow timing differences
  - Payroll processor errors
level: high
```

**Splunk Query:**
```splunk
index=financial sourcetype=transactions transaction_type=tax_withholding
| eval days_outstanding=now()-collection_date
| where days_outstanding > 2592000
| stats sum(amount) as total_withheld, count as txn_count, values(account_id) as accounts by employer_ein
| eval expected_liability=total_withheld * 1.1
| where total_withheld > expected_liability * 2
| table employer_ein, total_withheld, txn_count, accounts, days_outstanding
```

### 2. Mass Fraudulent Deduction Schemes (Jack Fisher Pattern — $1.3B+)

**Indicators:**
- High volume of identical or near-identical deduction claims across unrelated entities
- Deduction amounts disproportionate to entity revenue/asset base
- Common preparer/EFIN across high-deduction returns
- Rapid filing velocity near deadline

**Sigma Rule:**
```yaml
title: Mass Fraudulent Deduction Scheme - Preparer Anomaly
id: b2c3d4e5-f6a7-8901-bcde-f23456789012
status: experimental
description: Detects tax preparers filing unusually high deduction volumes across multiple clients
tags:
  - aml.integration
  - fraud.tax
logsource:
  category: tax_filing
  product: irs_efile
detection:
  selection:
    deduction_amount: '>100000'
  aggregation:
    group_by: preparer_efin
    threshold: '>50'
    timeframe: '30d'
  condition: selection and aggregation
fields:
  - preparer_efin
  - client_count
  - total_deductions
  - avg_deduction_per_client
  - filing_velocity
level: high
```

### 3. Crypto Mixing & Layering (Gordon Beckstead Pattern — $50M+)

**Indicators:**
- Rapid succession of deposits/withdrawals across multiple wallets/exchanges
- Use of known mixing services (Tornado Cash, Wasabi, Samourai, etc.)
- Chain-hopping (BTC → ETH → XMR → BTC)
- Round-number transfers, immediate forwardings
- Deposits from high-risk jurisdictions followed by clean-exchange withdrawals

**Sigma Rule:**
```yaml
title: Cryptocurrency Mixing/Layering Activity
id: c3d4e5f6-a7b8-9012-cdef-345678901234
status: experimental
description: Detects crypto transaction patterns consistent with mixing/layering
tags:
  - aml.layering
  - crypto.mixing
logsource:
  category: blockchain
  product: chainalysis
detection:
  selection:
    - service_type: 'mixer'
    - tx_pattern: 'chain_hop'
    - round_amount: true
    - immediate_forward: true
  timeframe: '1h'
  condition: 2 of selection
fields:
  - wallet_address
  - tx_hash
  - service_name
  - amount_usd
  - hop_count
  - destination_exchange
level: critical
```

### 4. High-Volume Cash Business Dilution (Rui Fang Yu Pattern — $20M+)

**Indicators:**
- Cash-intensive business (restaurant, car wash, laundry, ticket sales) with revenue per transaction << industry average
- Daily cash deposits just below $10K CTR threshold (structuring)
- Revenue growth inconsistent with foot traffic/physical capacity
- Owner/manager personal accounts receiving business cash withdrawals

**Sigma Rule:**
```yaml
title: Cash Business Revenue Dilution / Structuring
id: d4e5f6a7-b8c9-0123-defa-456789012345
status: experimental
description: Detects cash-intensive businesses with anomalous deposit patterns
tags:
  - aml.placement
  - aml.structuring
logsource:
  category: banking
  product: core_banking
detection:
  selection:
    business_type: ['restaurant', 'car_wash', 'laundromat', 'ticket_sales', 'convenience_store']
    deposit_amount: 9000..10000
    frequency: 'daily'
  condition: selection and (deposit_count > 20 in 30d)
fields:
  - business_name
  - ein
  - daily_deposit_avg
  - structuring_score
  - cash_withdrawal_to_owner
level: high
```

### 5. Ponzi Scheme Investment Reporting (Randolph Hirsch Pattern — $15.9M+)

**Indicators:**
- Consistently reported returns (8-12% annually) with zero/near-zero volatility
- New investor inflows perfectly tracking redemption requests
- Auditor/preparer with limited independence from promoter
- Complex feeder fund structures obscuring ultimate beneficiaries

**Sigma Rule:**
```yaml
title: Ponzi Scheme - Consistent Return Anomaly
id: e5f6a7b8-c9d0-1234-efab-567890123456
status: experimental
description: Detects investment vehicles reporting implausibly consistent returns
tags:
  - aml.integration
  - fraud.ponzi
logsource:
  category: investment
  product: fund_admin
detection:
  selection:
    reported_return_pct: 8..12
    return_volatility: '<0.5'
    track_record_months: '>24'
  condition: selection and (new_investor_flow ~ redemption_flow)
fields:
  - fund_name
  - advisor_crd
  - reported_return
  - volatility
  - new_investor_correlation
  - auditor_independence_flag
level: critical
```

### 6. Rapid Inter-Account Transfers (Douglas Richardson Pattern — 6 wire fraud counts)

**Indicators:**
- Daily/weekly circular transfers between 3+ accounts under common control
- Transfer amounts designed to avoid single-transaction monitoring thresholds
- Accounts at different institutions (fragmentation)
- Transfers reversing within 24-48 hours (round-tripping)

**Sigma Rule:**
```yaml
title: Circular Inter-Account Transfers / Round-Tripping
id: f6a7b8c9-d0e1-2345-fabc-678901234567
status: experimental
description: Detects rapid circular transfers between commonly controlled accounts
tags:
  - aml.layering
  - fraud.wire
logsource:
  category: wire_transfer
  product: fedwire
detection:
  selection:
    transfer_type: 'domestic_wire'
    counterparty_account: 'internal_or_related'
  aggregation:
    group_by: originator_id
    threshold: '>10'
    timeframe: '7d'
    circular_pattern: true
  condition: selection and aggregation
fields:
  - originator_id
  - account_cluster
  - transfer_count
  - total_volume
  - round_trip_count
  - institutions_involved
level: high
```

### 7. Fictitious Vendor/Expense Schemes (Jonathan Weston Pattern — $6.8M+)

**Indicators:**
- Vendors with no physical address, website, or business registration
- Recurring identical invoice amounts monthly
- Payments to vendors followed by rapid withdrawal/cash-out
- Vendor tax IDs matching shell company patterns
- Invoices for "consulting," "marketing," "management fees" with no deliverables

**Sigma Rule:**
```yaml
title: Fictitious Vendor / Shell Company Payments
id: a7b8c9d0-e1f2-3456-abcd-789012345678
status: experimental
description: Detects payments to vendors with shell company characteristics
tags:
  - aml.integration
  - fraud.ap
logsource:
  category: accounts_payable
  product: erp
detection:
  selection:
    vendor_age_days: '<90'
    invoice_description: ['consulting', 'marketing', 'management_fee', 'advisory']
    payment_frequency: 'monthly'
    identical_amounts: true
  enrichment:
    - vendor_verification: 'secretary_of_state'
    - address_verification: 'usps'
    - website_check: 'domain_age'
  condition: selection and (verification_failed > 2)
fields:
  - vendor_name
  - vendor_ein
  - invoice_amount
  - payment_date
  - verification_results
  - beneficiary_account
level: high
```

### 8. Personal Trust Exploitation (James Nix Pattern — $6M+)

**Indicators:**
- Fiduciary (CPA, attorney, trustee) directing client assets into self-controlled vehicles
- Client with diminished capacity or excessive reliance on advisor
- Investments lacking independent custody or third-party verification
- Advisor receiving "management fees" from both client and investment vehicle

**Sigma Rule:**
```yaml
title: Fiduciary Self-Dealing / Trust Exploitation
id: b8c9d0e1-f2a3-4567-bcde-890123456789
status: experimental
description: Detects fiduciaries directing client assets to self-interested vehicles
tags:
  - aml.integration
  - fraud.fiduciary
logsource:
  category: trust_account
  product: custody
detection:
  selection:
    fiduciary_role: ['cpa', 'attorney', 'trustee', 'financial_advisor']
    destination_vehicle: 'advisor_controlled'
    independent_custody: false
    dual_compensation: true
  condition: selection
fields:
  - fiduciary_name
  - client_id
  - vehicle_name
  - assets_transferred
  - fee_arrangement
  - custody_arrangement
level: critical
```

### 9. Structured Distribution to Straw Investors (Ronald Deabler Pattern — $5.3M+)

**Indicators:**
- Single source distributing to 10+ recipients in similar amounts ($250K-$1M each)
- Recipients with no apparent business relationship to source
- Recipients quickly redistributing funds (layering)
- "Investment" documentation created post-hoc

**Sigma Rule:**
```yaml
title: Single-Source Structured Distribution to Straw Parties
id: c9d0e1f2-a3b4-5678-cdef-901234567890
status: experimental
description: Detects one-to-many distributions with straw investor characteristics
tags:
  - aml.layering
  - aml.structuring
logsource:
  category: ach
  product: nacha
detection:
  selection:
    originator: 'single'
    recipient_count: '>10'
    amount_range: 250000..1000000
    amount_variance_pct: '<10'
  timeframe: '30d'
  condition: selection and (recipient_redistribution > 0.5)
fields:
  - originator_id
  - recipient_count
  - amount_per_recipient
  - redistribution_rate
  - relationship_verification
level: high
```

### 10. Cross-Border Layering via Offshore Entities (Angelica Mendoza Rubio Pattern — $5.1M+)

**Indicators:**
- Funds moving US → offshore (Mexico, Panama, Belize, BVI, Cayman) → US
- Offshore entity formed shortly before first transfer
- Real estate / business purchases offshore funded by US wires
- Subsequent repatriation as "foreign investment income" or "loan repayment"
- Use of nominee directors/shareholders

**Sigma Rule:**
```yaml
title: Cross-Border Layering via Offshore Entities
id: d0e1f2a3-b4c5-6789-defa-012345678901
status: experimental
description: Detects round-trip funds through offshore jurisdictions with nominee structures
tags:
  - aml.layering
  - aml.integration
  - offshore
logsource:
  category: international_wire
  product: swift
detection:
  selection:
    corridor: ['US->MX', 'US->PA', 'US->BZ', 'US->VG', 'US->KY', 'US->CY']
    return_corridor: ['MX->US', 'PA->US', 'BZ->US', 'VG->US', 'KY->US', 'CY->US']
    entity_age_days: '<365'
    nominee_director: true
  timeframe: '180d'
  condition: selection and (round_trip_volume > 0.7 * outbound_volume)
fields:
  - originator
  - offshore_entity
  - jurisdiction
  - outbound_amount
  - return_amount
  - entity_formation_date
  - beneficial_owner_disclosed
level: critical
```

## Rule Tuning Guidance

| Pattern | False Positive Drivers | Tuning Knobs |
|---------|------------------------|--------------|
| Payroll Float | Seasonal cash flow, processor delays | Adjust days threshold (25-45), require transfer count |
| Mass Deductions | Legitimate high-deduction industries | Whitelist known industries, increase client threshold |
| Crypto Mixing | Legitimate trading, DeFi | Exclude known exchange hot wallets, require mixer interaction |
| Cash Business | Legitimate high-cash businesses | Calibrate per industry benchmarks, require structuring + low revenue/transaction |
| Ponzi Returns | Stable value funds, fixed income | Require correlation between inflows/redemptions, check auditor independence |
| Circular Transfers | Treasury management, cash pooling | Whitelist known cash pool structures, require non-treasury purpose |
| Fictitious Vendors | New legitimate vendors | Require multiple verification failures, check for deliverables |
| Fiduciary Abuse | Legitimate advisory platforms | Require dual compensation + no independent custody |
| Straw Distribution | Legitimate payroll, distributions | Require no business relationship, check redistribution |
| Offshore Layering | Legitimate foreign investment | Require nominee + young entity + round-trip >70% |

## Deployment Checklist

- [ ] Map log sources to rule logsource categories
- [ ] Enrich with reference data (entity lists, OFAC, mixer wallets, offshore registries)
- [ ] Baseline each rule for 30 days in monitor-only mode
- [ ] Tune thresholds per false positive analysis
- [ ] Create investigation playbooks for each alert type
- [ ] Integrate with case management (SAR filing workflow)
- [ ] Schedule quarterly rule review with AML officer

## References

- FinCEN Advisory FIN-2020-A006 (COVID-19 Fraud)
- FinCEN Advisory FIN-2019-A003 (Business Email Compromise)
- FATF Guidance on Virtual Assets (2021)
- Wolfsberg Group Correspondent Banking Due Diligence
- Basel AML Index
- OCC Bulletin 2020-10 (National Banks AML)
- IRS LB&I Practice Unit: Employment Tax - Payroll Tax Float
- DOJ Press Releases: USAO cases referenced above

## Related Skills

- `accounting-fraud-indicators` — Red flags for auditors
- `ponzi-scheme-detection` — Investment fraud heuristics
- `payroll-tax-monitoring` — Payroll float controls
- `crypto-transaction-tracing` — Blockchain investigation
- `sar-filing-guidelines` — Regulatory reporting