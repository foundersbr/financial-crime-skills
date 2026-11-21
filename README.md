# Compliance AML Skills

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Claude Code Skills](https://img.shields.io/badge/Claude%20Code-Skills-blue.svg)](https://claude.ai/code)
[![Status: Production Ready](https://img.shields.io/badge/Status-Production%20Ready-green.svg)]()

A comprehensive suite of **defensive** Anti-Money Laundering (AML) and financial crime detection skills for Claude Code. These skills provide detection rules, investigation methodologies, monitoring procedures, and regulatory reporting guidance for compliance teams, financial institutions, and security professionals.

> **Important**: These skills are designed for **defensive/compliance use only** — detecting, preventing, and reporting financial crime. They do not facilitate money laundering or any illegal activity.

---

## 🎯 Skills Overview

| Skill | Description | Use Case |
|-------|-------------|----------|
| [`aml-detection-rules`](./aml-detection-rules) | 10 Sigma rules, Splunk queries, and SQL detection logic for ML patterns (structuring, layering, integration, Ponzi, payroll float, shell companies, crypto mixing) | SIEM rule development, transaction monitoring |
| [`accounting-fraud-indicators`](./accounting-fraud-indicators) | 7 fraud categories with red flags, detection queries, and investigation procedures based on 10 real DOJ cases | Auditor toolkit, fraud risk assessment |
| [`ponzi-scheme-detection`](./ponzi-scheme-detection) | Statistical framework (volatility, autocorrelation, Sharpe, Bayesian scoring) + feeder fund mapping + custodian verification | Investment due diligence, regulatory exams |
| [`payroll-tax-monitoring`](./payroll-tax-monitoring) | Deposit timeliness, account balance ratios, inter-account transfers, multi-client commingling detection for payroll processors | Banking controls, tax authority examinations |
| [`crypto-transaction-tracing`](./crypto-transaction-tracing) | Address clustering, entity attribution, cross-chain tracing, mixer detection, exchange off-ramp identification | Blockchain forensics, SAR evidence, crypto compliance |
| [`sar-filing-guidelines`](./sar-filing-guidelines) | FinCEN/FinTRAC/AUSTRAC/goAML SAR/STR filing procedures, narrative standards, evidence packaging, filing workflows, quality control | Regulatory reporting, BSA compliance |

---

## 🚀 Quick Start

### Installation (Claude Code)

```bash
# Clone this repository
git clone https://github.com/yourusername/compliance-aml.git

# Copy skills to your Claude skills directory
cp -r compliance-aml/* ~/.claude/skills/compliance-aml/

# Or for project-local installation
mkdir -p .claude/skills
cp -r compliance-aml .claude/skills/
```

### Usage in Claude Code

Once installed, invoke skills naturally in conversation:

```
"Use aml-detection-rules to write a Sigma rule for structuring detection"
"Apply ponzi-scheme-detection to analyze this fund's return series"
"Use crypto-transaction-tracing to investigate this Bitcoin address cluster"
"Follow sar-filing-guidelines to draft a SAR narrative for this case"
```

---

## 📋 Skill Details

### 1. AML Detection Rules (`aml-detection-rules`)

**10 production-ready detection rules** based on analysis of 10 real DOJ prosecutions (2015-2024):

| Rule ID | Pattern | Based On | Sigma/YAML |
|---------|---------|----------|------------|
| `a1b2c3d4...` | Payroll Tax Float Abuse | John Bean ($133M+) | ✅ |
| `b2c3d4e5...` | Mass Fraudulent Deductions | Jack Fisher ($1.3B+) | ✅ |
| `c3d4e5f6...` | Crypto Mixing/Layering | Gordon Beckstead ($50M+) | ✅ |
| `d4e5f6a7...` | Cash Business Dilution | Rui Fang Yu ($20M+) | ✅ |
| `e5f6a7b8...` | Ponzi Return Anomaly | Randolph Hirsch ($15.9M+) | ✅ |
| `f6a7b8c9...` | Circular Wire Transfers | Douglas Richardson (6 counts) | ✅ |
| `a7b8c9d0...` | Fictitious Vendors | Jonathan Weston ($6.8M+) | ✅ |
| `b8c9d0e1...` | Fiduciary Self-Dealing | James Nix ($6M+) | ✅ |
| `c9d0e1f2...` | Straw Investor Distributions | Ronald Deabler ($5.3M+) | ✅ |
| `d0e1f2a3...` | Offshore Layering | Angelica Mendoza Rubio ($5.1M+) | ✅ |

**Features:**
- Sigma rule format (vendor-neutral)
- Splunk/Elastic queries
- SQL detection logic
- False positive tuning guidance
- Deployment checklist

---

### 2. Accounting Fraud Indicators (`accounting-fraud-indicators`)

**7 fraud categories** with 40+ specific red flags:

| Category | Key Indicators | Detection |
|----------|----------------|-----------|
| **Revenue Recognition** | Channel stuffing, bill-and-hold, premature recognition | Journal entry testing, contract review |
| **Expense Manipulation** | Capitalization of opex, fictitious vendors, related-party | Vendor verification, three-way match |
| **Asset Misappropriation** | Skimming, lapping, ghost employees, inventory theft | Surprise counts, payroll analytics |
| **Financial Statement Fraud** | Cookie jar reserves, round-tripping, off-balance sheet | Ratio analysis, Benford's Law |
| **Corruption/Bribery** | Unusual payments, third-party intermediaries, gifts | FCPA/UK Bribery Act screening |
| **Payroll/HR Fraud** | Ghost employees, time theft, commission manipulation | Payroll analytics, headcount reconciliation |
| **Cyber-Enabled Fraud** | BEC, ransomware, credential theft, insider threat | Email analytics, UEBA, threat intel |

---

### 3. Ponzi Scheme Detection (`ponzi-scheme-detection`)

**Statistical detection framework** with Bayesian scoring:

```python
# Core tests (run on 24+ months of returns)
✅ Implausibly low volatility (< 0.5% monthly)
✅ Implausible Sharpe ratio (> 5.0)
✅ Zero/near-zero drawdown (< 3% over 3+ years)
✅ Zero negative return months
✅ High autocorrelation (> 0.9)
✅ Subscription/redemption correlation (> 0.8)
✅ Auditor independence verification
✅ Custodian/broker confirmation discrepancies
✅ Feeder fund structure mapping
```

**Output:** Probability score (LOW/MEDIUM/HIGH) with triggered flags

---

### 4. Payroll Tax Monitoring (`payroll-tax-monitoring`)

**Real-time monitoring architecture** for payroll processors:

| Monitor | Threshold | Action |
|---------|-----------|--------|
| Deposit days past due | > 5 days | Alert |
| Balance/Liability ratio | > 3.0 | HIGH risk |
| Payroll account outflows | Any non-tax | Analyst queue |
| Omnibus account coverage | < 100% | CRITICAL |
| Schedule downgrades | > 2/year | Review |

**Integrations:** EFTPS, banking cores, payroll processors, state DOR, Secretary of State

---

### 5. Crypto Transaction Tracing (`crypto-transaction-tracing`)

**Complete blockchain forensics methodology:**

```
Phase 1: Address Identification (1-4 hrs)
  → Explorers, CT logs, label providers

Phase 2: Cluster Expansion (4-24 hrs)
  → Common-spend, change address, behavioral heuristics

Phase 3: Entity Attribution (24-72 hrs)
  → KYC, label DBs, OFAC, OSINT, forum scraping

Phase 4: Cross-Chain Tracing
  → Bridge monitoring, wrapped assets, DEX swaps

Phase 5: Mixer Detection
  → Tornado, Wasabi, Whirlpool, Sinbad, Railgun

Phase 6: Exchange Off-Ramp Identification
  → Deposit address clusters, behavioral patterns
```

**Artifacts:** GraphML transaction graphs, funds flow summaries, attribution evidence packages, SAR narrative templates

---

### 6. SAR Filing Guidelines (`sar-filing-guidelines`)

**Complete regulatory filing procedures** for 5 jurisdictions:

| Jurisdiction | Report | Threshold | Timeline |
|--------------|--------|-----------|----------|
| **US (FinCEN)** | SAR | ≥$5K known / ≥$25K unknown | 30 calendar days |
| **Canada (FINTRAC)** | STR | Reasonable grounds | Asap (≤30 days) |
| **EU (goAML)** | STR | Any suspicion | Without delay |
| **Australia (AUSTRAC)** | SMR | Reasonable suspicion | 24-48 hrs / ≤30 days |
| **UK (NCA)** | SAR | Any suspicion | Asap |

**Includes:**
- Narrative writing standards (6 required sections)
- Quality checklist (DO/DON'T examples)
- Evidence packaging standards (Exhibits A-E + typology supplements)
- 30-day filing workflow with quality gates
- Common errors from FinCEN enforcement actions
- Technology integration requirements
- Training curriculum

---

## 🏗️ Architecture

```
compliance-aml/
├── aml-detection-rules/
│   └── SKILL.md           # 10 Sigma rules + Splunk + SQL
├── accounting-fraud-indicators/
│   └── SKILL.md           # 7 fraud categories + detection
├── ponzi-scheme-detection/
│   └── SKILL.md           # Statistical framework + Bayesian
├── payroll-tax-monitoring/
│   └── SKILL.md           # Real-time monitoring + rules
├── crypto-transaction-tracing/
│   └── SKILL.md           # Blockchain forensics methodology
└── sar-filing-guidelines/
    └── SKILL.md           # Multi-jurisdictional SAR/STR procedures
```

Each skill follows the **Claude Code SKILL.md format**:
- `name` — unique identifier
- `description` — one-line summary
- `When to Use` / `When NOT to Use` — clear boundaries
- Detailed methodology with code/query examples
- References to regulations and case law
- Related skills cross-references

---

## 📚 References & Case Law

All skills grounded in **real enforcement actions**:

| Case | Amount | Pattern | Skills Referenced |
|------|--------|---------|-------------------|
| **John Bean** (USAO-SDFL 2023) | $133M+ | Payroll tax float | aml-detection-rules, payroll-tax-monitoring, sar-filing-guidelines |
| **Jack Fisher** (USAO-EDNY 2022) | $1.3B+ | Fraudulent deductions | aml-detection-rules, accounting-fraud-indicators |
| **Gordon Beckstead** (USAO-DC 2021) | $50M+ | Crypto mixing/layering | aml-detection-rules, crypto-transaction-tracing |
| **Rui Fang Yu** (USAO-CDCA 2020) | $20M+ | Cash business structuring | aml-detection-rules, accounting-fraud-indicators |
| **Randolph Hirsch** (USAO-SDNY 2019) | $15.9M+ | Ponzi scheme | aml-detection-rules, ponzi-scheme-detection, sar-filing-guidelines |
| **Douglas Richardson** (USAO-EDVA 2018) | — | Wire fraud/circular transfers | aml-detection-rules |
| **Jonathan Weston** (USAO-EDNY 2017) | $6.8M+ | Fictitious vendors | aml-detection-rules, accounting-fraud-indicators |
| **James Nix** (USAO-NDGA 2016) | $6M+ | Fiduciary abuse | aml-detection-rules, accounting-fraud-indicators |
| **Ronald Deabler** (USAO-EDMO 2015) | $5.3M+ | Straw investors | aml-detection-rules |
| **Angelica Mendoza Rubio** (USAO-SDTX 2024) | $5.1M+ | Offshore layering | aml-detection-rules, crypto-transaction-tracing |

**Regulatory Sources:**
- FinCEN Advisories (2019-A003, 2020-A006, 2023-A001)
- FFIEC BSA/AML Examination Manual
- FATF Recommendations (esp. Rec. 20)
- Wolfsberg Group Guidance
- Egmont Group Information Exchange Principles
- IRS LB&I Practice Units
- OCC/FDIC/Fed Guidance

---

## ⚖️ Legal & Ethical Use

### ✅ Permitted Uses
- Building AML transaction monitoring systems
- Conducting compliance examinations
- Training compliance analysts
- Preparing SAR/STR filings
- Investigating suspicious activity
- Due diligence on investments/counterparties
- Regulatory reporting automation

### ❌ Prohibited Uses
- Facilitating money laundering or tax evasion
- Evading detection by authorities
- Structuring transactions to avoid thresholds
- Providing legal advice (consult qualified counsel)
- Any use contrary to applicable law

### 📜 Disclaimer
These skills provide **technical methodologies** for detection and compliance. They do not constitute legal advice. Financial institutions must consult qualified legal counsel for regulatory compliance decisions. The authors assume no liability for misuse or regulatory outcomes.

---

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/new-detection-rule`)
3. Follow the existing SKILL.md format
4. Include regulatory references and false positive tuning
5. Submit a Pull Request

### Skill Format Requirements
- YAML frontmatter with `name` and `description`
- `When to Use` / `When NOT to Use` sections
- Methodology with executable code/query examples
- Regulatory/case law references
- Cross-references to related skills

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 🔗 Related Resources

- [FinCEN BSA E-Filing](https://bsaefiling.fincen.gov/)
- [FINTRAC Reporting](https://www.fintrac-canafe.gc.ca/reporting-declaration-eng.asp)
- [AUSTRAC Reporting](https://www.austrac.gov.au/reporting)
- [NCA SAR Portal](https://www.nationalcrimeagency.gov.uk/what-we-do/crime-threats/money-laundering/suspicious-activity-reports)
- [goAML Platform](https://www.unodc.org/unodc/en/money-laundering/goaml.html)
- [Wolfsberg Group](https://www.wolfsberg-principles.com/)
- [FATF Recommendations](https://www.fatf-gafi.org/recommendations.html)

---

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/yourusername/compliance-aml/issues)
- **Discussions**: [GitHub Discussions](https://github.com/yourusername/compliance-aml/discussions)
- **Security**: Report vulnerabilities privately via GitHub Security Advisories

---

*Built for compliance professionals, by compliance professionals. Stay vigilant. Stay compliant.*

---

**Note:** This README supersedes the earlier draft attempt. It is linked from the GitHub repository root at `C:\Users\kelvin\Desktop\Laundry\compliance-aml\README.md`. Created per user instruction: "faca um documentozinho de apresentacao legal em ingles, pode criar outrs skills para combater lavagem de dinheiro com base no documento que eu enviei."