---
name: sar-filing-guidelines
description: "Suspicious Activity Report (SAR) and Suspicious Transaction Report (STR) filing procedures for financial institutions. Covers regulatory requirements, narrative writing, evidence packaging, filing timelines, and quality control for FinCEN/FinTRAC/AUSTRAC/goAML submissions."
---

# SAR/STR Filing Guidelines Skill

## When to Use

- Preparing SAR/STR filings for financial institutions
- Building SAR filing workflows in compliance systems
- Training AML analysts on narrative writing standards
- Quality assurance review of SAR filings
- Regulatory examination preparation
- Converting investigation findings into regulatory reports

## When NOT to Use

- **Evading SAR filing requirements** — this skill supports compliance
- **Structuring transactions to avoid thresholds** — illegal
- **Legal advice** — consult qualified counsel for specific cases
- **Filing on behalf of others without authorization** — unauthorized practice

## Regulatory Framework

### United States (FinCEN)

| Requirement | Threshold | Timeline | Form |
|-------------|-----------|----------|------|
| **SAR** | ≥$5,000 (known suspect), ≥$25,000 (unknown) | 30 calendar days from detection | FinCEN SAR (BSA E-Filing) |
| **CTR** | >$10,000 cash | 15 calendar days | FinCEN CTR |
| **Form 8300** | >$10,000 cash (trade/business) | 15 calendar days | IRS Form 8300 |
| **FBAR** | >$10,000 foreign accounts | Annual (April 15) | FinCEN Form 114 |

**Key Regulations:**
- **31 CFR § 1020.320**: SAR filing requirements
- **31 CFR § 1010.306**: CTR filing requirements
- **FinCEN Advisory FIN-2019-A003**: BEC/payroll fraud
- **FinCEN Advisory FIN-2020-A006**: COVID-19 fraud
- **FinCEN Advisory FIN-2023-A001**: Investment fraud/Ponzi

### Canada (FINTRAC)

| Report | Threshold | Timeline |
|--------|-----------|----------|
| **STR** | Reasonable grounds to suspect ML/TF | As soon as practicable (≤30 days) |
| **LCTR** | ≥$10,000 CAD cash | 15 calendar days |
| **EFT** | ≥$10,000 CAD international EFT | 5 business days |
| **CCR** | ≥$10,000 CAD casino | 15 calendar days |

**Guidance:** FINTRAC Guidelines 1-10, especially Guideline 2 (Suspicious Transactions)

### European Union (goAML / National FIUs)

- **4AMLD/5AMLD/6AMLD**: Harmonized SAR/STR requirements
- **Threshold**: No minimum — any suspicion triggers obligation
- **Timeline**: "Without delay" (typically ≤30 days)
- **Platform**: goAML (standardized XML schema)

### Australia (AUSTRAC)

| Report | Threshold | Timeline |
|--------|-----------|----------|
| **SMR** | Reasonable suspicion | 24-48 hours (high risk), ≤30 days |
| **TTR** | ≥$10,000 AUD cash | 10 business days |
| **IFTR** | ≥$10,000 AUD international | 10 business days |

### United Kingdom (NCA SAR Portal)

- **SAR**: Suspicion of ML/POCA offences
- **Threshold**: No minimum
- **Timeline**: "As soon as practicable"
- **DAML**: Defence Against Money Laundering request if ongoing

## SAR Filing Decision Matrix

```mermaid
graph TD
    A[Alert/Investigation Complete] --> B{Meets Filing Threshold?}
    B -->|No| C[Document Decision Not to File]
    B -->|Yes| D{High Risk / Ongoing?}
    D -->|Yes| E[File SAR + Request DAML/Keep Open]
    D -->|No| F[File Standard SAR]
    C --> G[Retain Records 5 Years]
    E --> G
    F --> G
```

### Mandatory Filing Triggers (File SAR Regardless of Amount)

- [ ] **Insider abuse** — Employee/officer/director involvement
- [ ] **Computer intrusion** — Unauthorized system access
- [ ] **Terrorist financing** — OFAC/SDN match, known TF typology
- [ ] **Human trafficking** — Known indicators (FINCEN Advisory 2020)
- [ ] **Elder financial exploitation** — Vulnerable adult victimization
- [ ] **Ransomware payment** — Known ransomware wallet interaction
- [ ] **Sanctions evasion** — OFAC/Consolidated list circumvention

## Narrative Writing Standards

### FinCEN SAR Narrative Structure (Required Sections)

```
SECTION 1: SUMMARY (1-2 paragraphs)
- Who: Subject(s) name, ID, role
- What: Suspicious activity type
- When: Date range
- Where: Accounts, branches, channels
- How much: Dollar amounts (USD)
- Why: Basis for suspicion

SECTION 2: BACKGROUND (1-3 paragraphs)
- Customer profile: Occupation, business type, account history
- Relationship duration, normal activity patterns
- Previous SARs/alerts on same subject

SECTION 3: SUSPICIOUS ACTIVITY (Core - 3-10 paragraphs)
- Chronological description of each suspicious transaction/pattern
- Specific dates, amounts, counterparties, channels
- How activity deviates from expected behavior
- Connection to known typology (cite advisory/case)
- Red flags observed (structuring, layering, integration)

SECTION 4: INVESTIGATION PERFORMED
- Data sources reviewed (KYC, transaction history, public records)
- Interviews conducted (internal, customer if applicable)
- External queries (LexisNexis, World-Check, OFAC, blockchain)
- Findings that support/do not support suspicion

SECTION 5: ACTION TAKEN
- Account restrictions/closures
- Funds frozen
- Law enforcement contacted (agency, contact, date)
- DAML requested (UK) / Keep-open letter (US)
- Referral to regulator (OCC, FDIC, Fed, state)

SECTION 6: ATTACHMENTS
- Transaction detail reports
- Account opening documents
- Investigation memorandum
- Supporting evidence (emails, docs, blockchain graphs)
```

### Narrative Quality Checklist

| Element | Standard | Common Deficiency |
|---------|----------|-------------------|
| **Subject Identification** | Full legal name, DOB, SSN/TIN, address, phone | Missing TIN, outdated address |
| **Activity Description** | Specific dates, amounts, txn IDs, counterparties | Vague "multiple transactions" |
| **Deviation from Norm** | Quantitative comparison to baseline | No baseline provided |
| **Typology Linkage** | Cite specific FinCEN advisory / case / typology | Generic "money laundering" |
| **Evidence Citation** | Reference attachments by exhibit number | Evidence described but not attached |
| **Action Taken** | Specific, dated, responsible party | "Account monitored" without detail |

### DO / DON'T Examples

**DO:**
> "Between 2024-01-15 and 2024-03-20, Subject John Smith (SSN: XXX-XX-1234) conducted 47 cash deposits totaling $248,500 into Account #123456789. Deposits ranged from $4,800 to $9,950, with 42 deposits (89%) between $9,000-$9,950, consistent with structuring to avoid CTR filing. This deviates from the subject's 3-year average of 2 cash deposits/month totaling <$5,000. Pattern matches FinCEN Advisory FIN-2019-A003 structuring typology."

**DON'T:**
> "Customer made suspicious cash deposits that appear structured. Many deposits were just under $10,000. We suspect money laundering."

## Evidence Packaging

### Required Attachments (Minimum)

| Attachment | Description | Format |
|------------|-------------|--------|
| **Exhibit A** | Subject profile (KYC, beneficial ownership) | PDF |
| **Exhibit B** | Transaction detail report (date range + 90 days prior) | CSV/Excel |
| **Exhibit C** | Account statements for suspicious period | PDF |
| **Exhibit D** | SAR narrative (this document) | PDF |
| **Exhibit E** | Investigation memorandum | PDF |

### Supplemental by Typology

| Typology | Additional Exhibits |
|----------|---------------------|
| **Structuring** | Daily deposit log, CTR threshold analysis |
| **Layering** | Funds flow diagram, inter-account transfer map |
| **Trade-Based ML** | Invoices, shipping docs, customs records |
| **Crypto** | Blockchain graph (GraphML), address cluster, exchange deposits |
| **Payroll Float** | Form 941s, EFTPS records, bank statements, payroll registers |
| **Ponzi** | Investor list, redemption records, promoter communications |
| **BEC** | Email headers, wire instructions, callback records |

### Digital Evidence Standards

- **Blockchain**: Export GraphML + CSV of traced transactions
- **Emails**: Export as .eml or .msg with headers intact
- **Documents**: PDF/A with OCR, hash verified (SHA-256)
- **Screenshots**: PNG with timestamp, URL visible
- **Database exports**: CSV with schema documentation

## Filing Workflow

### 30-Day Timeline (US)

```
Day 0:     Detection / Investigation conclusion
Day 1-5:   SAR drafting, evidence collection
Day 6-10:  Internal review (AML Officer, Legal if needed)
Day 11-15: Revisions, final approval
Day 16-20: BSA E-Filing submission
Day 21-25: Confirmation receipt, SAR log update
Day 26-30: Backup filing, examiner readiness
```

### Quality Control Gates

| Gate | Reviewer | Criteria |
|------|----------|----------|
| **Completeness** | Analyst | All required fields, attachments present |
| **Accuracy** | Senior Analyst | Dollar amounts match source, dates consistent |
| **Narrative Quality** | AML Officer | Meets FinCEN standards, typology cited |
| **Legal/Privilege** | Legal (if needed) | No waiver of privilege, no tipping off |
| **Submission** | BSA Officer | E-filing successful, confirmation saved |

### SAR Log Requirements (5-Year Retention)

| Field | Required |
|-------|----------|
| SAR Filing Date | Yes |
| SAR Number (FinCEN) | Yes |
| Subject Name(s) | Yes |
| Subject ID/TIN | Yes |
| Activity Type | Yes |
| Dollar Amount | Yes |
| Filing Reason | Yes |
| Disposition | Yes |
| Law Enforcement Contact | If applicable |

## Common Filing Errors (FinCEN Enforcement Actions)

| Error | Consequence | Prevention |
|-------|-------------|------------|
| **Late filing** (>30 days) | Enforcement action, fines | Automated calendar alerts |
| **Incomplete narrative** | Deficiency letter, re-file | Template enforcement, peer review |
| **Missing attachments** | Incomplete filing | Checklist sign-off |
| **Incorrect amounts** | Credibility loss | Source data reconciliation |
| **Tipping off** | Obstruction, criminal | Strict need-to-know, DAML process |
| **Duplicate SARs** | Confusion, wasted resources | SAR log search before filing |
| **Failure to amend** | Outdated info | Supplemental SAR process |

## Supplemental / Amended SARs

**When to File:**
- New information materially changes the original SAR
- Additional suspicious activity discovered
- Law enforcement requests update
- Correction of material error

**Process:**
1. Check "Amended" box on SAR form
2. Reference original SAR number
3. Complete only changed sections + narrative addendum
4. File within 30 days of new information

## International Coordination

### Egmont Group
- 160+ national FIUs share intelligence
- Secure information exchange platform
- Spontaneous disseminations / requests

### Mutual Legal Assistance Treaties (MLATs)
- Formal evidence sharing for prosecution
- 6-18 month typical timeline
- Use for account holder KYC from foreign exchanges

### FinCEN 314(b) Information Sharing
- Voluntary inter-institution sharing
- Safe harbor from liability
- Requires registration and annual certification

## Technology Integration

### Case Management → SAR Filing

```
Alert → Investigation → Case Package → SAR Draft → Review → E-File → Log
   ↓         ↓              ↓           ↓         ↓        ↓       ↓
  Auto-    Auto-        Template    Quality    BSA      Confir-  Retent-
  populate  evidence   population   gates    E-Filing mation   ion
```

### Required System Capabilities

- [ ] Auto-populate subject/account data from core/KYC
- [ ] Transaction detail report generation (configurable date range)
- [ ] Narrative template with required sections
- [ ] Attachment management (version control, hash verification)
- [ ] Review workflow with role-based approvals
- [ ] BSA E-Filing API integration (or secure upload)
- [ ] SAR log with search/reporting
- [ ] 5-year retention with legal hold capability
- [ ] Supplemental/amended SAR workflow
- [ ] Audit trail (who did what, when)

## Training Requirements

### Annual (Minimum)
- [ ] SAR filing requirements & timeline
- [ ] Narrative writing workshop (with examples)
- [ ] Typology updates (FinCEN advisories, cases)
- [ ] System training (case management, e-filing)
- [ ] Tipping off / confidentiality / privilege
- [ ] Quality control / common errors

### Role-Specific
| Role | Additional Training |
|------|---------------------|
| **Analyst** | Investigation techniques, evidence handling |
| **Senior Analyst** | Complex typologies, cross-border |
| **AML Officer** | Regulatory expectations, exam prep, DAML |
| **BSA Officer** | E-filing administration, 314(b), board reporting |
| **Legal** | Privilege, subpoena response, MLAT |

## References

- **FinCEN SAR Filing Instructions** (current version)
- **FinCEN Advisory FIN-2019-A003** (BEC/Payroll)
- **FinCEN Advisory FIN-2020-A006** (COVID-19)
- **FinCEN Advisory FIN-2023-A001** (Investment Fraud)
- **FFIEC BSA/AML Examination Manual** (SAR chapter)
- **Wolfsberg Group SAR Guidance** (international)
- **FATF Recommendation 20** (STR obligations)
- **EGMOnt Group Information Exchange Principles**
- **DOJ/FinCEN Enforcement Actions** (lessons learned)

## Related Skills

- `aml-detection-rules` — Alert generation that triggers SAR review
- `payroll-tax-monitoring` — Tax float SAR narratives
- `ponzi-scheme-detection` — Ponzi SAR narratives
- `crypto-transaction-tracing` — Blockchain evidence for SARs
- `accounting-fraud-indicators` — Fraud typology SAR narratives