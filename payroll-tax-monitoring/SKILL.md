---
name: payroll-tax-monitoring
description: "Controls, detection logic, and monitoring procedures for payroll tax float abuse. Covers employer withholding compliance, deposit timeliness tracking, account balance analysis, and integration with banking/tax authority data feeds."
---

# Payroll Tax Monitoring Skill

## When to Use

- Building continuous monitoring for employer payroll tax compliance
- Designing banking controls to detect tax float abuse by payroll processors
- Creating regulatory examination procedures for tax authorities
- Implementing real-time alerts for delayed tax remittances
- Auditing payroll service providers for client fund protection

## When NOT to Use

- **Facilitating tax evasion or float abuse** — this skill is purely defensive
- **Evading tax authority detection** — do not use to test concealment techniques
- **Tax advice** — consult qualified tax professionals for specific situations

## Core Problem: The Payroll Tax Float

**Mechanism:** Employers withhold income/FICA taxes from employee paychecks but hold funds before remitting to IRS (Form 941) and state agencies. The "float" is the time between withholding and deposit.

**Legitimate Float:** IRS allows semi-weekly or monthly deposit schedules based on lookback period liability.

**Abusive Float (John Bean Case — $133M+):**
- Withheld taxes held 60-180+ days beyond deadline
- Payroll account balances 3-10x expected quarterly liability
- Funds used for business operations, personal expenses, or other investments
- Processor commingles multiple clients' tax funds in single account

## Detection Indicators

### 1. Deposit Timeliness Monitoring

| Metric | Normal | Alert Threshold | Critical Threshold |
|--------|--------|-----------------|-------------------|
| **Days from paydate to deposit** | Per IRS schedule (3-15 days) | > 5 days past due | > 15 days past due |
| **Deposit completeness** | 100% of liability | < 95% | < 90% |
| **Payment failures/returns** | 0 | ≥ 1 | ≥ 2 |
| **Schedule changes** | Rare | > 2/year | Frequent downgrades |

**Sigma Rule:**
```yaml
title: Payroll Tax Deposit Delinquency
id: payroll-tax-deposit-001
status: experimental
description: Detects employers/payroll processors missing tax deposit deadlines
logsource:
  category: tax_payment
  product: eftps
detection:
  selection:
    tax_type: ['federal_941', 'state_withholding', 'futa', 'suta']
    days_past_due: '>5'
  condition: selection
fields:
  - employer_ein
  - processor_id
  - tax_type
  - liability_amount
  - days_past_due
  - deposit_amount
  - shortfall_amount
level: high
```

### 2. Account Balance Analysis

**Key Ratios:**
```python
def payroll_account_ratios(payroll_account_balance, quarterly_liability, 
                           days_in_quarter=91):
    """
    Calculate payroll tax float risk ratios.
    
    Args:
        payroll_account_balance: Current balance in payroll tax account
        quarterly_liability: Expected quarterly tax liability (from Form 941)
        days_in_quarter: Days in current quarter
    
    Returns:
        Dictionary of risk ratios
    """
    ratios = {
        'balance_to_liability': payroll_account_balance / quarterly_liability if quarterly_liability > 0 else float('inf'),
        'days_coverage': (payroll_account_balance / quarterly_liability) * days_in_quarter if quarterly_liability > 0 else float('inf'),
        'excess_balance': max(0, payroll_account_balance - quarterly_liability * 1.5),
        'float_risk_score': 0
    }
    
    # Risk scoring
    if ratios['balance_to_liability'] > 3.0:
        ratios['float_risk_score'] += 40
    elif ratios['balance_to_liability'] > 2.0:
        ratios['float_risk_score'] += 20
    elif ratios['balance_to_liability'] > 1.5:
        ratios['float_risk_score'] += 10
    
    # Check for declining balance trend (funds being diverted)
    # Requires historical balance data
    
    return ratios
```

**Alert Thresholds:**
- **Balance/Liability > 3.0**: HIGH RISK — funds likely diverted
- **Balance/Liability 2.0-3.0**: MEDIUM RISK — monitor closely
- **Balance/Liability 1.5-2.0**: LOW RISK — within normal range with buffer
- **Balance < Liability**: CRITICAL — insufficient funds for deposit

### 3. Inter-Account Transfer Monitoring

**Suspicious Patterns:**
- Transfers from payroll tax account to operating account
- Transfers to owner/officer personal accounts
- Circular transfers: Payroll → Operating → Payroll (masking shortfalls)
- Transfers just before deposit due dates (window dressing)

**Splunk Query:**
```splunk
index=banking sourcetype=transfers 
(from_account_type="payroll_tax" OR to_account_type="payroll_tax")
| eval transfer_direction=case(
    from_account_type="payroll_tax" AND to_account_type!="tax_authority", "OUTFLOW",
    to_account_type="payroll_tax" AND from_account_type!="employer_funding", "INFLOW",
    1=1, "OTHER"
)
| where transfer_direction="OUTFLOW"
| stats sum(amount) as total_outflow, count as transfer_count, 
        values(to_account_owner) as recipients by from_account_ein
| eval risk_score=total_outflow * transfer_count
| where risk_score > 100000
| table from_account_ein, total_outflow, transfer_count, recipients, risk_score
```

### 4. Multi-Client Commingling Detection (Payroll Processors)

**Risk:** Processor holds Client A, B, C tax funds in single omnibus account. Uses Client A's funds to cover Client B's deposit.

**Detection:**
- Single account receiving from multiple EINs
- Single account paying to tax authorities for multiple EINs
- Net position per EIN not tracked separately
- Total account balance < sum of individual client liabilities

**SQL Query:**
```sql
WITH processor_accounts AS (
  SELECT 
    pa.account_id,
    pa.processor_id,
    COUNT(DISTINCT pa.employer_ein) as client_count,
    SUM(pa.current_balance) as total_balance,
    SUM(el.quarterly_liability) as total_liability
  FROM payroll_accounts pa
  JOIN employer_liabilities el ON pa.employer_ein = el.employer_ein
  WHERE pa.account_type = 'omnibus_tax'
  GROUP BY pa.account_id, pa.processor_id
)
SELECT 
  account_id,
  processor_id,
  client_count,
  total_balance,
  total_liability,
  (total_balance / NULLIF(total_liability, 0)) as coverage_ratio,
  CASE 
    WHEN total_balance < total_liability THEN 'INSUFFICIENT_FUNDS'
    WHEN total_balance / NULLIF(total_liability, 0) < 1.2 THEN 'THIN_COVERAGE'
    ELSE 'ADEQUATE'
  END as risk_level
FROM processor_accounts
WHERE client_count > 1
ORDER BY coverage_ratio ASC;
```

## Monitoring Architecture

### Real-Time Data Feeds

| Source | Frequency | Key Fields | Integration Method |
|--------|-----------|------------|-------------------|
| **EFTPS/State Tax Portals** | Daily | EIN, deposit_date, amount, tax_type, status | API / SFTP / Web scraping |
| **Banking Core (Payroll Accounts)** | Real-time / Daily | Account_id, EIN, balance, transactions | API / Kafka / CDC |
| **Payroll Processor Reports** | Per payroll run | EIN, paydate, gross, withholdings, net | API / EDI 820 |
| **IRS SOI / State DOR Data** | Quarterly | Industry benchmarks, delinquency rates | Bulk download |
| **Secretary of State** | Monthly | Entity status, registered agent, officers | API / Bulk |

### Alert Pipeline

```mermaid
graph LR
    A[Data Ingestion] --> B[Normalization]
    B --> C[Rule Engine]
    C --> D{Risk Score}
    D -->|Low| E[Log Only]
    D -->|Medium| F[Analyst Queue]
    D -->|High| G[Auto-SAR + Escalation]
    D -->|Critical| H[Immediate Freeze + LE Referral]
    F --> I[Investigation]
    I --> J{SAR Warranted?}
    J -->|Yes| G
    J -->|No| K[Close/Monitor]
```

### Rule Engine Configuration (YAML)

```yaml
rules:
  - id: PAYROLL_TAX_001
    name: "Deposit Overdue > 15 Days"
    severity: CRITICAL
    condition: "days_past_due > 15"
    action: "auto_sar"
    
  - id: PAYROLL_TAX_002
    name: "Balance/Liability Ratio > 3.0"
    severity: HIGH
    condition: "balance_to_liability > 3.0"
    action: "analyst_queue"
    
  - id: PAYROLL_TAX_003
    name: "Payroll Tax Account Outflow to Non-Tax Account"
    severity: HIGH
    condition: "transfer_from_payroll_tax AND to_account != tax_authority"
    action: "analyst_queue"
    
  - id: PAYROLL_TAX_004
    name: "Processor Omnibus Account Underfunded"
    severity: CRITICAL
    condition: "total_balance < total_liability"
    action: "auto_sar"
    
  - id: PAYROLL_TAX_005
    name: "Repeated Schedule Downgrades"
    severity: MEDIUM
    condition: "deposit_schedule_changes > 2 in 12 months"
    action: "analyst_queue"
```

## Investigation Playbook

### Alert: Deposit Delinquency (PAYROLL_TAX_001)

1. **Verify**: Check EFTPS/state portal for actual deposit status
2. **Quantify**: Calculate total liability vs. deposits for current/previous quarters
3. **Trace**: Review payroll account bank statements for 90 days
4. **Identify**: Flag all outflows from payroll tax account
5. **Contact**: Request explanation from employer/processor (document)
6. **Escalate**: If funds diverted, file SAR; refer to IRS CID/state DOR

### Alert: Excess Balance (PAYROLL_TAX_002)

1. **Verify**: Confirm balance and liability calculations
2. **Analyze**: 90-day balance trend — is balance growing while deposits lag?
3. **Trace**: Identify source of excess funds (over-withholding? client commingling?)
4. **Test**: Request processor's client-level sub-ledger reconciliation
5. **Escalate**: If commingling confirmed, SAR + regulatory referral

### Alert: Commingling (PAYROLL_TAX_004)

1. **Immediate**: Request processor's client trust account reconciliation
2. **Trace**: Map each EIN's funds through omnibus account
3. **Identify**: Which clients' funds used for other clients' deposits
4. **Quantify**: Calculate shortfall per affected client
5. **Refer**: State banking regulator, IRS, state DOR, affected clients

## Regulatory Framework

### Federal (US)
- **IRC § 6656**: Failure to deposit penalty (2-15% based on days late)
- **IRC § 6672**: Trust Fund Recovery Penalty (100% personal liability for responsible persons)
- **IRC § 7202**: Willful failure to collect/pay over (felony, up to 5 years)
- **31 CFR § 210**: Federal tax deposit regulations (EFTPS)
- **FinCEN Advisory FIN-2019-A003**: Payroll processor fraud

### State
- State withholding statutes (varies)
- State unemployment insurance (SUTA) deposit requirements
- State payroll processor licensing/bonding requirements
- Money transmitter laws (some states classify processors as MTs)

### Banking
- **OCC Bulletin 2020-10**: National banks' payroll processor relationships
- **FDIC FIL-14-2020**: Payroll processor risk management
- **Regulation E / NACHA**: ACH rules for tax payments

## Controls for Payroll Processors

### Mandatory Controls
- [ ] **Segregated trust accounts** per client (not omnibus)
- [ ] **Daily reconciliation** of client sub-ledgers to bank balances
- [ ] **Automated deposit scheduling** with no manual overrides
- [ ] **Dual authorization** for any payroll tax account withdrawal
- [ ] **Quarterly independent audit** of trust account compliance
- [ ] **Surety bond / insurance** covering client tax fund losses
- [ ] **Real-time client portal** showing deposit status and balances

### Monitoring Controls
- [ ] **Automated alerts** for any payroll tax account outflow
- [ ] **Daily balance vs. liability** comparison per client
- [ ] **Processor-level dashboard** for regulator/examiner access
- [ ] **Annual SOC 2 Type II** with trust services criteria

## References

- IRS Publication 15 (Circular E): Employer's Tax Guide
- IRS Publication 15-A: Employer's Supplemental Tax Guide
- Form 941 Instructions: Employer's Quarterly Federal Tax Return
- EFTPS Financial Institution Guide
- AICPA Audit Guide: Employee Benefit Plans (payroll tax sections)
- NACHA Operating Rules: Tax Payment Guidelines
- John Bean Case: USAO-SDFL 2023 (Payroll tax float — $133M)
- FinCEN Advisory FIN-2019-A003: Business Email Compromise / Payroll Fraud

## Related Skills

- `aml-detection-rules` — SIEM rules for transaction monitoring
- `accounting-fraud-indicators` — Broader accounting fraud red flags
- `sar-filing-guidelines` — SAR filing for tax float abuse
- `crypto-transaction-tracing` — If float funds moved to crypto