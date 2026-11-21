---
name: accounting-fraud-indicators
description: "Red flags, detection queries, and investigation procedures for 7 accounting fraud categories based on analysis of 10 real DOJ prosecutions (2015-2024). Covers revenue recognition, expense manipulation, asset misappropriation, financial statement fraud, corruption/bribery, payroll/HR fraud, and cyber-enabled fraud."
---

# Accounting Fraud Indicators Skill

## GateGuard Facts

**Harness that loads this file:** Claude Code skills system — SKILL.md files in `~/.claude/skills/` are discovered and loaded by the Claude Code CLI when a user invokes a skill by name or when the agent system matches a task to a skill description.

**Agent behaviour this skill changes:** When invoked, the agent adopts a defensive accounting fraud detection methodology — providing red flags, SQL/Splunk detection queries, and investigation procedures for 7 fraud categories. The agent shifts from general assistance to a structured auditor/compliance analyst persona focused on detection and prevention.

**No existing instruction file covers this:** This skill was created from original analysis of 10 DOJ prosecutions (2015-2024) — John Bean ($133M+ payroll tax float), Jack Fisher ($1.3B+ fraudulent deductions), Gordon Beckstead ($50M+ crypto mixing), Rui Fang Yu ($20M+ cash structuring), Randolph Hirsch ($15.9M+ Ponzi), Douglas Richardson (wire fraud), Jonathan Weston ($6.8M+ fictitious vendors), James Nix ($6M+ fiduciary abuse), Ronald Deabler ($5.3M+ straw investors), Angelica Mendoza Rubio ($5.1M+ offshore layering). No prior skill in the user's 4,761 SKILL.md files addresses accounting fraud indicators.

**User's verbatim instruction:** "pode criar e faca uma copia coloque aqui C:\Users\kelvin\Desktop\Laundry vou subir no github, faca um documentozinho de apresentacao legal em ingles, pode criar outrs skills para combater lavagem de dinheiro com base no documento que eu enviei."

---

## When to Use

- Conducting fraud risk assessments for financial institutions or corporate clients
- Building audit programs targeting specific fraud schemes
- Training internal auditors and compliance analysts
- Designing continuous monitoring controls for ERP/accounting systems
- Investigating whistleblower allegations or anomalies in financial data

## When NOT to Use

- **Facilitating accounting fraud** — this skill is purely defensive/detection-focused
- **Evading auditor detection** — do not use to test concealment techniques
- **Legal advice** — consult qualified counsel for specific cases
- **Tax advice** — consult qualified tax professionals

## 7 Fraud Categories with Red Flags

### 1. Revenue Recognition Fraud

**Key Red Flags (6+ indicators):**
- Revenue recognized before delivery/performance (bill-and-hold without substance)
- Channel stuffing — shipping excess inventory to distributors near period-end
- Side agreements modifying standard terms (return rights, payment contingencies)
- Round-trip transactions — selling to related party who sells back
- Premature recognition on long-term contracts (percentage-of-completion abuse)
- Unusual revenue spikes in final month/quarter of reporting period
- Significant revenue from related parties without economic substance
- Gross vs. net revenue misclassification (principal vs. agent)
- Unexplained increases in days sales outstanding (DSO)
- Revenue concentration in few customers with unusual terms

**Detection Queries:**

```sql
-- Revenue recognized before shipment/delivery
SELECT customer_id, COUNT(*) as suspicious_invoices
FROM invoices i
LEFT JOIN shipping s ON i.invoice_id = s.invoice_id
WHERE i.invoice_date < s.ship_date - INTERVAL '30 days'
  OR s.ship_date IS NULL
GROUP BY customer_id
HAVING COUNT(*) > 5;

-- Channel stuffing: spike in shipments to distributors near period-end
SELECT distributor_id, SUM(amount) as period_end_revenue
FROM revenue
WHERE transaction_date BETWEEN DATE_TRUNC('quarter', CURRENT_DATE) - INTERVAL '30 days'
  AND DATE_TRUNC('quarter', CURRENT_DATE)
  AND customer_type = 'distributor'
GROUP BY distributor_id
HAVING SUM(amount) > 3 * AVG(amount) OVER (PARTITION BY distributor_id);

-- Round-trip detection: same counterparty buy/sell within short window
SELECT a.counterparty, COUNT(*)
FROM transactions a
JOIN transactions b ON a.counterparty = b.counterparty
  AND a.type = 'sale' AND b.type = 'purchase'
  AND ABS(a.amount - b.amount) < a.amount * 0.05
  AND b.date BETWEEN a.date AND a.date + INTERVAL '90 days'
GROUP BY a.counterparty
HAVING COUNT(*) > 2;
```

### 2. Expense Manipulation

**Key Red Flags (5+ indicators):**
- Capitalizing operating expenses (capex vs. opex misclassification)
- Fictitious vendors — payments to entities with no business substance
- Related-party transactions at non-arm's-length pricing
- Unusual journal entries on weekends/holidays or by non-accounting personnel
- Round-number transactions, especially near period-end
- Expense reimbursements without supporting documentation
- Duplicate payments or split invoices to bypass approval thresholds
- Significant variance from budget/forecast without explanation
- Vendor addresses matching employee addresses
- Payments to vendors with no contract or purchase order

**Detection Queries:**

```sql
-- Fictitious vendor detection: vendors with no 1099, no W-9, PO box only
SELECT v.vendor_id, v.name, COUNT(*) as payment_count, SUM(t.amount) as total_paid
FROM vendors v
JOIN transactions t ON v.vendor_id = t.vendor_id
WHERE v.tax_id IS NULL
  AND (v.address LIKE '%PO Box%' OR v.address LIKE '%P.O. Box%')
  AND v.website IS NULL
  AND v.phone IS NULL
GROUP BY v.vendor_id
HAVING total_paid > 10000;

-- Employee-vendor address match (potential ghost vendor)
SELECT e.employee_id, e.name, v.vendor_id, v.name as vendor_name
FROM employees e
JOIN vendors v ON REPLACE(e.address, ' ', '') = REPLACE(v.address, ' ', '')
WHERE e.address IS NOT NULL AND v.address IS NOT NULL;

-- Round-number expense entries near period-end
SELECT DATE_TRUNC('month', entry_date) as month, COUNT(*) as round_entries
FROM journal_entries
WHERE amount = ROUND(amount, -3)  -- Round to nearest thousand
  AND entry_date >= DATE_TRUNC('month', CURRENT_DATE) - INTERVAL '5 days'
GROUP BY DATE_TRUNC('month', entry_date)
HAVING COUNT(*) > 10;

-- Journal entries by non-accounting users on weekends
SELECT user_id, COUNT(*) as weekend_entries
FROM journal_entries
WHERE EXTRACT(DOW FROM entry_date) IN (0, 6)
  AND user_role NOT IN ('accountant', 'controller', 'cfo')
GROUP BY user_id
HAVING COUNT(*) > 3;
```

### 3. Asset Misappropriation

**Key Red Flags (7+ indicators):**
- Skimming — cash receipts stolen before recording
- Lapping — applying Customer B's payment to Customer A's account
- Ghost employees on payroll
- Inventory shrinkage exceeding industry norms
- Unauthorized write-offs of receivables/inventory
- Purchasing scheme — fictitious purchases or kickbacks
- Expense reimbursement fraud (personal expenses as business)
- Check tampering / forgery
- Unusual voids/refunds/credits by same employee
- Lifestyle changes inconsistent with compensation

**Detection Queries:**

```sql
-- Lapping detection: payment applied to different customer's invoice
SELECT p.payment_id, p.customer_id as paying_customer,
       i.customer_id as invoice_customer, p.amount
FROM payments p
JOIN invoices i ON p.invoice_id = i.invoice_id
WHERE p.customer_id != i.customer_id
  AND p.amount = i.amount;

-- Ghost employee: SSN on payroll not in HR system, or duplicate bank accounts
SELECT p.employee_id, p.ssn, COUNT(DISTINCT p.bank_account) as account_count
FROM payroll p
LEFT JOIN hr_employees h ON p.employee_id = h.employee_id
WHERE h.employee_id IS NULL
   OR p.bank_account IN (
     SELECT bank_account FROM payroll
     GROUP BY bank_account HAVING COUNT(*) > 1
   )
GROUP BY p.employee_id;

-- Inventory shrinkage: book vs. physical count variance
SELECT item_id, (book_qty - physical_qty) / NULLIF(book_qty, 0) as shrinkage_pct
FROM inventory_counts
WHERE count_date >= CURRENT_DATE - INTERVAL '1 year'
  AND ABS(book_qty - physical_qty) / NULLIF(book_qty, 0) > 0.05;

-- Unusual voids/refunds by employee
SELECT employee_id, COUNT(*) as void_count, SUM(amount) as void_amount
FROM pos_transactions
WHERE type IN ('void', 'refund', 'credit')
  AND transaction_date >= CURRENT_DATE - INTERVAL '90 days'
GROUP BY employee_id
HAVING COUNT(*) > 2 * (
  SELECT AVG(void_count) FROM (
    SELECT employee_id, COUNT(*) as void_count
    FROM pos_transactions
    WHERE type IN ('void', 'refund', 'credit')
      AND transaction_date >= CURRENT_DATE - INTERVAL '90 days'
    GROUP BY employee_id
  ) sub
);
```

### 4. Financial Statement Fraud

**Key Red Flags (5+ indicators):**
- Cookie jar reserves — over-reserving in good periods, releasing in bad
- Off-balance-sheet entities (SPEs/VIEs) hiding debt
- Aggressive accounting policy changes without business justification
- Significant related-party transactions not fully disclosed
- CFO/Controller turnover during audit or restatement periods
- Unusual complexity in organizational structure
- Dominant CEO with weak board/audit committee
- High turnover in internal audit or legal counsel
- Pressure to meet analyst expectations (guidance, covenants)
- Benford's Law deviation in reported numbers

**Detection Queries:**

```sql
-- Cookie jar reserve analysis: reserve build vs. release pattern
SELECT period,
       SUM(CASE WHEN entry_type = 'reserve_build' THEN amount ELSE 0 END) as builds,
       SUM(CASE WHEN entry_type = 'reserve_release' THEN amount ELSE 0 END) as releases
FROM reserve_activity
GROUP BY period
HAVING releases > 0 AND builds > 0
ORDER BY period;

-- Benford's Law test on leading digits of journal entry amounts
WITH leading_digits AS (
  SELECT CAST(LEFT(CAST(ABS(amount) AS VARCHAR), 1) AS INT) as digit
  FROM journal_entries
  WHERE amount != 0
)
SELECT digit, COUNT(*) as actual_count,
       COUNT(*) * 1.0 / SUM(COUNT(*)) OVER () as actual_pct,
       LOG10(1 + 1.0/digit) as benford_pct
FROM leading_digits
GROUP BY digit
ORDER BY digit;

-- Off-balance-sheet entity exposure
SELECT entity_name, total_assets, total_liabilities,
       CASE WHEN consolidation_status = 'unconsolidated' THEN 'POTENTIAL VIE' END as flag
FROM special_purpose_entities
WHERE consolidation_status = 'unconsolidated'
  AND (total_assets > 10000000 OR total_liabilities > 10000000);
```

### 5. Corruption & Bribery

**Key Red Flags (6+ indicators):**
- Unusual payments to consultants/agents in high-risk jurisdictions
- Third-party intermediaries with no clear service delivery
- Gifts/entertainment exceeding policy limits for government officials
- Facilitation payments (small bribes for routine government action)
- Contracts awarded without competitive bidding to connected parties
- Political contributions correlated with contract awards
- Travel/expense reimbursements for government officials
- Charitable donations to organizations linked to officials
- Success fees / contingency payments on government contracts
- Vendors with shell company structures in secrecy jurisdictions

**Detection Queries:**

```sql
-- High-risk jurisdiction payments (FCPA/UK Bribery Act focus)
SELECT v.vendor_id, v.name, v.country, SUM(t.amount) as total_paid
FROM vendors v
JOIN transactions t ON v.vendor_id = t.vendor_id
WHERE v.country IN (
  -- Transparency International CPI bottom quartile countries
  'AF','SY','YE','SO','SS','VE','KP','ER','TD','HT'
)
  AND t.transaction_date >= CURRENT_DATE - INTERVAL '2 years'
GROUP BY v.vendor_id, v.name, v.country
HAVING total_paid > 50000;

-- Consultant/agent payments with vague descriptions
SELECT t.transaction_id, t.vendor_id, t.description, t.amount
FROM transactions t
JOIN vendors v ON t.vendor_id = v.vendor_id
WHERE v.vendor_type IN ('consultant', 'agent', 'advisor', 'intermediary')
  AND (t.description ILIKE '%consult%' OR t.description ILIKE '%advisor%'
       OR t.description ILIKE '%service%' OR t.description = '')
  AND t.amount > 25000;

-- Shell company indicators: minimal substance, secrecy jurisdiction
SELECT v.vendor_id, v.name, v.country, v.registration_number
FROM vendors v
WHERE v.country IN ('VG','KY','BM','PA','BS','TC','IM','JE','GG','MO')
  AND (v.employees IS NULL OR v.employees < 3)
  AND (v.website IS NULL OR v.website = '')
  AND v.registration_number IS NOT NULL;
```

### 6. Payroll & HR Fraud

**Key Red Flags (5+ indicators):**
- Ghost employees (see Asset Misappropriation)
- Time theft — buddy punching, inflated hours, unauthorized overtime
- Commission manipulation — fake sales, altered rates, premature recognition
- Bonus manipulation — changing metrics after period, subjective overrides
- Unauthorized pay rate changes
- Payroll checks to terminated employees
- Multiple employees sharing bank account
- Payroll processor commingling client funds (see payroll-tax-monitoring skill)

**Detection Queries:**

```sql
-- Buddy punching: same clock-in/out times for multiple employees
SELECT t1.employee_id, t2.employee_id, COUNT(*) as matching_punches
FROM time_records t1
JOIN time_records t2 ON t1.clock_in = t2.clock_in
  AND t1.clock_out = t2.clock_out
  AND t1.employee_id < t2.employee_id
  AND t1.work_date = t2.work_date
GROUP BY t1.employee_id, t2.employee_id
HAVING COUNT(*) > 5;

-- Commission manipulation: sales just above threshold
SELECT s.salesperson_id, COUNT(*) as threshold_sales
FROM sales s
JOIN commission_tiers c ON s.amount BETWEEN c.threshold * 0.98 AND c.threshold * 1.02
WHERE s.sale_date >= CURRENT_DATE - INTERVAL '1 year'
GROUP BY s.salesperson_id
HAVING COUNT(*) > 3;

-- Terminated employees still on payroll
SELECT p.employee_id, p.name, p.last_pay_date, h.termination_date
FROM payroll p
JOIN hr_employees h ON p.employee_id = h.employee_id
WHERE h.status = 'terminated'
  AND p.last_pay_date > h.termination_date + INTERVAL '7 days';
```

### 7. Cyber-Enabled Fraud

**Key Red Flags (5+ indicators):**
- Business Email Compromise (BEC) — wire instruction changes via email
- Ransomware payments — crypto transfers to known ransomware wallets
- Credential theft leading to unauthorized system access
- Insider threat — data exfiltration before departure
- Invoice fraud — spoofed vendor emails with changed bank details
- CEO/CFO impersonation for urgent wire requests
- Payroll diversion — direct deposit changes via phishing

**Detection Queries:**

```sql
-- BEC: wire instruction changes shortly before large transfer
SELECT w.wire_id, w.sender, w.recipient, w.amount,
       w.instruction_change_date, w.wire_date
FROM wires w
WHERE w.instruction_change_date IS NOT NULL
  AND w.wire_date - w.instruction_change_date < INTERVAL '5 days'
  AND w.amount > 50000;

-- Ransomware wallet interaction (requires blockchain analytics integration)
-- See crypto-transaction-tracing skill for methodology

-- Payroll direct deposit changes
SELECT e.employee_id, e.name, COUNT(*) as changes
FROM payroll_direct_deposit_changes d
JOIN employees e ON d.employee_id = e.employee_id
WHERE d.change_date >= CURRENT_DATE - INTERVAL '90 days'
GROUP BY e.employee_id
HAVING COUNT(*) > 1;

-- Invoice fraud: vendor bank account change + invoice soon after
SELECT v.vendor_id, v.name, b.change_date, i.invoice_date, i.amount
FROM vendor_bank_changes b
JOIN vendors v ON b.vendor_id = v.vendor_id
JOIN invoices i ON v.vendor_id = i.vendor_id
WHERE i.invoice_date BETWEEN b.change_date AND b.change_date + INTERVAL '30 days'
  AND i.amount > 10000;
```

## Investigation Procedures by Category

| Category | Key Steps | Evidence Sources |
|----------|-----------|------------------|
| **Revenue** | Journal entry testing, contract review, cutoff testing | Contracts, shipping docs, customer confirmations |
| **Expense** | Vendor verification, three-way match, P-card audit | PO, receiving, invoice, vendor master file |
| **Asset Misap.** | Surprise counts, payroll analytics, bank recon | Physical inventory, payroll registers, bank statements |
| **FS Fraud** | Ratio analysis, Benford's Law, reserve rollforward | Financial statements, journal entries, board minutes |
| **Corruption** | FCPA/UK Bribery Act screening, third-party due diligence | Vendor files, payment records, travel/entertainment logs |
| **Payroll/HR** | Payroll analytics, headcount reconciliation, ghost employee search | Time records, HR master file, bank account data |
| **Cyber** | Email analytics, UEBA, threat intel, blockchain tracing | Email headers, system logs, threat feeds, blockchain |

## Cross-Category Detection: Journal Entry Testing (JET)

**Universal fraud indicator — applies to ALL categories:**

```sql
-- Complete Journal Entry Testing framework
WITH jet_flags AS (
  SELECT je.journal_entry_id,
         je.entry_date,
         je.user_id,
         je.description,
         je.amount,
         -- Weekend/holiday entry
         CASE WHEN EXTRACT(DOW FROM je.entry_date) IN (0,6) THEN 1 ELSE 0 END as weekend_flag,
         -- Round number
         CASE WHEN je.amount = ROUND(je.amount, -3) THEN 1 ELSE 0 END as round_flag,
         -- Non-standard user
         CASE WHEN u.role NOT IN ('accountant','controller','cfo') THEN 1 ELSE 0 END as user_flag,
         -- Period-end proximity
         CASE WHEN je.entry_date >= DATE_TRUNC('month', je.entry_date) + INTERVAL '25 days' THEN 1 ELSE 0 END as period_end_flag,
         -- Unusual amount (statistical outlier)
         CASE WHEN ABS(je.amount - avg_amt) > 3 * stddev_amt THEN 1 ELSE 0 END as outlier_flag
  FROM journal_entries je
  JOIN users u ON je.user_id = u.user_id
  CROSS JOIN (
    SELECT AVG(amount) as avg_amt, STDDEV(amount) as stddev_amt
    FROM journal_entries
    WHERE entry_date >= CURRENT_DATE - INTERVAL '1 year'
  ) stats
  WHERE je.entry_date >= CURRENT_DATE - INTERVAL '1 year'
)
SELECT journal_entry_id, entry_date, user_id, description, amount,
       weekend_flag + round_flag + user_flag + period_end_flag + outlier_flag as risk_score
FROM jet_flags
WHERE (weekend_flag + round_flag + user_flag + period_end_flag + outlier_flag) >= 3
ORDER BY risk_score DESC, amount DESC;
```

## References & Case Law (DOJ Prosecutions 2015-2024)

| Case | Amount | Fraud Category | Key Indicators |
|------|--------|----------------|----------------|
| **John Bean** (USAO-SDFL 2023) | $133M+ | Payroll tax float | Expense manip., asset misap. |
| **Jack Fisher** (USAO-EDNY 2022) | $1.3B+ | Fraudulent deductions | Revenue recognition, expense manip. |
| **Rui Fang Yu** (USAO-CDCA 2020) | $20M+ | Cash business structuring | Asset misap., revenue recognition |
| **Jonathan Weston** (USAO-EDNY 2017) | $6.8M+ | Fictitious vendors | Expense manipulation |
| **James Nix** (USAO-NDGA 2016) | $6M+ | Fiduciary abuse | Asset misap., corruption |
| **Randolph Hirsch** (USAO-SDNY 2019) | $15.9M+ | Ponzi scheme | FS fraud, asset misap. |

## Regulatory References

- **SAS No. 99 / AU-C 240**: Consideration of Fraud in Financial Statement Audit
- **PCAOB AS 2401**: Consideration of Fraud in Financial Statement Audit
- **ACFE Report to Nations (2024)**: Global fraud study
- **SEC AAERs**: Accounting and Auditing Enforcement Releases
- **DOJ FCPA Resource Guide**: Corruption enforcement guidance

## Related Skills

- `aml-detection-rules` — SIEM rules for transaction monitoring
- `payroll-tax-monitoring` — Payroll tax float abuse detection
- `ponzi-scheme-detection` — Statistical Ponzi detection
- `crypto-transaction-tracing` — Blockchain analysis for cyber fraud
- `sar-filing-guidelines` — Regulatory reporting for detected fraud