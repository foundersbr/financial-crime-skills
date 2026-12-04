---
name: aml-detection-rules
description: Use when writing, reviewing, porting or tuning transaction-monitoring detection logic for money laundering (SQL scenarios, Sigma rules or SIEM queries such as Splunk SPL) for structuring or CTR evasion, funnel accounts, rapid movement of funds, money mules and business email compromise proceeds, flows to high-risk jurisdictions, or activity that departs from the customer's expected profile, or when a monitoring rule alerts too much, too little or not at all.
---

# AML Detection Rules

Transaction-monitoring logic is defensible only if it does three things:
aggregates the way the regulation does, actually runs on your data, and uses
thresholds you can justify with evidence. This skill ships scenarios that do
all three. Adapt them rather than writing rules from scratch.

| File | Contents | Checked by |
|------|----------|------------|
| [scenarios.sql](scenarios.sql) | Seven portable SQL scenarios, each with one `params` CTE | `tests/test_aml_scenarios.py`: planted positives and near misses, run on SQLite |
| [sigma/](sigma/) | Sigma 2.x base rules paired with correlation rules | `tests/test_sigma_rules.py`: structure only; convert before deploying |

Defensive use only. The rules find laundering so it can be investigated and reported. They are not legal advice.

## Scenario catalog

The parameter values are test defaults, not recommendations. Calibrate them as
described in [Defend every threshold](#3-defend-every-threshold).

| ID | `-- name:` in scenarios.sql | Alerts when | Typology / basis |
|----|-----------------------------|-------------|------------------|
| TM-01a | `structuring_same_day` | One customer, one business day: 2+ cash transactions, each ≤ $10,000, totalling > $10,000, across accounts, branches and conductors. Deposits and withdrawals are counted separately | Structuring, 31 U.S.C. 5324; CTR aggregation, 31 CFR 1010.311 and 1010.313 |
| TM-01b | `structuring_below_threshold_pattern` | 3+ business days within 14 days where the daily cash total is $8,000 to $10,000, and the window total exceeds $10,000 | Repeated deposits kept just below the threshold |
| TM-02 | `rapid_movement` | 90%+ of an inflow of $25,000 or more leaves within 5 days (one alert per account) | Pass-through, layering |
| TM-03 | `funnel_account` | $20,000+ in cash over 30 days from 3+ branches or 3+ depositors, with 80%+ moved out | Funnel accounts, [FIN-2014-A005](https://www.fincen.gov/resources/advisories/fincen-advisory-fin-2014-a005) |
| TM-04 | `new_account_pass_through` | An account at most 90 days old receives $50,000+ from a first-time counterparty, and 70%+ leaves within 7 days | Money mules and BEC proceeds, FIN-2019-A005 and FIN-2020-A003 |
| TM-05 | `high_risk_jurisdiction_flows` | $10,000+ in 30 days by wire, ACH or crypto to or from a country that was on your list on the transaction date | Your high-risk jurisdiction list, kept with listing dates |
| TM-06 | `profile_deviation` | 30-day total above 3× the customer's own 180-day baseline rate or above 2× the KYC expected monthly amount, and at least $20,000 | Activity inconsistent with the customer profile |

## Data contract

Build the four views described at the top of [scenarios.sql](scenarios.sql)
over your own tables. These columns decide whether the scenarios are right:

- `customer_id` is the person the transaction is by or on behalf of, which
  is the CTR aggregation unit. It is not necessarily the account holder of
  record.
- `conductor_id` is who physically handled the cash. TM-03 needs it, and so
  does a second TM-01a pass grouped by conductor, which catches one person
  depositing for many customers.
- `business_day` is the institution's business day (31 CFR 1010.100(h)),
  stored as an integer day number, not a timestamp. The SQL header shows how
  to compute it in PostgreSQL, Snowflake, BigQuery, SQL Server, Databricks
  and SQLite.
- `direction` with a positive `amount`. Never use signed amounts, because
  they net out.
- Remove reversals before building the view, or every reversal becomes a
  false alert.

## 1. Aggregate the way the regulation does

| Decision | Correct | Common error |
|----------|---------|--------------|
| Unit | Customer, across all accounts, branches and conductors | Per account, which misses the very split structuring relies on |
| Period | Business day (posting day) | Rolling 24 hours, or a calendar day in UTC |
| Direction | Cash in and cash out aggregated separately | Netting deposits against withdrawals |
| CTR threshold | More than $10,000: `> 10000` | `>= 10000`, which alerts on an exact $10,000.00 |
| Near-threshold band | Inclusive at both ends, applied to daily totals | Single transactions only, which misses a $5,000 + $4,200 day |

Every day TM-01a flags needs a CTR anyway, because the transactions add up to
more than $10,000. The alert is about why the money was split.

## 2. Make it executable

**SQL.** Every scenario starts with a `params` CTE, aggregates in a CTE and
filters in the outer query. Ratios multiply by `1.0` and divide by `NULLIF(x, 0)`. Keep this
shape when you port a scenario, and port its tests too. Each test plants a
positive case and a near miss: exactly $10,000, a split across two days, an
outflow just after the window. If a scenario never fires on its planted
positive, it is broken, not quiet.

**Sigma.** Thresholds over many events need a correlation rule (Sigma 2.x).
The `condition` of a detection rule can only combine named selections.

| Invalid | Why | Valid |
|---------|-----|-------|
| `condition: selection and (balance > expected * 3)` | `condition` allows no comparisons and no arithmetic | Compute the ratio upstream and match `balance_ratio\|gte: 3`, or use SQL |
| `amount: '>9000'` or `amount: 9000..10000` | Both are matched as literal strings | `amount\|gte: 9000` and `amount\|lte: 10000` in one selection |
| `aggregation:`, `timeframe:`, `condition: selection \| count() > 20` | Invented keys, and Sigma 1 aggregation syntax that pySigma does not convert | A correlation rule: `type: event_count`, `group-by`, `timespan`, `condition: {gte: 20}` |
| A sum or a distinct count over a window | — | `type: value_sum` or `value_count`, with `condition: {field: amount, gt: 10000}` |
| `tags: [attack.t1589]` | ATT&CK techniques describe intrusions, not laundering typologies | Leave the tags out |

The correlation half of [sigma/structuring_split_cash_24h.yml](sigma/structuring_split_cash_24h.yml):

```yaml
correlation:
  type: value_sum
  rules:
    - aml_cash_in_at_or_below_ctr   # the `name` of the base rule in the same file
  group-by:
    - customer_id
  timespan: 24h
  condition:
    field: amount
    gt: 10000
```

A Sigma `timespan` is a sliding window, not a business day. Use Sigma for
near-real-time alerting and SQL for regulatory aggregation. Before deploying:

1. Run `sigma check aml-detection-rules/sigma`.
2. Run `sigma list correlation-methods <backend>`.
3. Run `sigma convert -t <backend> -p <your field-mapping pipeline> aml-detection-rules/sigma`.
   Use `--without-pipeline` instead of `-p` if your field names already match.
4. Read the generated query. Not every backend converts every correlation type.

**Splunk SPL** for TM-01a and TM-01b. These were not executed in this
repository, and `business_day` must be an extracted field, not `_time`:

```spl
index=core_banking sourcetype=transactions channel=CASH
| stats count AS txn_count, sum(amount) AS daily_total, max(amount) AS max_txn,
        dc(account_id) AS account_count, dc(branch_id) AS branch_count
        BY customer_id, direction, business_day
| where daily_total > 10000 AND max_txn <= 10000 AND txn_count >= 2
```

```spl
index=core_banking sourcetype=transactions channel=CASH earliest=-14d@d
| stats sum(amount) AS daily_total BY customer_id, direction, business_day
| where daily_total >= 8000 AND daily_total <= 10000
| stats count AS near_threshold_days, sum(daily_total) AS window_total BY customer_id, direction
| where near_threshold_days >= 3 AND window_total > 10000
```

## 3. Defend every threshold

Examiners ask why each threshold is where it is. "The vendor default" and "a
number from a skill file" are not answers. For each scenario and customer
segment:

1. **Segment first.** Cash-intensive businesses, retail customers and
   correspondent accounts need different values. One global threshold buries
   the riskiest segment.
2. **Run above/below-the-line (ATL/BTL) tests.** Re-run the scenario on
   history with the threshold stepped below the production value, and have
   investigators work a sample of the below-the-line alerts. If productive
   alerts (escalated to a case or a SAR) appear below the line, lower the
   threshold. If alerts just above the line are consistently unproductive,
   raising it may cut noise without losing coverage. Record the samples, the
   results and the decision.
3. **Track productivity per scenario: alerts → cases → SARs.** A scenario with no
   SAR in a year is either deterring well or blind, and ATL/BTL tells you
   which.
4. **Govern it as a model.** Document data lineage, assumptions, parameter
   changes and test results under your model risk framework:
   [OCC 2011-12](https://www.occ.gov/news-issuances/bulletins/2011/bulletin-2011-12.html) /
   [SR 11-7](https://www.federalreserve.gov/supervisionreg/srletters/sr1107.htm) and the
   [interagency statement on model risk for BSA/AML systems](https://www.occ.gov/news-issuances/bulletins/2021/bulletin-2021-19.html)
   (April 2021).

## From alert to SAR

An alert is a lead. An analyst decides, using the customer's profile and
history and the full transaction context, whether the activity is suspicious,
and documents the reasoning. In the US the 30-day SAR clock starts when the
institution knows or has reason to suspect the activity is suspicious, not
when the alert fires, but the review must be prompt. Amounts near the
threshold do not by themselves require a SAR
([FinCEN SAR FAQs, October 2025](https://www.fincen.gov/system/files/2025-10/SAR-FAQs-October-2025.pdf)).
For deadlines, thresholds, narratives and other countries, see
[sar-filing-guidelines](../sar-filing-guidelines/SKILL.md). Never tell the
customer about an alert, a case or a SAR.

## Real cases these scenarios target

| Case (court, outcome) | What happened | Scenarios |
|-----------------------|---------------|-----------|
| [Ronald Deabler](https://www.justice.gov/usao-ndga/pr/former-cpa-sentenced-federal-prison-laundering-funds-stolen-childrens-healthcare) (N.D. Ga., 4 years, July 2026) | Former CPA. $5.3M stolen from Children's Healthcare of Atlanta by a vendor-impersonation BEC landed in his account. He moved more than $1M to a second account after his bank blocked a transfer, and sent about $3.5M out as cashier's checks | TM-04, TM-02; SAR key term `BEC FRAUD` |
| [Angelica Mendoza Rubio](https://www.justice.gov/usao-wdwi/pr/mexican-accountant-sentenced-5-years-role-international-money-laundering-scheme) (W.D. Wis., 5 years) | Mexico-based accountant. About $5.1M in bulk cash moved through U.S. funnel accounts in five months | TM-03, TM-02 |
| [Rui Fang Yu](https://www.justice.gov/opa/pr/two-year-prison-sentence-woman-who-laundered-over-20m-dollars) (2 years, 2026) | Accountant at an airline-ticket consolidator. More than $20M in drug proceeds ran through her employer's accounts as purported ticket purchases for a Chinese money laundering network | TM-06, TM-03; key term `CMLN-2025-A003` |
| [Gordon Brad Beckstead](https://www.justice.gov/usao-nj/pr/nevada-man-admits-money-laundering-and-tax-offenses-related-bitclub-network-fraud-scheme) (D.N.J., plea 2022) | Laundered BitClub Network fraud proceeds through entities and bank accounts (more than $50M in transfers) and gave banks false information | TM-02, TM-06; crypto side: [crypto-transaction-tracing](../crypto-transaction-tracing/SKILL.md) |

## Common mistakes

- Grouping by account instead of by customer, or netting cash in against cash out.
- Using `>= 10000` for the CTR threshold, or a rolling 24 hours labelled as a business day.
- Hardcoding thresholds in `WHERE` clauses instead of the `params` CTE, with no record of why.
- Copying thresholds, including these defaults, without ATL/BTL testing.
- Screening past transactions against today's jurisdiction list. Keep each listing's validity dates.
- Emitting one alert per sliding window, which turns one event into an alert storm. TM-02 keeps only the first window.
- Excluding whole cash-intensive segments to cut noise instead of giving them their own thresholds.
- Treating a structuring alert as a SAR decision, or filing on amount alone.
- Deploying a Sigma rule without converting it and reading the generated query.

## Related skills

- [sar-filing-guidelines](../sar-filing-guidelines/SKILL.md): what to file, when, and how to write the narrative
- [crypto-transaction-tracing](../crypto-transaction-tracing/SKILL.md): on-chain tracing, clustering and watchlist screening
- [payroll-tax-monitoring](../payroll-tax-monitoring/SKILL.md), [ponzi-scheme-detection](../ponzi-scheme-detection/SKILL.md), [accounting-fraud-indicators](../accounting-fraud-indicators/SKILL.md): fraud typologies (pending revision)
