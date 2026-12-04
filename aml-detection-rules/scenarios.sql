-- =============================================================================
-- AML transaction-monitoring scenarios: portable SQL
-- =============================================================================
-- Tested on SQLite 3.53 by tests/test_aml_scenarios.py (planted positives and
-- near-miss negatives). Written in a portable subset meant to run unchanged on
-- PostgreSQL, Snowflake, BigQuery, SQL Server, Databricks/Spark SQL and SQLite,
-- but only SQLite is exercised here: run the same test cases on your warehouse
-- before deploying.
--
-- DATA CONTRACT: build these views over your own tables.
--
--   tm_transactions          one row per posted transaction (reversals removed)
--     txn_id                 unique id
--     customer_id            person the transaction is by or on behalf of
--                            (the CTR aggregation unit, 31 CFR 1010.313)
--     account_id
--     branch_id              NULL for non-branch channels
--     conductor_id           person who physically conducted a cash transaction
--     business_day           INTEGER: the institution's business day for the
--                            transaction (for banks, the day it routinely posts,
--                            31 CFR 1010.100(h)) as days since 1970-01-01
--     direction              'IN' | 'OUT'
--     channel                'CASH' | 'WIRE' | 'ACH' | 'CHECK' | 'CARD' | 'P2P' | 'CVC' ...
--     amount                 > 0, in the reporting currency
--     counterparty_id        NULL for cash; needed for WIRE and ACH (TM-04)
--     counterparty_country   ISO 3166-1 alpha-2, NULL if unknown
--   tm_accounts              account_id, customer_id, opened_day (INTEGER day)
--   tm_customers             customer_id, expected_monthly_amount (KYC expected
--                            monthly activity, in + out, as TM-06 measures it)
--   ref_high_risk_jurisdictions
--                            one row per country, list and listing period:
--                            country_code, list_name, valid_from_day,
--                            valid_to_day (NULL = still listed)
--
-- business_day from a DATE column, per dialect:
--   PostgreSQL        posting_date - DATE '1970-01-01'
--   Snowflake         DATEDIFF(day, '1970-01-01', posting_date)
--   BigQuery          DATE_DIFF(posting_date, DATE '1970-01-01', DAY)
--   SQL Server        DATEDIFF(day, '1970-01-01', posting_date)
--   Databricks/Spark  DATEDIFF(posting_date, DATE '1970-01-01')
--   SQLite            CAST(julianday(posting_date) - 2440587.5 AS INTEGER)
--
-- CONVENTIONS
-- * Every scenario starts with a params CTE. Tune values there and nowhere
--   else. The values are test defaults, not recommendations: calibrate them
--   with above/below-the-line testing (see SKILL.md).
-- * as_of_day defaults to the latest business_day in the data so results are
--   deterministic in tests; in production set it to the batch business day.
--   (Oracle: add FROM DUAL to the params CTE.)
-- * Aggregate in a CTE, then filter the aggregate in the outer query: HAVING
--   on ungrouped params columns is rejected by PostgreSQL.
-- * Ratios multiply by 1.0 and divide by NULLIF(x, 0): no integer division,
--   no division by zero.
-- * Decimal literals such as 0.90 are FLOAT64 in BigQuery: write NUMERIC '0.90'
--   where results must match other engines exactly at a threshold.
-- * Each output row is one alert, carrying the evidence an analyst needs first.
-- * In production, pass as_of_day as a literal or bind parameter and partition
--   or cluster tm_transactions by business_day, so the engine can skip old
--   data. Where indexes exist, index (account_id, direction, business_day) for
--   TM-02 and TM-04, and (account_id, direction, counterparty_id) for TM-04.
-- =============================================================================


-- name: structuring_same_day
-- TM-01a  Two or more cash transactions on one business day, each at or below
-- the CTR threshold, that together exceed it. Aggregated per customer across
-- accounts, branches and conductors; deposits and withdrawals separately
-- (never netted). A CTR is due for these days anyway; the alert is about the
-- splitting. Basis: 31 CFR 1010.311 (CTR for currency transactions of MORE than
-- $10,000), 31 CFR 1010.313 (aggregation), 31 U.S.C. 5324 (structuring).
-- Run a second pass grouped by conductor_id to catch one person depositing for
-- several customers.
WITH params AS (
    SELECT 10000 AS ctr_threshold,
           2     AS min_txn_count,
           1     AS lookback_days,     -- 1 = the batch business day only; widen to back-test
           (SELECT MAX(business_day) FROM tm_transactions) AS as_of_day
),
daily AS (
    SELECT t.customer_id,
           t.direction,
           t.business_day,
           COUNT(*)                       AS txn_count,
           SUM(t.amount)                  AS daily_total,
           MAX(t.amount)                  AS max_txn,
           COUNT(DISTINCT t.account_id)   AS account_count,
           COUNT(DISTINCT t.branch_id)    AS branch_count,
           COUNT(DISTINCT t.conductor_id) AS conductor_count
    FROM tm_transactions t
    CROSS JOIN params p
    WHERE t.channel = 'CASH'
      AND t.business_day >  p.as_of_day - p.lookback_days
      AND t.business_day <= p.as_of_day
    GROUP BY t.customer_id, t.direction, t.business_day
)
SELECT d.customer_id, d.direction, d.business_day, d.txn_count, d.daily_total,
       d.max_txn, d.account_count, d.branch_count, d.conductor_count
FROM daily d
CROSS JOIN params p
WHERE d.daily_total > p.ctr_threshold
  AND d.max_txn <= p.ctr_threshold
  AND d.txn_count >= p.min_txn_count
ORDER BY d.customer_id, d.business_day, d.direction;


-- name: structuring_below_threshold_pattern
-- TM-01b  Daily cash totals that repeatedly land just below the CTR threshold,
-- so that no CTR is ever filed. Per customer, deposits and withdrawals
-- separately. Basis: 31 U.S.C. 5324. FinCEN's October 2025 SAR FAQs: amounts
-- near the threshold do not by themselves require a SAR. This alert is a lead
-- for review, not a filing trigger.
WITH params AS (
    SELECT 10000 AS ctr_threshold,
           8000  AS band_floor,        -- "just below" = daily total in [band_floor, ctr_threshold]
           3     AS min_band_days,
           14    AS lookback_days,
           (SELECT MAX(business_day) FROM tm_transactions) AS as_of_day
),
daily AS (
    SELECT t.customer_id, t.direction, t.business_day, SUM(t.amount) AS daily_total
    FROM tm_transactions t
    CROSS JOIN params p
    WHERE t.channel = 'CASH'
      AND t.business_day >  p.as_of_day - p.lookback_days
      AND t.business_day <= p.as_of_day
    GROUP BY t.customer_id, t.direction, t.business_day
),
banded AS (
    SELECT d.customer_id,
           d.direction,
           COUNT(*)            AS near_threshold_days,
           SUM(d.daily_total)  AS window_total,
           MIN(d.business_day) AS first_day,
           MAX(d.business_day) AS last_day
    FROM daily d
    CROSS JOIN params p
    WHERE d.daily_total >= p.band_floor
      AND d.daily_total <= p.ctr_threshold
    GROUP BY d.customer_id, d.direction
)
SELECT b.customer_id, b.direction, b.near_threshold_days, b.window_total, b.first_day, b.last_day
FROM banded b
CROSS JOIN params p
WHERE b.near_threshold_days >= p.min_band_days
  AND b.window_total > p.ctr_threshold
ORDER BY b.customer_id, b.direction;


-- name: rapid_movement
-- TM-02  Funds in, funds out: outflows within window_days reach at least
-- min_outflow_ratio of the money entering an account. Typical of pass-through,
-- mule and layering accounts. One alert per account (the earliest qualifying
-- window). Outflows paid from an existing balance count too, so an account
-- that pays out more than it receives also alerts: if you have daily balances,
-- add a condition on the opening balance. Remove transfers between the same
-- customer's own accounts upstream.
WITH params AS (
    SELECT 5     AS window_days,
           25000 AS min_inflow,
           0.90  AS min_outflow_ratio,
           30    AS lookback_days,
           (SELECT MAX(business_day) FROM tm_transactions) AS as_of_day
),
daily AS (
    SELECT t.account_id,
           t.business_day,
           SUM(CASE WHEN t.direction = 'IN'  THEN t.amount ELSE 0 END) AS amount_in,
           SUM(CASE WHEN t.direction = 'OUT' THEN t.amount ELSE 0 END) AS amount_out
    FROM tm_transactions t
    CROSS JOIN params p
    WHERE t.business_day >  p.as_of_day - p.lookback_days
      AND t.business_day <= p.as_of_day
    GROUP BY t.account_id, t.business_day
),
windows AS (
    SELECT s.account_id,
           s.business_day    AS window_start,
           SUM(w.amount_in)  AS total_in,
           SUM(w.amount_out) AS total_out
    FROM daily s
    CROSS JOIN params p
    JOIN daily w
      ON w.account_id = s.account_id
     AND w.business_day >= s.business_day
     AND w.business_day <  s.business_day + p.window_days
    WHERE s.amount_in > 0
    GROUP BY s.account_id, s.business_day
),
flagged AS (
    SELECT w.account_id,
           w.window_start,
           w.total_in,
           w.total_out,
           w.total_out * 1.0 / NULLIF(w.total_in, 0) AS outflow_ratio,
           ROW_NUMBER() OVER (PARTITION BY w.account_id ORDER BY w.window_start) AS alert_rank
    FROM windows w
    CROSS JOIN params p
    WHERE w.total_in >= p.min_inflow
      AND w.total_out >= p.min_outflow_ratio * w.total_in
)
SELECT f.account_id, f.window_start, f.total_in, f.total_out, f.outflow_ratio
FROM flagged f
WHERE f.alert_rank = 1
ORDER BY f.account_id;


-- name: funnel_account
-- TM-03  Funnel account: cash deposited into one account by several people
-- and/or at several branches (often in different regions), then moved out
-- quickly. Basis: FinCEN Advisory FIN-2014-A005. Outflows by every channel
-- count (wire, check, cash, ACH, P2P...), because funds leave by whichever is
-- fastest. They are compared with the cash in, not traced to it, so an account
-- with large non-cash inflows can alert: check its other inflows on review.
-- If you have branch geography, count distinct regions instead of branches.
-- Needs conductor_id populated for cash (you collect it for CTRs anyway).
WITH params AS (
    SELECT 30    AS lookback_days,
           20000 AS min_cash_in,
           3     AS min_branches,
           3     AS min_depositors,
           0.80  AS min_outflow_ratio,
           (SELECT MAX(business_day) FROM tm_transactions) AS as_of_day
),
activity AS (
    SELECT t.account_id,
           SUM(CASE WHEN t.direction = 'IN' AND t.channel = 'CASH'
                    THEN t.amount ELSE 0 END)                         AS cash_in,
           COUNT(DISTINCT CASE WHEN t.direction = 'IN' AND t.channel = 'CASH'
                               THEN t.branch_id END)                  AS deposit_branches,
           COUNT(DISTINCT CASE WHEN t.direction = 'IN' AND t.channel = 'CASH'
                               THEN t.conductor_id END)               AS depositors,
           SUM(CASE WHEN t.direction = 'OUT' THEN t.amount ELSE 0 END) AS total_out
    FROM tm_transactions t
    CROSS JOIN params p
    WHERE t.business_day >  p.as_of_day - p.lookback_days
      AND t.business_day <= p.as_of_day
    GROUP BY t.account_id
)
SELECT a.account_id, a.cash_in, a.deposit_branches, a.depositors, a.total_out,
       a.total_out * 1.0 / NULLIF(a.cash_in, 0) AS outflow_ratio
FROM activity a
CROSS JOIN params p
WHERE a.cash_in >= p.min_cash_in
  AND (a.deposit_branches >= p.min_branches OR a.depositors >= p.min_depositors)
  AND a.total_out >= p.min_outflow_ratio * a.cash_in
ORDER BY a.account_id;


-- name: new_account_pass_through
-- TM-04  A young account receives a large wire/ACH from a counterparty it has
-- never received from before, and most of the money leaves within days, by
-- any channel. Typical of money mule and business email compromise (BEC)
-- beneficiary accounts. Basis: FinCEN Advisories FIN-2019-A005 (email
-- compromise fraud) and FIN-2020-A003 (money mules). One alert per qualifying
-- inbound: inbounds a few days apart share the same outflows, so review an
-- account's alerts together. A NULL counterparty_id counts as first-time.
WITH params AS (
    SELECT 90    AS max_account_age_days,
           50000 AS min_inbound,
           7     AS exit_window_days,
           0.70  AS min_exit_ratio,
           30    AS lookback_days,
           (SELECT MAX(business_day) FROM tm_transactions) AS as_of_day
),
inbound AS (
    SELECT t.txn_id, t.account_id, t.business_day, t.amount, t.counterparty_id
    FROM tm_transactions t
    CROSS JOIN params p
    JOIN tm_accounts a ON a.account_id = t.account_id
    WHERE t.direction = 'IN'
      AND t.channel IN ('WIRE', 'ACH')
      AND t.amount >= p.min_inbound
      AND t.business_day - a.opened_day <= p.max_account_age_days
      AND t.business_day >  p.as_of_day - p.lookback_days
      AND t.business_day <= p.as_of_day
      AND NOT EXISTS (
          SELECT 1
          FROM tm_transactions earlier
          WHERE earlier.account_id = t.account_id
            AND earlier.counterparty_id = t.counterparty_id
            AND earlier.direction = 'IN'
            AND earlier.business_day < t.business_day
      )
),
exits AS (
    SELECT i.txn_id, SUM(o.amount) AS amount_out
    FROM inbound i
    CROSS JOIN params p
    JOIN tm_transactions o
      ON o.account_id = i.account_id
     AND o.direction = 'OUT'
     AND o.business_day >= i.business_day
     AND o.business_day <= i.business_day + p.exit_window_days
    GROUP BY i.txn_id
)
SELECT i.account_id,
       i.txn_id AS inbound_txn_id,
       i.business_day,
       i.amount AS inbound_amount,
       i.counterparty_id,
       e.amount_out,
       e.amount_out * 1.0 / NULLIF(i.amount, 0) AS exit_ratio
FROM inbound i
JOIN exits e ON e.txn_id = i.txn_id
CROSS JOIN params p
WHERE e.amount_out >= p.min_exit_ratio * i.amount
ORDER BY i.account_id, i.business_day;


-- name: high_risk_jurisdiction_flows
-- TM-05  Wire/ACH/CVC transfers to or from jurisdictions on a maintained, dated
-- list: FATF "High-Risk Jurisdictions subject to a Call for Action" and
-- "Jurisdictions under Increased Monitoring", sanctions programs, your own
-- country-risk ratings. The list is data with validity dates, never a hardcoded
-- IN (...): FATF updates its lists several times a year. One row per list hit.
WITH params AS (
    SELECT 30    AS lookback_days,
           10000 AS min_total,
           (SELECT MAX(business_day) FROM tm_transactions) AS as_of_day
),
hits AS (
    SELECT t.customer_id,
           t.direction,
           l.country_code,
           l.list_name,
           COUNT(*)      AS txn_count,
           SUM(t.amount) AS total_amount
    FROM tm_transactions t
    CROSS JOIN params p
    JOIN (SELECT DISTINCT country_code, list_name FROM ref_high_risk_jurisdictions) l
      ON l.country_code = t.counterparty_country
    WHERE t.channel IN ('WIRE', 'ACH', 'CVC')
      AND t.business_day >  p.as_of_day - p.lookback_days
      AND t.business_day <= p.as_of_day
      AND EXISTS (  -- listed on the transaction day; overlapping periods count once
          SELECT 1
          FROM ref_high_risk_jurisdictions r
          WHERE r.country_code = l.country_code
            AND r.list_name = l.list_name
            AND r.valid_from_day <= t.business_day
            AND (r.valid_to_day IS NULL OR r.valid_to_day >= t.business_day)
      )
    GROUP BY t.customer_id, t.direction, l.country_code, l.list_name
)
SELECT h.customer_id, h.direction, h.country_code, h.list_name, h.txn_count, h.total_amount
FROM hits h
CROSS JOIN params p
WHERE h.total_amount >= p.min_total
ORDER BY h.customer_id, h.country_code, h.list_name, h.direction;


-- name: profile_deviation
-- TM-06  Turnover (in + out) in the recent window far above the customer's own
-- baseline, or far above the activity declared at onboarding (KYC expected
-- monthly amount). Customers without a full baseline are compared with KYC
-- only: those with no activity in the baseline window, and those whose first
-- account opened after the window began (part of a window, divided by
-- baseline_days, would understate the baseline). Customers with no row in
-- tm_accounts keep the baseline. Keep the original opened_day when accounts
-- are migrated or re-opened, or long-standing customers lose their baseline.
-- A customer with neither a baseline nor a KYC amount cannot alert here, and
-- TM-04 covers only large wires into young accounts: give new customers
-- without a KYC amount, and dormant accounts that reactivate, rules of their own.
-- Basis: FFIEC BSA/AML Examination Manual, Customer Due Diligence.
WITH params AS (
    SELECT 30    AS recent_days,           -- keep at 30 when comparing with a monthly KYC amount
           180   AS baseline_days,         -- the window right before the recent window
           3.0   AS baseline_multiplier,
           2.0   AS kyc_multiplier,
           20000 AS min_recent_total,
           (SELECT MAX(business_day) FROM tm_transactions) AS as_of_day
),
recent AS (
    SELECT t.customer_id, SUM(t.amount) AS recent_total
    FROM tm_transactions t
    CROSS JOIN params p
    WHERE t.business_day >  p.as_of_day - p.recent_days
      AND t.business_day <= p.as_of_day
    GROUP BY t.customer_id
),
baseline AS (
    SELECT t.customer_id, SUM(t.amount) AS baseline_total
    FROM tm_transactions t
    CROSS JOIN params p
    WHERE t.business_day >  p.as_of_day - p.recent_days - p.baseline_days
      AND t.business_day <= p.as_of_day - p.recent_days
    GROUP BY t.customer_id
),
customer_since AS (
    SELECT a.customer_id, MIN(a.opened_day) AS first_opened_day
    FROM tm_accounts a
    GROUP BY a.customer_id
),
scored AS (
    SELECT r.customer_id,
           r.recent_total,
           CASE WHEN s.first_opened_day IS NULL
                  OR s.first_opened_day <= p.as_of_day - p.recent_days - p.baseline_days + 1
                THEN b.baseline_total * p.recent_days * 1.0 / p.baseline_days
           END AS baseline_per_period,
           c.expected_monthly_amount
    FROM recent r
    CROSS JOIN params p
    LEFT JOIN baseline b ON b.customer_id = r.customer_id
    LEFT JOIN customer_since s ON s.customer_id = r.customer_id
    LEFT JOIN tm_customers c ON c.customer_id = r.customer_id
)
SELECT s.customer_id,
       s.recent_total,
       s.baseline_per_period,
       s.expected_monthly_amount,
       CASE WHEN s.recent_total > p.baseline_multiplier * s.baseline_per_period
            THEN 1 ELSE 0 END AS exceeds_baseline,
       CASE WHEN s.recent_total > p.kyc_multiplier * s.expected_monthly_amount
            THEN 1 ELSE 0 END AS exceeds_kyc_profile
FROM scored s
CROSS JOIN params p
WHERE s.recent_total >= p.min_recent_total
  AND (s.recent_total > p.baseline_multiplier * s.baseline_per_period
       OR s.recent_total > p.kyc_multiplier * s.expected_monthly_amount)
ORDER BY s.customer_id;
