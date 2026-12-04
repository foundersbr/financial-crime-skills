-- =============================================================================
-- Crypto watchlist screening: portable SQL
-- =============================================================================
-- Tested on SQLite by tests/test_crypto_screening.py. Written in the same
-- portable subset as aml-detection-rules/scenarios.sql, but only SQLite is
-- exercised here: run the same test cases on your warehouse before deploying.
--
-- DATA CONTRACT: build these views over your own tables.
--
--   crypto_transfers         one row per counterparty address of a customer
--                            transfer; a deposit funded by several input
--                            addresses has one row per input address
--     transfer_id            unique id of the row
--     customer_id
--     chain_family           'bitcoin' | 'evm' | 'tron' | 'solana' ...; every
--                            EVM chain shares 'evm', because an externally
--                            owned address is the same key on each of them
--     txid
--     transfer_day           INTEGER: UTC day of the block time, as days since
--                            1970-01-01 (see scenarios.sql for each dialect)
--     direction              'IN'  deposit: the counterparty sent the funds
--                            'OUT' withdrawal: the counterparty received them
--     counterparty_address   exactly as it appears on chain; remove tabs and
--                            line breaks when loading (TRIM removes spaces only)
--     asset                  'BTC' | 'ETH' | 'USDT' ...
--     amount_usd             value at the block time, from a stated price source
--
--   crypto_watchlist         one row per listed address and list
--     chain_family           as above
--     address
--     list_name              'OFAC SDN', your own ransomware or scam lists ...
--     valid_from_day         first day listed: the designation date
--     valid_to_day           last day listed, inclusive: the delisting date;
--                            NULL while the address is still listed
--                            Give each address one row per list and listing
--                            period: overlapping periods return the transfer
--                            once per matching row.
--
-- Never hardcode addresses in the query: lists change, and an entry's dates
-- matter as much as the address.
-- SQL Server before 2017 has no TRIM: use LTRIM(RTRIM(x)).
-- =============================================================================


-- name: watchlist_exposure
-- Deposits from, and withdrawals to, an address that was on a watchlist on the
-- day of the transfer. Re-run it over the whole lookback whenever a list
-- changes: a new designation can cover transfers made before it was published,
-- and a delisting does not erase exposure from the period when the address
-- was listed.
-- Addresses match on LOWER(TRIM(...)). EVM hex and bech32 addresses are
-- case-insensitive; a case variant of a base58 address is a different address
-- that nobody controls, so folding case cannot match a real counterparty by
-- mistake. Report counterparty_address as stored, never in folded form.
-- In production, store the folded address in its own indexed column.
WITH params AS (
    SELECT 1825 AS lookback_days,  -- 5 x 365 days, about the five-year BSA record-retention period
           (SELECT MAX(transfer_day) FROM crypto_transfers) AS as_of_day
)
SELECT t.transfer_id,
       t.customer_id,
       t.chain_family,
       t.txid,
       t.transfer_day,
       t.direction,
       t.counterparty_address,
       t.asset,
       t.amount_usd,
       w.list_name,
       w.valid_from_day,
       w.valid_to_day
FROM crypto_transfers t
CROSS JOIN params p
JOIN crypto_watchlist w
  ON w.chain_family = t.chain_family
 AND LOWER(TRIM(w.address)) = LOWER(TRIM(t.counterparty_address))
 AND w.valid_from_day <= t.transfer_day
 AND (w.valid_to_day IS NULL OR w.valid_to_day >= t.transfer_day)
WHERE t.transfer_day >  p.as_of_day - p.lookback_days
  AND t.transfer_day <= p.as_of_day
ORDER BY t.transfer_day, t.transfer_id, w.list_name;
