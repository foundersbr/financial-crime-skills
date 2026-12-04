# Suspicious transaction reporting outside the US

This page reflects the rules as of December 2026. Each section cites its
primary source, so check it before relying on a deadline. For the US rules,
see [SKILL.md](SKILL.md).

Every regime below shares three features (FATF
[Recommendations](https://www.fatf-gafi.org/en/publications/Fatfrecommendations/Fatf-recommendations.html) 20 and 21).
There is no monetary threshold for a suspicious transaction report. Attempted
transactions count. Tipping off is an offence.

## Canada: FINTRAC

The law is the *Proceeds of Crime (Money Laundering) and Terrorist Financing
Act* (PCMLTFA) and its regulations. Source:
[FINTRAC STR guidance](https://fintrac-canafe.canada.ca/guidance-directives/transaction-operation/str-dod/str-dod-eng).

| Report | Trigger | Deadline |
|--------|---------|----------|
| STR | Reasonable grounds to suspect ML or TF, whether the transaction was completed or attempted | **As soon as practicable** after the measures that establish reasonable grounds to suspect are completed. This has applied since 1 June 2020; the former 30-day rule no longer exists |
| LCTR | Cash of CAD 10,000 or more, in one transaction or several under the 24-hour rule | 15 calendar days |
| LVCTR | Virtual currency of CAD 10,000 or more under the 24-hour rule (in force since 1 June 2021) | 5 working days |
| EFTR | International electronic funds transfer of CAD 10,000 or more under the 24-hour rule | 5 working days |
| CDR (casinos) | Disbursement of CAD 10,000 or more | 15 calendar days |

**Tipping off.** PCMLTFA s.8 prohibits disclosing that an STR was made, or
its contents, with intent to prejudice a criminal investigation.

## United Kingdom: NCA (UKFIU)

The laws are the *Proceeds of Crime Act 2002* (POCA) and the *Terrorism Act
2000*. Sources: [NCA, suspicious activity reports](https://www.nationalcrimeagency.gov.uk/what-we-do/crime-threats/money-laundering-and-illicit-finance/suspicious-activity-reports)
and [UKFIU guidance on DAMLs and DATFs](https://www.nationalcrimeagency.gov.uk/who-we-are/publications/776-ukfiu-chapter-3-understanding-damls-and-datfs/file).

- **SAR.** In the regulated sector, file a SAR through the SAR Portal as soon
  as practicable whenever you know or suspect money laundering, or have
  reasonable grounds to (POCA ss.330 and 331).
- **DAML.** If going ahead with a transaction would otherwise commit a
  principal money laundering offence (POCA ss.327 to 329), disclose first and
  ask for a Defence Against Money Laundering (s.338). Terrorist property has
  a DATF equivalent under the Terrorism Act. Do not proceed until a defence
  is granted or deemed.
  - **Notice period:** 7 working days, starting on the first working day
    after the disclosure. Silence at the end of it is deemed consent.
  - **If refused:** a 31-day moratorium starts on the day of the refusal. A
    court can extend it by up to 31 days at a time, for no more than 186
    days in total beyond the first 31 (POCA s.336A).
- **Threshold amount ([s.339A](https://www.legislation.gov.uk/ukpga/2002/29/section/339A)).**
  A deposit-taking body, electronic money institution or payment institution
  that operates an account commits no principal money laundering offence when
  the criminal property involved is worth less than the threshold amount, so
  it needs no DAML for those acts. The amount has been £3,000 since 31 July
  2025 ([SI 2025/877](https://www.legislation.gov.uk/uksi/2025/877/made)); it
  was £1,000 from January 2023 and £250 before that. The duty to report
  suspicion still applies.
- **Tipping off.** Prohibited by POCA s.333A and Terrorism Act s.21D.

## European Union

| Instrument | Status as of December 2026 |
|------------|----------------------------|
| [Directive (EU) 2015/849](https://eur-lex.europa.eu/eli/dir/2015/849/oj) (AMLD, as amended) | Applies through each country's transposing law |
| [Regulation (EU) 2024/1624](https://eur-lex.europa.eu/eli/reg/2024/1624/oj) (AMLR) | Applies from **10 July 2027**. Obligations, including reporting, then move into a directly applicable regulation |
| [Directive (EU) 2024/1640](https://eur-lex.europa.eu/eli/dir/2024/1640/oj) (AMLD6) | Covers FIUs and supervisors. "6AMLD" is also used for Directive (EU) 2018/1673 (criminal law), so say which one you mean |
| [Regulation (EU) 2023/1113](https://eur-lex.europa.eu/eli/reg/2023/1113/oj) (TFR, recast) | Applies from **30 December 2024**: Travel Rule for crypto-assets |

- **Reporting (AMLD Art. 33).** Report promptly to the national FIU when you
  know, suspect or have reasonable grounds to suspect, and answer the FIU's
  follow-up requests.
- **Holding the transaction (Art. 35).** Refrain from carrying out the
  transaction until you have reported it and followed any FIU instructions.
  If refraining is impossible, or would frustrate the investigation, report
  immediately afterwards.
- **Tipping off.** Prohibited by Art. 39.
- **Thresholds, deadlines and channels.** There is no EU-wide amount
  threshold and no fixed number of days. National law and the FIU set the
  practical deadline and the channel. For example, Germany's FIU uses goAML
  and France's Tracfin uses ERMES. Do not assume goAML everywhere.
- **Crypto under the TFR.** Originator and beneficiary information travels
  with crypto-asset transfers between providers, with no de minimis. For a
  transfer above €1,000 to or from a self-hosted address, the provider
  checks that the address is owned or controlled by its own customer.

## Australia: AUSTRAC

The law is the *Anti-Money Laundering and Counter-Terrorism Financing Act
2006*, as amended in 2024. Sources:
[AUSTRAC, suspicious matter report](https://www.austrac.gov.au/glossary/suspicious-matter-report-smr)
and [changes to transaction reporting from 1 July 2026](https://www.austrac.gov.au/news-and-media/article/changes-transaction-reporting-1-july-2026).

| Report | Trigger | Deadline |
|--------|---------|----------|
| SMR | Suspicion on reasonable grounds | **Within 24 hours** if it relates to terrorism financing; **within 3 business days** otherwise |
| TTR | Physical currency of A$10,000 or more | 10 business days |
| IFTI | International funds transfer instruction, **any amount** | 10 business days |

**2024 reforms.**
- Changes for current reporting entities, including expanded SMR content,
  took effect on 31 March 2026.
- New SMR and TTR forms apply from 1 July 2026, with a transition period that
  runs to 30 March 2029.
- Tranche 2 entities (such as lawyers, accountants and real estate agents)
  are regulated from 1 July 2026.

**Tipping off.** Prohibited by s.123 of the Act.

## Brazil: COAF

The rules are [Lei 9.613/1998](https://www.planalto.gov.br/ccivil_03/leis/l9613.htm)
(arts. 10 and 11), [Circular BCB 3.978/2020](https://normativos.bcb.gov.br/Lists/Normativos/Attachments/50905/Circ_3978_v6_P.pdf)
for institutions supervised by the Central Bank, and CVM Resolution 50/2021
for the securities market. Communications go to COAF through Siscoaf.
Indicators of suspicious operations are listed in
[Carta Circular BCB 4.001/2020](https://normativos.bcb.gov.br/Lists/Normativos/Attachments/50911/C_Circ_4001_v4_P.pdf).

| Step (Circular 3.978) | Rule |
|-----------------------|------|
| Analysis (art. 43) | Analyse each selected operation **within 45 days** of selection, and document it in a dossier |
| Decision (art. 48) | Base the decision on the dossier and take it by the end of the analysis period |
| Communication (art. 48) | Report to COAF **by the next business day after the decision** |
| Cash (art. 49) | Deposits, withdrawals, payments against cash and requests to provision a cash withdrawal of **R$50,000 or more**. Report by the next business day after the operation; no suspicion is needed. Res. BCB 591 (30 September 2026) adds cash foreign exchange and virtual-asset transfers to or from self-hosted wallets of US$10,000 or more. Confirm its effective date |
| Tipping off (art. 50) | Do not tell the customer or third parties |
| Corrections (art. 51) | Sets the rules for changing or cancelling a communication after the fifth business day following it |
| Retention (art. 67) | 10 years |
