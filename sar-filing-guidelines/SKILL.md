---
name: sar-filing-guidelines
description: Use when deciding whether, when or how to file a Suspicious Activity Report (SAR), a suspicious transaction or matter report (STR, SMR) or a related report (CTR, OFAC blocking report, UK DAML request, COAF communication); when working out a filing threshold or deadline for a bank, money services business, casino or broker-dealer; when writing or reviewing a SAR narrative; or when handling corrections, continuing activity, attachments, advisory key terms, confidentiality or tipping off in the US, Canada, the UK, the EU, Australia or Brazil.
---

# SAR Filing Guidelines

A SAR is the institution's account of why activity is suspicious. It is filed
on a clock that starts when the institution knows, or has reason to suspect,
that the activity is suspicious. A wrong threshold, a missed deadline or a
breach of confidentiality is a violation in its own right. A vague narrative
produces a SAR that nobody can use.

This page covers the US. Canada, the UK, the EU, Australia and Brazil are in
[jurisdictions.md](jurisdictions.md). The content reflects the rules as of
December 2026. Check the cited source before relying on a number, because
these rules change.

## US quick reference

| Filer | Rule | Mandatory threshold | Deadline from initial detection | Extra time to identify a suspect |
|-------|------|---------------------|---------------------------------|---------------------------------|
| Bank | [31 CFR 1020.320](https://www.ecfr.gov/current/title-31/subtitle-B/chapter-X/part-1020/subpart-C/section-1020.320) | $5,000 | 30 calendar days | +30 days if no suspect is identified (60 days maximum) |
| Casino, card club | [31 CFR 1021.320](https://www.ecfr.gov/current/title-31/subtitle-B/chapter-X/part-1021/subpart-C/section-1021.320) | $5,000 | 30 calendar days | +30 days (60 maximum) |
| Money services business | [31 CFR 1022.320](https://www.ecfr.gov/current/title-31/subtitle-B/chapter-X/part-1022/subpart-C/section-1022.320) | **$2,000**. For issuers of money orders or traveler's checks, $5,000 when the activity surfaces only in a review of clearance records | 30 calendar days | **None** |
| Broker-dealer | [31 CFR 1023.320](https://www.ecfr.gov/current/title-31/subtitle-B/chapter-X/part-1023/subpart-C/section-1023.320) | $5,000 | 30 calendar days | +30 days (60 maximum) |

- **Bank regulators' own SAR rules add triggers.** Under [12 CFR 21.11](https://www.law.cornell.edu/cfr/text/12/21.11)
  (OCC) and its counterparts, a bank also files for insider abuse at any
  amount, for $5,000 or more when a suspect can be identified, and for
  $25,000 or more even when no suspect can be identified. These are not MSB
  thresholds.
- **Below the threshold, a SAR is voluntary.** It is still protected by the
  safe harbor.
- **Violations that need immediate attention** (ongoing money laundering
  schemes, terrorist financing) also require an immediate phone call to law
  enforcement. The SAR is still filed on time.
- **Retention.** Keep a copy of the SAR and its supporting documentation for
  five years from filing.

## When the 30 days start

The clock starts when the institution, during its review or for other
reasons, knows or has reason to suspect that the activity meets a definition
of suspicious activity (FFIEC BSA/AML Examination Manual). That is the
determination date, not the date an alert fired. Reviews must still start
promptly, and an alert queue that sits for months is a deficiency on its own.

Record three dates for every case: the alert date, the date the review
started, and the determination date. For example, if the alert fires on
1 March, the review opens on 3 March and the activity is determined
suspicious on 20 March, the SAR is due by 19 April.

## What FinCEN's October 2025 FAQs clarified

The [SAR FAQs of October 2025](https://www.fincen.gov/system/files/2025-10/SAR-FAQs-October-2025.pdf) clarified three points:

- **Near-threshold amounts.** Transactions near the $10,000 CTR threshold do
  not by themselves require a SAR. The decision rests on the facts that make
  the activity suspicious.
- **Continuing activity.** No regulation requires a separate review of the
  customer after a SAR is filed; risk-based monitoring is expected to catch
  activity that continues. The 90-day review / 120-day filing cadence for
  continuing-activity SARs is a suggestion, not a requirement, and the
  institution keeps discretion over the timing.
- **No-SAR decisions.** No regulation requires a decision not to file to be
  documented. Earlier guidance encouraged it; a short statement is usually
  enough, and if your own policy requires one, follow your policy.

## OFAC match or SAR?

| Situation | What to file |
|-----------|--------------|
| You blocked property or rejected a transaction | A blocking or reject report to OFAC within 10 business days ([31 CFR 501.603 and 501.604](https://ofac.treasury.gov/faqs/topic/1606)) |
| A blocked transaction involves a terrorism or narcotics designation (SDGT, SDT, FTO, SDNT, SDNTK) and you know nothing beyond what the blocking report says | The blocking report satisfies the SAR requirement ([FinCEN unitary filing guidance, December 2004](https://www.fincen.gov/sites/default/files/guidance/20041214a.pdf)) |
| You have information the blocking report does not contain, or the activity is suspicious on its own (structuring, attempts to evade the block, other parties involved) | A SAR as well |
| A blocked transaction under another sanctions program | Decide under the normal SAR rule; the 2004 release covers only the designations listed above |
| Suspected sanctions evasion with no list match (front companies, transshipment) | A SAR, with the advisory key term if one applies |

## Filing mechanics (BSA E-Filing)

- **Narrative:** up to 17,000 characters.
- **Attachments:** one file only, a CSV of at most 1 MB, and the narrative must
  describe what it contains. Every other document is supporting
  documentation: keep it for five years and produce it on request. Do not
  attach PDFs or statements.
- **Key terms:** when the activity matches an advisory or alert, put the key
  term in field 2 (the filing institution's note to FinCEN) and in the
  narrative. The current list is on the
  [key terms page](https://www.fincen.gov/resources/suspicious-activity-report-sar-advisory-key-terms).

  | Activity | Advisory or alert | Key term |
  |----------|-------------------|----------|
  | Business or email account compromise | FIN-2019-A005 | `BEC FRAUD`, `EAC FRAUD`, `BEC DATA THEFT` |
  | Convertible virtual currency | FIN-2019-A003 | `CVC FIN-2019-A003` |
  | Money mules (COVID-19 imposter scams) | FIN-2020-A003 | `COVID19 MM FIN-2020-A003` |
  | Pig butchering | FIN-2023-Alert005 | `FIN-2023-PIGBUTCHERING` |
  | Chinese money laundering networks | FIN-2025-A003 | `CMLN-2025-A003` |
  | Ransomware | FIN-2021-A004, which replaced the rescinded FIN-2020-A006 | `CYBER FIN-2021-A004`, and check field 42 (cyber event) |

- **Correction:** check "Correct/amend prior report", enter the prior BSA ID,
  and file the complete report with the correction, not only the changed
  items. Confirm the procedure in the current FinCEN SAR filing instructions.
- **Continuing activity:** check "Continuing activity report" and enter the
  prior BSA ID. The narrative summarises the earlier activity and then
  describes the new period and the new amount.

## Writing the narrative

Answer who, what, when, where, why and how, in three parts:

1. **Opening paragraph.** What you are reporting, about whom, the date range,
   the total amount, the BSA IDs of any prior SARs, and the key term if one
   applies.
2. **Body.** A chronology: dates, amounts, accounts, locations, counterparties
   and instruments. Show how the activity departs from the customer's
   expected activity, with numbers. Include what the customer said and what
   the institution observed.
3. **Closing.** What the institution did (CTRs filed, accounts restricted or
   closed, law enforcement contacted), what documentation it keeps, and who
   to contact for it.

Write facts and the reasons they are suspicious. Do not state conclusions of
guilt or use internal scenario codes, and do not reduce the narrative to
"see attached".

**Example.** Every name, number and institution below is fictitious.

> Example Bank is filing this SAR to report suspected structuring of cash deposits by Pat Sample (Subject 1) and Sample Landscaping LLC (Subject 2), which Subject 1 wholly owns. Between March 2 and March 27, 2026, Subject 1 made 18 cash deposits of $9,100 to $9,900 each, totaling $171,600, into Subject 1's personal checking account (ending 1234) and Subject 2's business account (ending 5678) at the Main Street, Oak Avenue and Riverside branches. No prior SARs have been filed on either subject.
>
> The deposits fell on 14 of the 20 business days in the period. On March 4, 11, 18 and 25, Subject 1 made two deposits at different branches on the same day, totaling $18,700 to $19,600 per day; the bank filed CTRs for those four days. On March 16, at the Oak Avenue branch, Subject 1 asked the teller whether deposits "under ten thousand" are reported to the government, then reduced a $12,000 deposit to $9,500 and kept the rest of the cash.
>
> When the accounts were opened in January 2024, Subject 1 said cash deposits from landscaping work would be about $3,000 per month. Over the previous twelve months, cash deposits to both accounts averaged $2,400 per month and never exceeded $9,000 in a month; the March 2026 total is about 71 times that average. Between March 9 and March 31, 2026, $158,000 left the two accounts in four outgoing domestic wires to Jamie Example Imports LLC at Other Bank, N.A. (account ending 9012), a company with no apparent connection to landscaping. Asked about the source of the cash on March 20, Subject 1 said it came from "customer payments" and provided no invoices.
>
> On March 30, 2026, the bank stopped accepting cash deposits to both accounts and opened a review of the relationship for closure. Deposit tickets, branch video logs and wire records are retained and are available on request from the BSA Officer, Example Bank, (555) 010-0000.

## Confidentiality and safe harbor

- **Do not disclose.** Never reveal a SAR, or any information that would
  reveal one exists, including to the subject
  ([31 U.S.C. 5318(g)(2)](https://www.law.cornell.edu/uscode/text/31/5318); 31 CFR 1020.320(e)).
- **Subpoenas.** If a subpoena or request asks for a SAR, decline to produce
  it and notify FinCEN.
- **Underlying records.** The transaction records and other facts behind a SAR
  can be produced in the normal course of business.
- **Safe harbor.** 31 U.S.C. 5318(g)(3) protects the institution and its
  employees from civil liability for reporting, including voluntary SARs.

## Common mistakes

- Applying the banking regulators' $5,000/$25,000 "suspect / no suspect" rule
  to every filer. An MSB files at $2,000 and gets no extra 30 days.
- Starting the clock at the alert, or never starting it while an
  investigation stays open indefinitely.
- Attaching PDFs or several files. Only one CSV of up to 1 MB is accepted,
  and it must be described in the narrative.
- Filing a correction that contains only the changed items.
- Treating every OFAC hit as a SAR, or assuming a blocking report covers
  every program and every fact.
- Writing a generic narrative ("customer made suspicious deposits"), or
  leaving out the expected activity that the deposits are compared against.
- Citing the wrong advisory. FIN-2019-A003 is about CVC, not BEC.
  FIN-2020-A006 (ransomware) was rescinded and replaced by FIN-2021-A004.
- Leaving the key term out of field 2 when an advisory applies.
- Producing a SAR in response to a subpoena, or letting branch staff warn the
  customer.

## Related skills

- [aml-detection-rules](../aml-detection-rules/SKILL.md): the alerts that start a review
- [crypto-transaction-tracing](../crypto-transaction-tracing/SKILL.md): on-chain evidence for CVC SARs
