# Financial Crime Skills

Claude Code skills for detecting, investigating and reporting money
laundering. They are written for compliance, financial crime and
investigation teams: they help find laundering so that it can be
investigated and reported.

> **Not legal advice.** The regulatory content reflects primary sources
> checked in December 2026. Thresholds, deadlines and sanctions lists change:
> confirm them against the sources each skill cites, and with counsel, before
> relying on them.

## Skills

| Skill | State | What it covers |
|-------|-------|----------------|
| [aml-detection-rules](aml-detection-rules/SKILL.md) | Revised, with tests | Seven transaction-monitoring scenarios in portable SQL: structuring, rapid movement, funnel accounts, new-account pass-through, high-risk jurisdictions and profile deviation. Three Sigma 2.x correlation rules. How to aggregate as the regulation does and how to defend each threshold |
| [sar-filing-guidelines](sar-filing-guidelines/SKILL.md) | Revised | US SAR thresholds and deadlines for banks, casinos, MSBs and broker-dealers; FinCEN's October 2025 SAR FAQs; OFAC reports; advisory key terms; writing the narrative. [jurisdictions.md](sar-filing-guidelines/jurisdictions.md) covers Canada, the UK, the EU, Australia and Brazil |
| [crypto-transaction-tracing](crypto-transaction-tracing/SKILL.md) | Revised, with tests | Bitcoin address clustering that records the evidence for each link, point-in-time watchlist screening in SQL and Sigma, mixer status, typologies and the evidence a SAR needs |
| [accounting-fraud-indicators](accounting-fraud-indicators/SKILL.md) | Not yet revised | Accounting fraud red flags |
| [payroll-tax-monitoring](payroll-tax-monitoring/SKILL.md) | Not yet revised | Payroll tax deposit monitoring |
| [ponzi-scheme-detection](ponzi-scheme-detection/SKILL.md) | Not yet revised | Ponzi scheme indicators |

The three skills not yet revised contain case details, figures and code that
have not been checked, and some of them are known to be wrong. Do not rely on
them until they have been revised.

## Install

Claude Code loads each skill from a folder that contains a `SKILL.md`, placed
directly under a skills directory. From a clone of this repository, copy the
revised skills into your personal skills directory:

```bash
mkdir -p ~/.claude/skills
cp -r aml-detection-rules sar-filing-guidelines crypto-transaction-tracing ~/.claude/skills/
```

For a single project, copy the same folders into that project's
`.claude/skills/` folder instead. Copy whole folders: each skill links to the
SQL, Sigma, Python or reference files next to it, and the skills link to each
other, so install them together.

Claude uses a skill when a request matches its description, for example:

- "Write a SQL scenario for cash structuring across branches and conductors."
- "We found this activity on 3 March. Do we file a SAR, and when is it due?"
- "Which of these Bitcoin addresses belong to the same wallet, and how sure can we be?"

## Tests

The tests run every SQL scenario on SQLite against planted positives and near
misses, check the structure of the Sigma rules, exercise the clustering code,
and check each revised skill's metadata, links and length.

```bash
python -m pip install pytest ruamel.yaml
python -m pytest
```

They were run with Python 3.15. Deliberately broken copies of the SQL and of
`clustering.py` (mutation testing) were all caught by the tests.

## What has not been validated

- The SQL is written in a portable subset but has run only on SQLite. Run the
  same test cases on your own database before deploying it.
- The Sigma rules are checked for structure, not converted with `sigma-cli`
  or run in a SIEM. Run `sigma check` and convert them for your backend before
  use. The crypto rule's `%crypto_watchlist%` placeholder must be filled by a
  pySigma processing pipeline.
- The Splunk SPL in `aml-detection-rules` has not been run.
- `clustering.py` has been tested on synthetic transactions, not on chain
  data.

## Cases cited in the revised skills

| Case | What happened | Used in |
|------|---------------|---------|
| [Ronald Deabler](https://www.justice.gov/usao-ndga/pr/former-cpa-sentenced-federal-prison-laundering-funds-stolen-childrens-healthcare) (N.D. Ga., 4 years) | $5.3M stolen from Children's Healthcare of Atlanta through business email compromise landed in a former CPA's account and was moved on | aml-detection-rules |
| [Angelica Mendoza Rubio](https://www.justice.gov/usao-wdwi/pr/mexican-accountant-sentenced-5-years-role-international-money-laundering-scheme) (W.D. Wis., 5 years) | About $5.1M in bulk cash moved through US funnel accounts in five months | aml-detection-rules |
| [Rui Fang Yu](https://www.justice.gov/opa/pr/two-year-prison-sentence-woman-who-laundered-over-20m-dollars) (2 years) | More than $20M in drug proceeds ran through an airline-ticket consolidator's accounts for a Chinese money laundering network | aml-detection-rules |
| [Gordon Brad Beckstead](https://www.justice.gov/usao-nj/pr/nevada-man-admits-money-laundering-and-tax-offenses-related-bitclub-network-fraud-scheme) (D.N.J., guilty plea 2022) | Entities, bank accounts and false information to banks hid proceeds of the $722M BitClub Network fraud | aml-detection-rules, crypto-transaction-tracing |

The SAR narrative example in `sar-filing-guidelines` is fictitious.

## Main sources

Each skill cites its sources next to the facts they support. The main ones:

- FinCEN, [SAR FAQs, October 2025](https://www.fincen.gov/system/files/2025-10/SAR-FAQs-October-2025.pdf) and [SAR advisory key terms](https://www.fincen.gov/resources/suspicious-activity-report-sar-advisory-key-terms)
- FINTRAC, [reporting suspicious transactions](https://fintrac-canafe.canada.ca/guidance-directives/transaction-operation/str-dod/str-dod-eng)
- National Crime Agency, [suspicious activity reports](https://www.nationalcrimeagency.gov.uk/what-we-do/crime-threats/money-laundering-and-illicit-finance/suspicious-activity-reports)
- AUSTRAC, [suspicious matter reports](https://www.austrac.gov.au/glossary/suspicious-matter-report-smr)
- Banco Central do Brasil, [Circular 3.978](https://normativos.bcb.gov.br/Lists/Normativos/Attachments/50905/Circ_3978_v6_P.pdf)
- FATF, [Recommendations](https://www.fatf-gafi.org/en/publications/Fatfrecommendations/Fatf-recommendations.html)

## Contributing

Issues and pull requests are welcome. A change is ready when:

- the skill's `name` matches its folder, and its `description` starts with
  "Use when" and lists only when to use the skill, in at most 1,024
  characters;
- `SKILL.md` stays under 500 lines, with longer reference material in a
  separate file next to it;
- each threshold, deadline, status and case links to a primary source;
- SQL, Sigma rules and code come with tests, and `python -m pytest` passes;
- examples use fictitious people and data, marked as such.

## 👋 About the author

Hi, my name is **Kelvin**. I built these skills so that compliance, financial crime and investigation teams can use Claude Code to find money laundering, trace it and report it, with every threshold, deadline and case tied to a primary source and every detection rule backed by tests. They are free for anyone to use under the MIT license.

**Want to support me?** I don't need money. What I need is an **opportunity** to move abroad from Brazil and keep growing my knowledge.

I'm looking for **SAP Basis** or **Junior AI Engineer** roles in Europe: **Portugal, France, Spain, Switzerland, Germany, Italy and Austria**.

Unfortunately I don't hold European citizenship, so the company would most likely need to sponsor my visa, but I guarantee a return on that investment. Growth opportunities in Brazil are limited.

If you'd like to help, **please refer me at your company**. It would mean a lot to me!

## License

MIT. See [LICENSE](LICENSE).
