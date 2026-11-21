---
name: ponzi-scheme-detection
description: "Heuristics, statistical tests, and investigation methodology for detecting Ponzi and pyramid schemes. Covers return consistency analysis, investor flow correlation, auditor independence verification, and feeder fund structure mapping."
---

# Ponzi Scheme Detection Skill

## When to Use

- Evaluating investment vehicles for potential Ponzi characteristics
- Performing due diligence on fund managers and investment advisors
- Designing regulatory examination procedures for securities regulators
- Building continuous monitoring for investment platform compliance
- Investigating investor complaints about suspicious returns

## When NOT to Use

- **Operating or facilitating a Ponzi scheme** — this skill is purely defensive
- **Evading regulatory detection** — do not use to test concealment techniques
- **Investment advice** — consult qualified financial advisors for investment decisions

## Core Detection Heuristics

Based on analysis of real-world Ponzi schemes (Madoff, Stanford, Petters, Hirsch, and 10 accountant-facilitated cases), the following indicators consistently appear:

### 1. Return Consistency Anomalies

**The Core Paradox:** Legitimate investments have volatility. Ponzi schemes manufacture consistency.

| Indicator | Legitimate Range | Ponzi Flag | Test Method |
|-----------|-----------------|------------|-------------|
| **Monthly return volatility** | 2-8% (equity), 0.5-2% (fixed income) | < 0.5% for 24+ months | Standard deviation of monthly returns |
| **Maximum drawdown** | 10-50%+ over market cycles | < 5% over 3+ years | Peak-to-trough analysis |
| **Negative return frequency** | 30-40% of months (equity) | 0 negative months in 36+ months | Count of months with return < 0 |
| **Return autocorrelation** | Near 0 (efficient market) | > 0.9 (manufactured smoothness) | Lag-1 autocorrelation of returns |
| **Sharpe ratio** | 0.5-2.0 (typical) | > 5.0 (implausible) | Mean return / volatility |

**Python Implementation:**
```python
import numpy as np
import pandas as pd
from scipy import stats

def analyze_return_consistency(returns_series: pd.Series, freq='M') -> dict:
    """
    Analyze return series for Ponzi-like consistency patterns.
    
    Args:
        returns_series: Monthly/quarterly returns as decimals (0.08 = 8%)
        freq: 'M' for monthly, 'Q' for quarterly
    
    Returns:
        Dictionary of flags and metrics
    """
    returns = returns_series.dropna().values
    
    if len(returns) < 24:
        return {'error': 'Insufficient data (need 24+ periods)'}
    
    metrics = {
        'periods': len(returns),
        'mean_return': np.mean(returns),
        'volatility': np.std(returns, ddof=1),
        'sharpe_ratio': np.mean(returns) / np.std(returns, ddof=1) if np.std(returns) > 0 else np.inf,
        'max_drawdown': max_drawdown(returns),
        'negative_months': np.sum(returns < 0),
        'negative_pct': np.sum(returns < 0) / len(returns),
        'autocorr_lag1': np.corrcoef(returns[:-1], returns[1:])[0,1] if len(returns) > 1 else 0,
        'skewness': stats.skew(returns),
        'kurtosis': stats.kurtosis(returns),
        'jarque_bera_p': stats.jarque_bera(returns)[1] if len(returns) > 7 else 1.0
    }
    
    # Ponzi flags
    flags = {
        'implausibly_low_vol': metrics['volatility'] < 0.005,  # < 0.5% monthly
        'implausible_sharpe': metrics['sharpe_ratio'] > 5.0,
        'zero_drawdown': metrics['max_drawdown'] < 0.03,  # < 3% max DD
        'no_negative_returns': metrics['negative_months'] == 0,
        'high_autocorr': abs(metrics['autocorr_lag1']) > 0.9,
        'non_normal_returns': metrics['jarque_bera_p'] < 0.01,  # Too smooth
        'return_clustering': return_clustering_test(returns)
    }
    
    metrics['ponzi_score'] = sum(flags.values()) / len(flags)
    metrics['flags'] = flags
    
    return metrics

def max_drawdown(returns):
    """Calculate maximum peak-to-trough drawdown."""
    cumulative = np.cumprod(1 + returns)
    running_max = np.maximum.accumulate(cumulative)
    drawdown = (cumulative - running_max) / running_max
    return abs(np.min(drawdown))

def return_clustering_test(returns):
    """Test if returns cluster around a single value (manufactured)."""
    # Bin returns and check for abnormal concentration
    hist, bins = np.histogram(returns, bins=20)
    max_bin_pct = np.max(hist) / len(returns)
    return max_bin_pct > 0.4  # >40% in single bin = suspicious
```

### 2. Investor Flow Correlation

**The Cash Flow Paradox:** Ponzi schemes require new investor money to pay redemptions. The correlation is near-perfect.

| Indicator | Legitimate Pattern | Ponzi Pattern | Test |
|-----------|-------------------|---------------|------|
| **New subscriptions vs. redemptions** | Weak correlation (r < 0.3) | Strong correlation (r > 0.8) | Pearson correlation, 12-month rolling |
| **Net flow vs. performance** | Positive correlation (good perf → inflows) | Negative/zero correlation | Regression of flows on returns |
| **Redemption fulfillment rate** | 100% (liquid) or gated (illiquid) | 100% despite illiquid assets | Track actual vs. requested redemptions |
| **Cash drag** | 2-10% cash for liquidity | Near 0% (all cash deployed to pay redemptions) | Cash / AUM ratio over time |

**SQL Detection Query:**
```sql
WITH monthly_flows AS (
  SELECT 
    DATE_TRUNC('month', transaction_date) as month,
    SUM(CASE WHEN type = 'subscription' THEN amount ELSE 0 END) as subscriptions,
    SUM(CASE WHEN type = 'redemption' THEN amount ELSE 0 END) as redemptions,
    SUM(CASE WHEN type = 'subscription' THEN amount ELSE -amount END) as net_flow
  FROM fund_transactions
  WHERE transaction_date >= DATE_SUB(CURRENT_DATE, INTERVAL 36 MONTH)
  GROUP BY DATE_TRUNC('month', transaction_date)
)
SELECT
  CORR(subscriptions, redemptions) as sub_red_corr,
  CORR(net_flow, lag(net_flow) OVER (ORDER BY month)) as flow_autocorr,
  -- Rolling 12-month correlation
  AVG(CORR(subscriptions, redemptions) OVER (
    ORDER BY month ROWS BETWEEN 11 PRECEDING AND CURRENT ROW
  )) as rolling_12m_corr
FROM monthly_flows;
```

### 3. Auditor Independence & Quality

**Red Flags:**
- Auditor is a small local firm with no PCAOB registration for SEC filers
- Auditor has personal/family relationships with promoter
- Auditor owns interests in the fund or feeder vehicles
- Auditor has been sanctioned by PCAOB or state board
- Audit opinion issued significantly after deadline (hiding issues)
- Same auditor for promoter's other entities (lack of fresh eyes)

**Verification Checklist:**
```yaml
auditor_verification:
  pcaob_registered: true              # Check PCAOB database
  sec_filer_experience: true          # Has audited public companies?
  independence_confirmed: true        # No financial interests in fund
  sanctions_check: clean              # PCAOB, AICPA, state board
  tenure_years: '< 7'                 # Mandatory rotation consideration
  peer_review_rating: 'pass'          # AICPA peer review
  engagement_partner_rotation: true   # Partner rotated per rules
```

### 4. Feeder Fund Structure Mapping

**Typical Ponzi Structure:**
```
Master Fund (Offshore, opaque)
    ↑
Feeder Fund A (US, retail)    Feeder Fund B (Offshore, institutional)
    ↑                              ↑
Sub-Feeder 1                    Sub-Feeder 2
    ↑                              ↑
Investor A                    Investor B
```

**Detection Approach:**
1. Map all entities in structure
2. Identify ultimate beneficial owners at each layer
3. Trace cash flows: Investor → Sub-Feeder → Feeder → Master
4. Check for circular flows (Master → Feeder → Investor as "returns")
5. Verify each layer has legitimate economic purpose

**Graph Query (Neo4j/Cypher):**
```cypher
// Find circular flows in fund structure
MATCH path = (investor:Entity)-[:INVESTS_IN*1..5]->(master:Entity)
WHERE master.name CONTAINS 'master' OR master.jurisdiction IN ['BVI', 'CYM', 'PAN', 'BLZ']
  AND EXISTS((master)-[:PAYS_TO]->(investor))
RETURN path, 
       reduce(total = 0, r IN relationships(path) | total + r.amount) as total_flow
ORDER BY total_flow DESC
```

### 5. Asset Verification Discrepancies

| Test | Legitimate Result | Ponzi Indicator |
|------|------------------|-----------------|
| **Custodian confirmation** | Matches reported holdings | Custodian denies relationship / different balances |
| **Broker statement reconciliation** | Matches monthly reports | Statements don't exist / forged / mismatched |
| **Independent pricing** | Matches reported NAV | Significant pricing differences (>2%) |
| **Physical asset verification** | Assets exist and owned | No title, leased, or don't exist |
| **Bank account confirmation** | Balances match | Accounts don't exist / different balances |

### 6. Promoter Background & Behavior

**Behavioral Red Flags:**
- Refuses/delays providing documentation ("proprietary strategy")
- Aggressive marketing to unsophisticated investors
- Promises "guaranteed" or "risk-free" returns
- Uses affinity fraud (religious, ethnic, professional groups)
- Personal lifestyle disproportionate to declared income
- History of regulatory actions, complaints, or failed ventures
- Family members in key operational roles (no independent oversight)

## Investigation Workflow

### Phase 1: Desktop Review (Week 1-2)
```mermaid
graph TD
    A[Collect Public Filings] --> B[Form ADV / Form PF]
    A --> C[SEC/Court Dockets]
    A --> D[State Regulator Records]
    A --> E[Media/News Search]
    B --> F[Build Entity Map]
    C --> F
    D --> F
    E --> F
    F --> G[Risk Score]
    G --> H{Score > 60?}
    H -->|Yes| I[Phase 2: Deep Dive]
    H -->|No| J[Monitor Quarterly]
```

### Phase 2: Deep Dive (Week 3-6)
- [ ] Request and analyze audited financials (3+ years)
- [ ] Obtain custodian/broker confirmations directly
- [ ] Interview former employees/operations staff
- [ ] Analyze bank statements (subpoena if necessary)
- [ ] Engage forensic accountant for cash flow reconstruction
- [ ] Blockchain analysis if crypto exposure alleged
- [ ] Interview investors (sample across vintages)

### Phase 3: Enforcement Referral (If Warranted)
- [ ] Prepare referral package for SEC/State Regulator/DOJ
- [ ] Include: Entity map, cash flow analysis, investor list, loss calculation
- [ ] Preserve evidence chain of custody
- [ ] Coordinate asset freeze if assets at risk of dissipation

## Statistical Decision Framework

```python
def ponzi_probability(metrics: dict) -> dict:
    """
    Bayesian-inspired scoring combining multiple independent tests.
    Each test updates prior probability.
    """
    # Base rate: ~0.1% of investment vehicles are Ponzi (very rough)
    prior_log_odds = np.log(0.001 / 0.999)
    
    # Likelihood ratios for each flag (conservative estimates)
    likelihood_ratios = {
        'implausibly_low_vol': 50,      # 50x more likely in Ponzi
        'implausible_sharpe': 30,
        'zero_drawdown': 40,
        'no_negative_returns': 60,
        'high_autocorr': 25,
        'sub_red_correlation': 100,     # Near-perfect correlation is smoking gun
        'auditor_independence_issue': 10,
        'custodian_discrepancy': 200,   # Direct evidence of fabrication
        'promoter_regulatory_history': 15
    }
    
    log_odds = prior_log_odds
    triggered = []
    
    for flag, lr in likelihood_ratios.items():
        if metrics.get('flags', {}).get(flag, False):
            log_odds += np.log(lr)
            triggered.append(flag)
    
    probability = 1 / (1 + np.exp(-log_odds))
    
    return {
        'probability': probability,
        'log_odds': log_odds,
        'triggered_flags': triggered,
        'classification': 'HIGH' if probability > 0.5 else 'MEDIUM' if probability > 0.1 else 'LOW'
    }
```

## Regulatory Reporting Triggers

**File SAR/STR When:**
- [ ] 2+ statistical flags triggered with probability > 0.5
- [ ] Custodian/broker confirmation discrepancy confirmed
- [ ] Investor complaints + supporting evidence
- [ ] Promoter uncooperative with document requests
- [ ] Assets appear to be dissipating

**Refer to Law Enforcement When:**
- [ ] Probability > 0.8 with multiple independent confirmations
- [ ] Identifiable victims with quantifiable losses
- [ ] Promoter jurisdiction accessible for prosecution
- [ ] Asset freeze warranted to prevent dissipation

## Case Study: Randolph Hirsch (2019, $15.9M)

**Red Flags Present:**
- ✅ Consistent 8-10% annual returns for 8 years (0 negative quarters)
- ✅ Auditor: Small local firm, no PCAOB registration
- ✅ Feeder structure: 3 layers obscuring master fund in Belize
- ✅ Sub/Red correlation: 0.94 (new money paid redemptions)
- ✅ Custodian: Claimed major bank, bank denied relationship
- ✅ Promoter: Used CPA credentials for credibility; affinity marketing to retirees

**Detection Timeline:**
- Month 1: Desktop review flags return consistency
- Month 2: Auditor verification fails
- Month 3: Custodian confirmation discrepancy
- Month 4: Bank statement subpoena reveals no trading activity
- Month 5: Criminal referral; asset freeze obtained
- Month 6: Guilty plea; $12M recovered for investors

## References

- SEC Investor Alert: "Ponzi Schemes Using Virtual Currencies" (2023)
- FINRA Rule 2210 (Communications with the Public)
- Investment Advisers Act Section 206 (Anti-Fraud)
- Commodity Exchange Act Section 4o (Commodity Pool Fraud)
- ACFE: "Investment Fraud Schemes" (2022)
- DOJ Press Release: USAO Cases (Hirsch, Madoff, Stanford, Petters)
- NASAA: "Top Investor Threats" Annual Report
- Journal of Forensic Accounting: "Detecting Ponzi Schemes Through Return Analysis"

## Related Skills

- `aml-detection-rules` — SIEM rules for transaction monitoring
- `accounting-fraud-indicators` — Broader accounting fraud red flags
- `crypto-transaction-tracing` — Blockchain analysis for crypto Ponzis
- `sar-filing-guidelines` — Regulatory reporting procedures