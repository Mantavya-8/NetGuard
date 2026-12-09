# NetGuard Risk Score

NetGuard Risk Score is a custom remediation-prioritization model, not an official industry standard. Version `netguard-risk-v1` starts with:

`35 × CVSS/10 + 25 × EPSS + 20 × normalized asset criticality + 15 × KEV + 5 × internet exposure`

Inputs are normalized to 0–1. Missing inputs remain explicitly unavailable; the score rescales available weights and reports the full breakdown. Thresholds are Critical `>=80`, High `>=60`, Medium `>=35`, and Low `<35`. A finding with no usable inputs remains `unknown` rather than silently becoming Low.

## Dashboard risk posture

The dashboard averages each finding’s latest available risk score from the last 30 calendar days (UTC). For the trend, it compares that average with the prior 30 days using the same calculation. Grades A, B, C, D, and F begin at scores 0, 20, 40, 60, and 80, respectively. A higher score indicates greater observed risk. The highest-risk assets chart uses each asset's maximum assessment score recorded in the last 30 days.
