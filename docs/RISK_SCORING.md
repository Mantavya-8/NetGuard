# NetGuard Risk Score

NetGuard Risk Score is a custom remediation-prioritization model, not an official industry standard. Version `netguard-risk-v1` starts with:

`35 × CVSS/10 + 25 × EPSS + 20 × normalized asset criticality + 15 × KEV + 5 × internet exposure`

Inputs are normalized to 0–1. Missing inputs remain explicitly unavailable; the score rescales available weights and reports the full breakdown. Thresholds are Critical `>=80`, High `>=60`, Medium `>=35`, and Low `<35`. A finding with no usable inputs remains `unknown` rather than silently becoming Low.
