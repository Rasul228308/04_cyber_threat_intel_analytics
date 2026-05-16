# SOC Alert Queue

## Executive Summary

- Rows loaded: 25,192
- Alert threshold: 50
- Alerts generated: 6,992
- Intel patterns loaded: 5
- Incident-review alerts: 0
- Scope: practice dry run for portfolio learning, not a production SOC or SIEM.

## Input Validation

- PASS: required network-intrusion columns are present.
- PASS: numeric features parse successfully.
- PASS: labels are retained only for evaluation, not for scoring.

## Ethical And Safety Use

- Use for defensive learning, detection QA, and analyst prioritization only.
- Do not use for attribution against real people or organizations.
- Do not use to block users, punish employees, or trigger legal action without human investigation.
- Do not adapt this into scanning, exploitation, evasion, or offensive tooling.

## Label Evaluation

| Metric | Value |
| --- | ---: |
| Rows | 25,192 |
| Anomaly labels | 11,743 |
| Flagged | 6,992 |
| Precision | 0.999 |
| Recall | 0.595 |
| F1 | 0.746 |
| ROC-AUC | 0.963 |
| PR-AUC | 0.969 |
| Top-20 capture | 0.002 |
| TP / FP / TN / FN | 6984 / 8 / 13441 / 4759 |

## Top Reason Codes

- `SERVICE_SWEEP_PATTERN`: 6981
- `COUNT_ROBUST_Z_GE_4`: 6981
- `SYN_FAILURE_PATTERN`: 5343
- `INTEL_HIGH_PATTERN`: 2064
- `INTEL_RELIABILITY_A`: 2064
- `RESET_ERROR_PATTERN`: 1644
- `SAME_SOURCE_PORT_CONCENTRATION`: 37
- `ROOT_OR_SU_SIGNAL`: 8
- `HOST_COMPROMISE_FEATURES`: 8
- `MALFORMED_OR_URGENT_PACKET`: 5

## Challenger Benchmark

| Model | ROC-AUC | PR-AUC | Read |
| --- | ---: | ---: | --- |
| Logistic baseline | 0.995 | 0.992 | transparent baseline |
| LightGBM challenger | 1.000 | 1.000 | fast tabular GBDT challenger |

- Benchmark is a dry-run comparison, not deployment approval.

## Ranked Alert Queue

_Showing top 40 of 6992 alerts._

| Rank | Event | Protocol | Service | Flag | Detect | Intel | Final | Action | Label | Reason Codes |
| ---: | --- | --- | --- | --- | ---: | ---: | ---: | --- | --- | --- |
| 1 | `EVT000003` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (5.7); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 2 | `EVT000007` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (7.9); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 3 | `EVT000008` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (5.3); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 4 | `EVT000010` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (6.2); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 5 | `EVT000012` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (9.6); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 6 | `EVT000022` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (13.8); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 7 | `EVT000027` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (13.7); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 8 | `EVT000072` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (6.8); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 9 | `EVT000075` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (6.4); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 10 | `EVT000086` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (10.3); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 11 | `EVT000100` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (6.0); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 12 | `EVT000131` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (9.1); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 13 | `EVT000135` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (5.7); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 14 | `EVT000140` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (4.9); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 15 | `EVT000188` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (4.5); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 16 | `EVT000193` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (10.8); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 17 | `EVT000247` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (7.7); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 18 | `EVT000249` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (14.9); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 19 | `EVT000278` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (12.6); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 20 | `EVT000292` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (6.7); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 21 | `EVT000320` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (12.5); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 22 | `EVT000323` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (8.1); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 23 | `EVT000335` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (12.8); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 24 | `EVT000342` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (12.3); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 25 | `EVT000347` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (10.1); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 26 | `EVT000370` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (13.5); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 27 | `EVT000380` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (8.0); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 28 | `EVT000385` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (6.7); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 29 | `EVT000394` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (12.8); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 30 | `EVT000395` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (11.6); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 31 | `EVT000396` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (6.1); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 32 | `EVT000409` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (12.6); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 33 | `EVT000419` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (9.8); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 34 | `EVT000420` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (14.3); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 35 | `EVT000423` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (12.8); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 36 | `EVT000449` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (6.1); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 37 | `EVT000460` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (12.3); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 38 | `EVT000471` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (9.5); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 39 | `EVT000491` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (6.6); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |
| 40 | `EVT000503` | tcp | private | S0 | 66 | 46 | 70 | HUNT_INVESTIGATION | anomaly | SYN_FAILURE_PATTERN; SERVICE_SWEEP_PATTERN; COUNT_ROBUST_Z_GE_4 (9.4); INTEL_HIGH_PATTERN; INTEL_RELIABILITY_A |

## Analyst Actions

- `INCIDENT_REVIEW`: validate raw logs, affected asset, time window, and containment criteria.
- `HUNT_INVESTIGATION`: pivot on service/protocol/flag pattern and search related entities.
- `SOC_TRIAGE`: enrich with real IPs, users, hostnames, EDR telemetry, and ticket history.
- `WATCHLIST_SAMPLE`: use for QA sampling and threshold tuning.
- Any containment or blocking action requires authorized human review.

## Inherent Limits

- This is a narrow practice dry run using a labeled Kaggle intrusion dataset.
- The dataset does not contain real IPs, users, hostnames, process trees, packet payloads, or business context.
- Scores are priorities, not probabilities.
- Indicator enrichment is local pattern matching, not real threat-intel federation.
- Good evaluation metrics here do not imply production SOC readiness.
