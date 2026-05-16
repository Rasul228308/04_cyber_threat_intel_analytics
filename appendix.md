# Appendix: Cyber Threat Intel Decisions

This project is a compact SOC analytics dry run. It is intentionally narrow: one Kaggle intrusion dataset, one local indicator file, one script, and one report.

## Scope Decision

The goal is to show defensive analytics thinking, not to build a real SOC platform.

This project demonstrates:

- schema validation for network-intrusion events
- rule/statistical detection reason codes
- local threat-intel pattern enrichment
- analyst queue design
- label evaluation
- optional logistic vs LightGBM benchmark
- explicit safety and ethical constraints

It does not demonstrate full SIEM integration, endpoint telemetry, packet inspection, malware analysis, or production incident response.

## Detection Methodology

The report combines two independent signal types:

1. Detection score: event behavior from network features.
2. Intel score: local indicator/pattern match from `sample_iocs.csv`.

The final score is a heuristic fusion. If no intel match exists, the detection score is preserved. If both detection and intel are high, an agreement bonus is added.

This is the same principle as real analyst work: a suspicious event plus independent threat-intel context is stronger than either signal alone.

## Methods Used

| Area | Method |
| --- | --- |
| Outlier detection | robust z-score using median/MAD |
| Signature logic | SYN failure pattern, reset pattern, failed login, root/su signal |
| Entity/pattern context | service/protocol/flag indicator matching |
| Imbalanced evaluation | precision, recall, F1, PR-AUC, top-20 capture |
| Benchmarking | logistic baseline vs LightGBM challenger |
| Governance | labels used for evaluation only, not scoring |

## LightGBM vs XGBoost

The optional `--benchmark` section compares a logistic baseline with LightGBM.

LightGBM is a good challenger here because the dataset is tabular, mixed categorical/numeric, sparse after one-hot encoding, and small enough for fast histogram-based training. XGBoost is also valid, but for this dry run LightGBM better shows fast specialist iteration without turning the project into a heavier tuning exercise.

## Ethical Considerations

Use this project for:

- defensive learning
- detection QA
- analyst prioritization practice
- threshold and metric education

Do not use this project for:

- attributing real attacks to people, companies, or countries
- automatic user blocking
- employee punishment
- law-enforcement escalation
- scanning third-party systems
- exploit development, evasion, or offensive security automation

Even if the model helps ranking, it is not ethically acceptable to automate punitive or legal actions from this score. Security alerts require evidence review, authorization, and proportional response.

## Inherent Limits

- Kaggle intrusion rows are not real enterprise telemetry.
- There are no IP addresses, users, hostnames, process trees, packet payloads, or asset criticality fields.
- Local indicator matching is not real threat-intel federation.
- The score is not calibrated probability.
- Benchmark metrics are not deployment approval.
- The project is a portfolio practice dry run, not an end product.

## Skills Reflected

| Skill Area | Where It Appears |
| --- | --- |
| Anomaly detection | robust z-score and high-volume patterns |
| Classification metrics | ROC-AUC, PR-AUC, F1, confusion matrix |
| Imbalanced learning | precision/recall and top-k capture |
| LightGBM | optional challenger benchmark |
| Logistic regression | transparent baseline benchmark |
| Feature engineering | protocol/service/flag and network-rate features |
| Threat intelligence | local IOC/pattern enrichment |
| Business translation | analyst actions and escalation categories |
| Model governance | ethical use and label leakage control |

## Next Extensions

1. Add IP/user/host context from a richer dataset.
2. Add entity timelines and connected components.
3. Add calibrated probabilities and confidence intervals.
4. Add analyst feedback labels.
5. Add ATT&CK-style technique mapping.
6. Add a small FastAPI endpoint only after the batch logic is stable.

