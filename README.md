# Cyber Threat Intel Analytics

Minimal SOC-style intrusion triage dry run.

It reads network-intrusion events, validates the schema, scores suspicious behavior, optionally enriches rows with local threat-intel patterns, evaluates against labels when present, and writes an analyst-ready queue.

This is a practice project, not a production security product.

## Files

| File | Purpose |
| --- | --- |
| `detect.py` | Runnable SOC triage tool with self-tests. |
| `sample_iocs.csv` | Small local indicator/pattern enrichment file. |
| `soc_alert_queue.md` | Generated analyst report. |
| `DATASET.md` | Kaggle dataset source and constraints. |
| `appendix.md` | Methodology, model choices, tests, ethics, and limits. |

## Run

```powershell
python detect.py kaggle_raw/extracted/Train_data.csv --intel sample_iocs.csv --benchmark --output soc_alert_queue.md
```

Run self-tests:

```powershell
python detect.py --self-test
```

Use a smaller sample:

```powershell
python detect.py kaggle_raw/extracted/Train_data.csv --intel sample_iocs.csv --max-rows 5000
```

## What It Shows

- network event validation
- detection reason codes
- statistical anomaly scoring with robust z-scores
- indicator/pattern enrichment
- queue severity and analyst actions
- precision/recall/PR-AUC evaluation
- optional logistic vs LightGBM benchmark

## Ethical Scope

Use this for learning, detection QA, and analyst prioritization. Do not use it to attribute attacks to real people, block users automatically, retaliate, scan third-party networks, or make employment/legal/security decisions without human investigation and authorization.

