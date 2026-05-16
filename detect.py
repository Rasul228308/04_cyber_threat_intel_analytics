#!/usr/bin/env python3
"""Minimal cyber threat-intel triage.

The script is intentionally compact: one file, clear report, no hidden service.
Labels are used for evaluation only, not for scoring.
"""

from __future__ import annotations

import argparse
import csv
import math
import statistics
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path


REQUIRED_COLUMNS = {
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "count",
    "srv_count",
    "serror_rate",
    "rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
    "class",
}


@dataclass
class ScoredEvent:
    row: dict[str, str]
    event_id: str
    detection_score: int
    intel_score: int
    final_score: int
    action: str
    reasons: list[str]


@dataclass
class Metrics:
    n: int
    positives: int
    flagged: int
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    roc_auc: float | None
    pr_auc: float | None
    top_20_capture: float


def read_rows(path: Path, max_rows: int | None) -> tuple[list[dict[str, str]], list[str]]:
    errors: list[str] = []
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            return [], ["CSV has no header row."]
        missing = REQUIRED_COLUMNS - set(reader.fieldnames)
        if missing:
            errors.append(f"Missing columns: {', '.join(sorted(missing))}.")
        rows = []
        for index, row in enumerate(reader):
            if max_rows is not None and index >= max_rows:
                break
            rows.append(dict(row))

    if not rows:
        errors.append("No rows loaded.")

    for row_number, row in enumerate(rows, start=2):
        for column in REQUIRED_COLUMNS - {"protocol_type", "service", "flag", "class"}:
            if parse_float(row.get(column, "")) is None:
                errors.append(f"Row {row_number}: {column} must be numeric.")
                break
        if row.get("class", "").strip() not in {"normal", "anomaly"}:
            errors.append(f"Row {row_number}: class must be normal or anomaly.")
    return rows, errors


def read_intel(path: Path | None) -> tuple[list[dict[str, str]], list[str]]:
    if path is None:
        return [], []
    required = {"protocol_type", "service", "flag", "severity", "source_reliability", "risk_note"}
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            return [], ["Intel CSV has no header row."]
        missing = required - set(reader.fieldnames)
        if missing:
            return [], [f"Intel CSV missing columns: {', '.join(sorted(missing))}."]
        return [dict(row) for row in reader], []


def parse_float(value: str) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def safe_div(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def median_mad(values: list[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 1.0
    median = statistics.median(values)
    deviations = [abs(value - median) for value in values]
    mad = statistics.median(deviations)
    if mad == 0:
        mad = statistics.pstdev(values) if len(values) > 1 else 1.0
    return median, mad or 1.0


def robust_z(value: float, median: float, mad: float) -> float:
    return (value - median) / (1.4826 * mad)


def score_events(rows: list[dict[str, str]], intel_rows: list[dict[str, str]], threshold: int) -> list[ScoredEvent]:
    stats = {}
    for column in ["duration", "src_bytes", "dst_bytes", "count", "srv_count"]:
        values = [parse_float(row[column]) or 0.0 for row in rows]
        stats[column] = median_mad(values)

    scored = []
    for index, row in enumerate(rows, start=1):
        detection_score, detection_reasons = score_detection(row, stats)
        intel_score, intel_reasons = score_intel(row, intel_rows)
        final_score = combine_scores(detection_score, intel_score)
        scored.append(
            ScoredEvent(
                row=row,
                event_id=f"EVT{index:06d}",
                detection_score=detection_score,
                intel_score=intel_score,
                final_score=final_score,
                action=action_for_score(final_score, threshold),
                reasons=detection_reasons + intel_reasons,
            )
        )
    return scored


def score_detection(row: dict[str, str], stats: dict[str, tuple[float, float]]) -> tuple[int, list[str]]:
    points = 0
    reasons: list[str] = []

    def add(value: int, reason: str) -> None:
        nonlocal points
        points += value
        reasons.append(reason)

    protocol = row["protocol_type"].strip()
    service = row["service"].strip()
    flag = row["flag"].strip()
    src_bytes = parse_float(row["src_bytes"]) or 0.0
    dst_bytes = parse_float(row["dst_bytes"]) or 0.0
    count = parse_float(row["count"]) or 0.0
    srv_count = parse_float(row["srv_count"]) or 0.0
    serror = parse_float(row["serror_rate"]) or 0.0
    rerror = parse_float(row["rerror_rate"]) or 0.0
    dst_serror = parse_float(row["dst_host_serror_rate"]) or 0.0
    dst_rerror = parse_float(row["dst_host_rerror_rate"]) or 0.0
    same_srv = parse_float(row["same_srv_rate"]) or 0.0
    diff_srv = parse_float(row["diff_srv_rate"]) or 0.0
    same_src_port = parse_float(row["dst_host_same_src_port_rate"]) or 0.0

    src_z = robust_z(src_bytes, *stats["src_bytes"])
    dst_z = robust_z(dst_bytes, *stats["dst_bytes"])
    count_z = robust_z(count, *stats["count"])

    if protocol == "tcp" and flag == "S0" and (serror >= 0.8 or dst_serror >= 0.8):
        add(30, "SYN_FAILURE_PATTERN")
    if count >= 100 and same_srv <= 0.15 and diff_srv >= 0.05:
        add(22, "SERVICE_SWEEP_PATTERN")
    if count_z >= 4:
        add(14, f"COUNT_ROBUST_Z_GE_4 ({display_z(count_z)})")
    if src_z >= 5 and dst_bytes == 0:
        add(18, f"ONE_WAY_SRC_BYTES_OUTLIER ({display_z(src_z)})")
    if dst_z >= 5 and src_bytes <= 250:
        add(16, f"SERVER_RESPONSE_BYTES_OUTLIER ({display_z(dst_z)})")
    if rerror >= 0.8 or dst_rerror >= 0.8:
        add(14, "RESET_ERROR_PATTERN")
    if same_src_port >= 0.75 and service in {"private", "other", "eco_i"}:
        add(14, "SAME_SOURCE_PORT_CONCENTRATION")
    if (parse_float(row["wrong_fragment"]) or 0.0) > 0 or (parse_float(row["urgent"]) or 0.0) > 0:
        add(18, "MALFORMED_OR_URGENT_PACKET")
    if (parse_float(row["num_failed_logins"]) or 0.0) > 0:
        add(20, "FAILED_LOGIN_SIGNAL")
    if (parse_float(row["root_shell"]) or 0.0) > 0 or (parse_float(row["su_attempted"]) or 0.0) > 0:
        add(30, "ROOT_OR_SU_SIGNAL")
    if (parse_float(row["num_compromised"]) or 0.0) > 0 or (parse_float(row["hot"]) or 0.0) > 2:
        add(18, "HOST_COMPROMISE_FEATURES")
    if protocol == "icmp" and count >= 50:
        add(12, "ICMP_VOLUME_PATTERN")
    if service in {"private", "ftp_data"} and srv_count >= 50:
        add(10, "SERVICE_VOLUME_PATTERN")

    return min(points, 99), reasons or ["LOW_SIGNAL_BASELINE"]


def display_z(value: float) -> str:
    return ">=99" if value >= 99 else f"{value:.1f}"


def score_intel(row: dict[str, str], intel_rows: list[dict[str, str]]) -> tuple[int, list[str]]:
    if not intel_rows:
        return 0, []
    for intel in intel_rows:
        if pattern_matches(row, intel):
            severity = intel["severity"].strip().upper()
            reliability = intel["source_reliability"].strip().upper()
            base = {"HIGH": 40, "MEDIUM": 24, "LOW": 10}.get(severity, 0)
            if reliability == "A":
                base = round(base * 1.15)
            elif reliability == "C":
                base = round(base * 0.80)
            return min(base, 99), [f"INTEL_{severity}_PATTERN", f"INTEL_RELIABILITY_{reliability}"]
    return 0, []


def pattern_matches(row: dict[str, str], intel: dict[str, str]) -> bool:
    for column in ["protocol_type", "service", "flag"]:
        expected = intel.get(column, "").strip()
        if expected and expected != "*" and row.get(column, "").strip() != expected:
            return False
    return True


def combine_scores(detection_score: int, intel_score: int) -> int:
    if intel_score <= 0:
        return detection_score
    agreement_bonus = 8 if detection_score >= 50 and intel_score >= 25 else 0
    return min(99, round(0.78 * detection_score + 0.22 * intel_score + agreement_bonus))


def action_for_score(score: int, threshold: int) -> str:
    if score >= 85:
        return "INCIDENT_REVIEW"
    if score >= max(70, threshold):
        return "HUNT_INVESTIGATION"
    if score >= threshold:
        return "SOC_TRIAGE"
    if score >= max(35, threshold - 15):
        return "WATCHLIST_SAMPLE"
    return "NO_ALERT"


def label(row: dict[str, str]) -> int:
    return 0 if row["class"].strip() == "normal" else 1


def evaluate(scored: list[ScoredEvent], threshold: int) -> Metrics:
    labels = [label(item.row) for item in scored]
    scores = [item.final_score / 100 for item in scored]
    preds = [1 if item.final_score >= threshold else 0 for item in scored]
    tp = sum(1 for y, yhat in zip(labels, preds) if y == 1 and yhat == 1)
    fp = sum(1 for y, yhat in zip(labels, preds) if y == 0 and yhat == 1)
    tn = sum(1 for y, yhat in zip(labels, preds) if y == 0 and yhat == 0)
    fn = sum(1 for y, yhat in zip(labels, preds) if y == 1 and yhat == 0)
    top_20 = sorted(scored, key=lambda item: item.final_score, reverse=True)[:20]
    return Metrics(
        n=len(labels),
        positives=sum(labels),
        flagged=sum(preds),
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=safe_div(tp, tp + fp),
        recall=safe_div(tp, tp + fn),
        f1=safe_div(2 * safe_div(tp, tp + fp) * safe_div(tp, tp + fn), safe_div(tp, tp + fp) + safe_div(tp, tp + fn)),
        roc_auc=roc_auc(labels, scores),
        pr_auc=average_precision(labels, scores),
        top_20_capture=safe_div(sum(label(item.row) for item in top_20), sum(labels)),
    )


def roc_auc(labels: list[int], scores: list[float]) -> float | None:
    positives = sum(labels)
    negatives = len(labels) - positives
    if positives == 0 or negatives == 0:
        return None
    pairs = sorted(zip(scores, labels), key=lambda item: item[0])
    ranks = [0.0] * len(pairs)
    i = 0
    while i < len(pairs):
        j = i
        while j + 1 < len(pairs) and pairs[j + 1][0] == pairs[i][0]:
            j += 1
        rank = (i + 1 + j + 1) / 2
        for k in range(i, j + 1):
            ranks[k] = rank
        i = j + 1
    positive_rank_sum = sum(rank for rank, (_, y) in zip(ranks, pairs) if y == 1)
    return (positive_rank_sum - positives * (positives + 1) / 2) / (positives * negatives)


def average_precision(labels: list[int], scores: list[float]) -> float | None:
    positives = sum(labels)
    if positives == 0:
        return None
    tp = 0
    fp = 0
    prev_recall = 0.0
    area = 0.0
    for _, y in sorted(zip(scores, labels), key=lambda item: item[0], reverse=True):
        if y == 1:
            tp += 1
            recall = tp / positives
            precision = tp / (tp + fp)
            area += precision * (recall - prev_recall)
            prev_recall = recall
        else:
            fp += 1
    return area


def fmt(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def build_benchmark(rows: list[dict[str, str]]) -> list[str]:
    try:
        import pandas as pd
        from lightgbm import LGBMClassifier
        from sklearn.linear_model import LogisticRegression
        from sklearn.metrics import average_precision_score, roc_auc_score
        from sklearn.pipeline import make_pipeline
        from sklearn.preprocessing import StandardScaler
    except ImportError as exc:
        return [f"- Benchmark skipped: missing optional dependency `{exc.name}`."]

    split = max(1, int(len(rows) * 0.7))
    train = pd.DataFrame(rows[:split])
    test = pd.DataFrame(rows[split:])
    y_train = (train["class"] != "normal").astype(int)
    y_test = (test["class"] != "normal").astype(int)
    features = [column for column in train.columns if column != "class"]
    all_x = pd.concat([train[features], test[features]], axis=0)
    for column in features:
        numeric = pd.to_numeric(all_x[column], errors="coerce")
        if numeric.notna().mean() >= 0.95:
            all_x[column] = numeric.fillna(numeric.median())
        else:
            all_x[column] = all_x[column].fillna("missing").astype(str)
    all_x = pd.get_dummies(all_x)
    x_train = all_x.iloc[: len(train)]
    x_test = all_x.iloc[len(train) :]
    models = [
        ("Logistic baseline", make_pipeline(StandardScaler(with_mean=False), LogisticRegression(max_iter=1000, class_weight="balanced", solver="liblinear"))),
        ("LightGBM challenger", LGBMClassifier(n_estimators=140, learning_rate=0.04, num_leaves=24, min_child_samples=80, class_weight="balanced", random_state=42, verbose=-1)),
    ]
    lines = ["| Model | ROC-AUC | PR-AUC | Read |", "| --- | ---: | ---: | --- |"]
    for name, model in models:
        model.fit(x_train, y_train)
        prob = model.predict_proba(x_test)[:, 1]
        note = "transparent baseline" if name.startswith("Logistic") else "fast tabular GBDT challenger"
        lines.append(f"| {name} | {roc_auc_score(y_test, prob):.3f} | {average_precision_score(y_test, prob):.3f} | {note} |")
    lines.append("")
    lines.append("- Benchmark is a dry-run comparison, not deployment approval.")
    return lines


def build_report(
    rows: list[dict[str, str]],
    errors: list[str],
    intel_rows: list[dict[str, str]],
    threshold: int,
    top_alerts: int,
    benchmark: bool,
) -> str:
    lines: list[str] = ["# SOC Alert Queue", ""]
    if errors:
        lines.extend(["## Input Validation", ""])
        lines.extend(f"- BREACH: {error}" for error in errors)
        return "\n".join(lines) + "\n"

    scored = score_events(rows, intel_rows, threshold)
    metrics = evaluate(scored, threshold)
    alerts = sorted([item for item in scored if item.final_score >= threshold], key=lambda item: item.final_score, reverse=True)
    top_reasons = Counter(reason.split(" ")[0] for item in alerts for reason in item.reasons)
    action_counts = Counter(item.action for item in alerts)

    lines.extend(
        [
            "## Executive Summary",
            "",
            f"- Rows loaded: {len(rows):,}",
            f"- Alert threshold: {threshold}",
            f"- Alerts generated: {len(alerts):,}",
            f"- Intel patterns loaded: {len(intel_rows)}",
            f"- Incident-review alerts: {action_counts.get('INCIDENT_REVIEW', 0):,}",
            "- Scope: practice dry run for portfolio learning, not a production SOC or SIEM.",
            "",
            "## Input Validation",
            "",
            "- PASS: required network-intrusion columns are present.",
            "- PASS: numeric features parse successfully.",
            "- PASS: labels are retained only for evaluation, not for scoring.",
            "",
            "## Ethical And Safety Use",
            "",
            "- Use for defensive learning, detection QA, and analyst prioritization only.",
            "- Do not use for attribution against real people or organizations.",
            "- Do not use to block users, punish employees, or trigger legal action without human investigation.",
            "- Do not adapt this into scanning, exploitation, evasion, or offensive tooling.",
            "",
            "## Label Evaluation",
            "",
            "| Metric | Value |",
            "| --- | ---: |",
            f"| Rows | {metrics.n:,} |",
            f"| Anomaly labels | {metrics.positives:,} |",
            f"| Flagged | {metrics.flagged:,} |",
            f"| Precision | {fmt(metrics.precision)} |",
            f"| Recall | {fmt(metrics.recall)} |",
            f"| F1 | {fmt(metrics.f1)} |",
            f"| ROC-AUC | {fmt(metrics.roc_auc)} |",
            f"| PR-AUC | {fmt(metrics.pr_auc)} |",
            f"| Top-20 capture | {fmt(metrics.top_20_capture)} |",
            f"| TP / FP / TN / FN | {metrics.tp} / {metrics.fp} / {metrics.tn} / {metrics.fn} |",
            "",
            "## Top Reason Codes",
            "",
        ]
    )
    lines.extend(f"- `{reason}`: {count}" for reason, count in top_reasons.most_common(10))

    if benchmark:
        lines.extend(["", "## Challenger Benchmark", ""])
        lines.extend(build_benchmark(rows))

    lines.extend(["", "## Ranked Alert Queue", ""])
    shown = alerts[:top_alerts]
    if len(alerts) > len(shown):
        lines.extend([f"_Showing top {len(shown)} of {len(alerts)} alerts._", ""])
    lines.extend(
        [
            "| Rank | Event | Protocol | Service | Flag | Detect | Intel | Final | Action | Label | Reason Codes |",
            "| ---: | --- | --- | --- | --- | ---: | ---: | ---: | --- | --- | --- |",
        ]
    )
    for rank, item in enumerate(shown, start=1):
        row = item.row
        reasons = "; ".join(item.reasons)
        lines.append(
            f"| {rank} | `{item.event_id}` | {row['protocol_type']} | {row['service']} | {row['flag']} | "
            f"{item.detection_score} | {item.intel_score} | {item.final_score} | {item.action} | {row['class']} | {reasons} |"
        )

    lines.extend(
        [
            "",
            "## Analyst Actions",
            "",
            "- `INCIDENT_REVIEW`: validate raw logs, affected asset, time window, and containment criteria.",
            "- `HUNT_INVESTIGATION`: pivot on service/protocol/flag pattern and search related entities.",
            "- `SOC_TRIAGE`: enrich with real IPs, users, hostnames, EDR telemetry, and ticket history.",
            "- `WATCHLIST_SAMPLE`: use for QA sampling and threshold tuning.",
            "- Any containment or blocking action requires authorized human review.",
            "",
            "## Inherent Limits",
            "",
            "- This is a narrow practice dry run using a labeled Kaggle intrusion dataset.",
            "- The dataset does not contain real IPs, users, hostnames, process trees, packet payloads, or business context.",
            "- Scores are priorities, not probabilities.",
            "- Indicator enrichment is local pattern matching, not real threat-intel federation.",
            "- Good evaluation metrics here do not imply production SOC readiness.",
            "",
        ]
    )
    return "\n".join(lines)


def run(args: argparse.Namespace) -> int:
    rows, row_errors = read_rows(args.input, args.max_rows)
    intel_rows, intel_errors = read_intel(args.intel)
    report = build_report(rows, row_errors + intel_errors, intel_rows, args.threshold, args.top_alerts, args.benchmark)
    args.output.write_text(report, encoding="utf-8")
    print(f"Wrote {args.output}")
    if row_errors or intel_errors:
        print(f"Validation errors: {len(row_errors) + len(intel_errors)}")
        return 2
    scored = score_events(rows, intel_rows, args.threshold)
    alerts = [item for item in scored if item.final_score >= args.threshold]
    incidents = [item for item in alerts if item.action == "INCIDENT_REVIEW"]
    print(f"Alerts: {len(alerts)}")
    print(f"Incident-review alerts: {len(incidents)}")
    return 1 if args.fail_on_incident and incidents else 0


def self_test() -> int:
    labels = [0, 0, 1, 1]
    scores = [0.05, 0.2, 0.8, 0.95]
    assert roc_auc(labels, scores) == 1.0
    assert round(average_precision(labels, scores) or 0, 6) == 1.0
    assert combine_scores(80, 0) == 80
    assert combine_scores(80, 50) > 80
    row = {
        "duration": "0",
        "protocol_type": "tcp",
        "service": "private",
        "flag": "S0",
        "src_bytes": "0",
        "dst_bytes": "0",
        "wrong_fragment": "0",
        "urgent": "0",
        "hot": "0",
        "num_failed_logins": "0",
        "logged_in": "0",
        "num_compromised": "0",
        "root_shell": "0",
        "su_attempted": "0",
        "count": "120",
        "srv_count": "6",
        "serror_rate": "1",
        "rerror_rate": "0",
        "same_srv_rate": "0.05",
        "diff_srv_rate": "0.07",
        "dst_host_count": "255",
        "dst_host_srv_count": "26",
        "dst_host_same_srv_rate": "0.1",
        "dst_host_diff_srv_rate": "0.05",
        "dst_host_same_src_port_rate": "0",
        "dst_host_serror_rate": "1",
        "dst_host_srv_serror_rate": "1",
        "dst_host_rerror_rate": "0",
        "dst_host_srv_rerror_rate": "0",
        "class": "anomaly",
    }
    scored = score_events([row], [{"protocol_type": "tcp", "service": "private", "flag": "S0", "severity": "HIGH", "source_reliability": "A", "risk_note": "scan"}], 50)
    assert scored[0].final_score >= 50
    assert "SYN_FAILURE_PATTERN" in scored[0].reasons
    print("Self-tests passed.")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate a minimal SOC alert queue.")
    parser.add_argument("input", nargs="?", type=Path, default=Path("kaggle_raw/extracted/Train_data.csv"))
    parser.add_argument("--intel", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=Path("soc_alert_queue.md"))
    parser.add_argument("--threshold", type=int, default=50)
    parser.add_argument("--top-alerts", type=int, default=40)
    parser.add_argument("--max-rows", type=int, default=None)
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--fail-on-incident", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.self_test:
        return self_test()
    if not 0 <= args.threshold <= 100:
        print("--threshold must be between 0 and 100", file=sys.stderr)
        return 2
    if args.top_alerts <= 0:
        print("--top-alerts must be positive", file=sys.stderr)
        return 2
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())

