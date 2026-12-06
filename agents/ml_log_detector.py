"""
ml_log_detector.py
------------------
Machine Learning anomaly detection enhancement for Agent 1 (Log Monitoring).

Complements the deterministic rule-based regex engine in log_monitor_agent.py
without replacing it:
  1. Extracts structured numerical/behavioral features from SSH/auth and
     firewall log lines (event type, IP failure counts, port diversity,
     outbound byte magnitude, external destination indicator, privilege command).
  2. Evaluates a supervised RandomForestClassifier on a labeled benchmark
     dataset (stratified train/test split) to report real scikit-learn
     evaluation metrics (accuracy, precision, recall, F1, confusion matrix).
  3. Runs both the trained classifier and an unsupervised IsolationForest
     outlier detector on the user's uploaded logs to flag anomalous events
     with model confidence/anomaly scores.
"""

from __future__ import annotations

import math
import re
from collections import defaultdict
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

INTERNAL_PREFIXES = ("10.", "192.168.", "172.16.", "127.", "8.8.8.8")

_TS_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")
_FAILED_RE = re.compile(r"sshd\[\d+\]: Failed password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_ACCEPTED_PW_RE = re.compile(r"sshd\[\d+\]: Accepted password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_ACCEPTED_KEY_RE = re.compile(r"sshd\[\d+\]: Accepted publickey for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_SUDO_RE = re.compile(r"sudo\[\d+\]: (?P<user>\S+) : .*COMMAND=(?P<cmd>.+)$")
_FW_DENY_RE = re.compile(r"firewall: DENY TCP (?P<src>[\d.]+):\d+ -> (?P<dst>[\d.]+):(?P<port>\d+)")
_FW_ALLOW_RE = re.compile(
    r"firewall: ALLOW TCP (?P<src>[\d.]+):\d+ -> (?P<dst>[\d.]+):(?P<port>\d+)(?: bytes=(?P<bytes>\d+))?"
)

FEATURE_NAMES = [
    "is_failed_auth",
    "is_accepted_pw",
    "is_accepted_key",
    "is_sudo",
    "is_priv_cmd",
    "is_fw_deny",
    "is_fw_allow",
    "is_external_ip",
    "log_bytes",
    "dst_port_norm",
    "ip_fail_count",
    "ip_deny_ports",
]


def _is_external(ip: str) -> int:
    return 0 if ip.startswith(INTERNAL_PREFIXES) else 1


def extract_features(lines: list[str]) -> tuple[np.ndarray, list[dict[str, Any]]]:
    """Extract numeric feature vectors and metadata for each recognized log line."""
    ip_fails: dict[str, int] = defaultdict(int)
    ip_deny_ports: dict[str, set[str]] = defaultdict(set)
    flagged_pw_users: set[str] = set()

    # First pass: compute per-IP behavioral context across the log window
    for line in lines:
        if m := _FAILED_RE.search(line):
            ip_fails[m["ip"]] += 1
        elif m := _FW_DENY_RE.search(line):
            ip_deny_ports[m["src"]].add(m["port"])

    for line in lines:
        if m := _ACCEPTED_PW_RE.search(line):
            if ip_fails[m["ip"]] >= 3:
                flagged_pw_users.add(m["user"])

    vectors: list[list[float]] = []
    meta: list[dict[str, Any]] = []

    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line:
            continue
        ts_match = _TS_RE.match(line)
        ts = ts_match.group("ts") if ts_match else "N/A"

        vec = [0.0] * len(FEATURE_NAMES)
        record: dict[str, Any] = {
            "line_number": idx,
            "timestamp": ts,
            "raw_line": line,
            "source_ip": "unknown",
            "category": "other",
        }

        if m := _FAILED_RE.search(line):
            ip = m["ip"]
            vec[0] = 1.0
            vec[7] = float(_is_external(ip))
            vec[9] = 22.0 / 65535.0
            vec[10] = float(ip_fails[ip])
            record.update({"source_ip": ip, "category": "auth_failed"})
        elif m := _ACCEPTED_PW_RE.search(line):
            ip = m["ip"]
            vec[1] = 1.0
            vec[7] = float(_is_external(ip))
            vec[9] = 22.0 / 65535.0
            vec[10] = float(ip_fails[ip])
            record.update({"source_ip": ip, "category": "auth_password_success"})
        elif m := _ACCEPTED_KEY_RE.search(line):
            ip = m["ip"]
            vec[2] = 1.0
            vec[7] = float(_is_external(ip))
            vec[9] = 22.0 / 65535.0
            vec[10] = float(ip_fails[ip])
            record.update({"source_ip": ip, "category": "auth_key_success"})
        elif m := _SUDO_RE.search(line):
            cmd = m["cmd"]
            is_priv = 1.0 if any(k in cmd for k in ("/bin/bash", "useradd", "usermod", "passwd", "chmod")) else 0.0
            vec[3] = 1.0
            vec[4] = is_priv
            vec[10] = 5.0 if m["user"] in flagged_pw_users else 0.0
            record.update({"source_ip": "local-host", "category": "sudo_command"})
        elif m := _FW_DENY_RE.search(line):
            src = m["src"]
            port = int(m["port"])
            vec[5] = 1.0
            vec[7] = float(_is_external(src))
            vec[9] = min(port, 65535) / 65535.0
            vec[11] = float(len(ip_deny_ports[src]))
            record.update({"source_ip": src, "category": "firewall_deny"})
        elif m := _FW_ALLOW_RE.search(line):
            src, dst = m["src"], m["dst"]
            nbytes = int(m["bytes"]) if m["bytes"] else 0
            port = int(m["port"])
            vec[6] = 1.0
            vec[7] = float(_is_external(dst) or _is_external(src))
            vec[8] = math.log1p(nbytes)
            vec[9] = min(port, 65535) / 65535.0
            record.update({"source_ip": src, "category": "firewall_allow"})
        else:
            continue

        vectors.append(vec)
        meta.append(record)

    if not vectors:
        return np.empty((0, len(FEATURE_NAMES)), dtype=float), []
    return np.array(vectors, dtype=float), meta


def _build_benchmark_dataset() -> tuple[np.ndarray, np.ndarray]:
    """Build a deterministic labeled dataset of benign vs. anomalous log feature
    vectors for supervised classifier training and held-out evaluation."""
    rng = np.random.default_rng(42)
    X_rows: list[list[float]] = []
    y_rows: list[int] = []

    # Benign SSH key logins (internal IPs)
    for _ in range(45):
        X_rows.append([0, 0, 1, 0, 0, 0, 0, 0, 0, 22 / 65535, 0, 0])
        y_rows.append(0)

    # Benign occasional password login (0-1 prior failures)
    for _ in range(25):
        fails = int(rng.integers(0, 2))
        X_rows.append([0, 1, 0, 0, 0, 0, 0, 0, 0, 22 / 65535, float(fails), 0])
        y_rows.append(0)

    # Benign firewall ALLOW traffic (normal web/DNS byte counts)
    for _ in range(45):
        nbytes = int(rng.integers(400, 150_000))
        port = int(rng.choice([22, 80, 443, 53]))
        ext = int(rng.choice([0, 1]))
        X_rows.append([0, 0, 0, 0, 0, 0, 1, float(ext), math.log1p(nbytes), port / 65535, 0, 0])
        y_rows.append(0)

    # Benign isolated firewall DENY (1-2 distinct ports)
    for _ in range(25):
        ports = int(rng.integers(1, 3))
        port = int(rng.choice([22, 80, 443, 8080]))
        X_rows.append([0, 0, 0, 0, 0, 1, 0, 1, 0, port / 65535, 0, float(ports)])
        y_rows.append(0)

    # Benign routine sudo command (no prior brute force)
    for _ in range(20):
        X_rows.append([0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0])
        y_rows.append(0)

    # Anomalous: brute-force failed logins (3-15 failures from external IP)
    for _ in range(35):
        fails = int(rng.integers(3, 16))
        X_rows.append([1, 0, 0, 0, 0, 0, 0, 1, 0, 22 / 65535, float(fails), 0])
        y_rows.append(1)

    # Anomalous: brute-force-then-success
    for _ in range(20):
        fails = int(rng.integers(4, 15))
        X_rows.append([0, 1, 0, 0, 0, 0, 0, 1, 0, 22 / 65535, float(fails), 0])
        y_rows.append(1)

    # Anomalous: privilege escalation after compromise
    for _ in range(20):
        fails = int(rng.integers(3, 12))
        X_rows.append([0, 0, 0, 1, 1, 0, 0, 0, 0, 0, float(fails), 0])
        y_rows.append(1)

    # Anomalous: port scan (>=5 distinct denied ports)
    for _ in range(30):
        ports = int(rng.integers(5, 25))
        port = int(rng.integers(20, 9000))
        X_rows.append([0, 0, 0, 0, 0, 1, 0, 1, 0, port / 65535, 0, float(ports)])
        y_rows.append(1)

    # Anomalous: data exfiltration (50MB-900MB to external destination)
    for _ in range(25):
        nbytes = int(rng.integers(55_000_000, 900_000_000))
        X_rows.append([0, 0, 0, 0, 0, 0, 1, 1, math.log1p(nbytes), 443 / 65535, 0, 0])
        y_rows.append(1)

    return np.array(X_rows, dtype=float), np.array(y_rows, dtype=int)


def _train_and_evaluate_classifier() -> tuple[RandomForestClassifier, dict[str, Any]]:
    X, y = _build_benchmark_dataset()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.30, random_state=42, stratify=y
    )
    clf = RandomForestClassifier(n_estimators=60, max_depth=6, random_state=42)
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)
    cm = confusion_matrix(y_test, y_pred).tolist()

    importances = [
        {"feature": name, "importance": round(float(imp), 4)}
        for name, imp in sorted(
            zip(FEATURE_NAMES, clf.feature_importances_),
            key=lambda pair: pair[1],
            reverse=True,
        )[:6]
    ]

    metrics = {
        "model_name": "RandomForestClassifier (supervised) + IsolationForest (unsupervised outlier)",
        "dataset_note": (
            "Supervised metrics are evaluated on a deterministic 290-sample labeled security-log "
            "benchmark (70/30 stratified split). IsolationForest scores outliers directly on the "
            "uploaded log batch."
        ),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "confusion_matrix": cm,
        "top_features": importances,
    }
    return clf, metrics


_CACHED_MODEL: tuple[RandomForestClassifier, dict[str, Any]] | None = None


def get_classifier_and_metrics() -> tuple[RandomForestClassifier, dict[str, Any]]:
    global _CACHED_MODEL
    if _CACHED_MODEL is None:
        _CACHED_MODEL = _train_and_evaluate_classifier()
    return _CACHED_MODEL


def run_ml_analysis(lines: list[str]) -> dict[str, Any]:
    """Run ML anomaly detection over parsed log lines and return anomalies + evaluation."""
    clf, eval_metrics = get_classifier_and_metrics()
    X, meta = extract_features(lines)

    if len(X) == 0:
        return {
            "analyzed_lines": 0,
            "anomalous_lines_count": 0,
            "anomalies": [],
            "model_evaluation": eval_metrics,
        }

    probs = clf.predict_proba(X)[:, 1]
    preds = clf.predict(X)

    # Unsupervised IsolationForest on the uploaded log batch when enough lines exist
    if len(X) >= 5:
        iso = IsolationForest(contamination=0.25, random_state=42)
        iso_preds = iso.fit_predict(X)  # -1 = outlier, 1 = inlier
        iso_scores = -iso.decision_function(X)  # higher => more anomalous
    else:
        iso_preds = np.ones(len(X), dtype=int)
        iso_scores = np.zeros(len(X), dtype=float)

    anomalies: list[dict[str, Any]] = []
    for i, record in enumerate(meta):
        rf_prob = float(probs[i])
        is_rf_anom = bool(preds[i] == 1)
        is_iso_anom = bool(iso_preds[i] == -1)
        if is_rf_anom or is_iso_anom:
            if rf_prob >= 0.85:
                severity = "CRITICAL"
            elif rf_prob >= 0.55:
                severity = "HIGH"
            else:
                severity = "MEDIUM"
            anomalies.append({
                "line_number": record["line_number"],
                "timestamp": record["timestamp"],
                "source_ip": record["source_ip"],
                "category": record["category"],
                "severity": severity,
                "rf_anomaly_probability": round(rf_prob, 4),
                "isolation_forest_outlier": is_iso_anom,
                "isolation_score": round(float(iso_scores[i]), 4),
                "raw_line": record["raw_line"],
            })

    anomalies.sort(key=lambda a: (a["rf_anomaly_probability"], a["isolation_score"]), reverse=True)

    return {
        "analyzed_lines": len(X),
        "anomalous_lines_count": len(anomalies),
        "anomalies": anomalies,
        "model_evaluation": eval_metrics,
    }
