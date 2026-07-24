
"""
Enterprise AI Risk Engine - Final Version
"""

import os
import pandas as pd

DATA_DIR = "data"
RESULT_DIR = "results"

BEHAVIOR_FILE = os.path.join(DATA_DIR, "behavior_scored_logs.csv")
ANOMALY_FILE = os.path.join(RESULT_DIR, "anomaly_predictions.csv")
OUTPUT_FILE = os.path.join(RESULT_DIR, "final_security_report.csv")

# Configurable weights
W_BEHAVIOR = 0.55
W_IF = 0.20
W_LOF = 0.125
W_OCSVM = 0.125

CRITICAL_RESOURCES = {
    "Finance Server",
    "Database",
    "IAM",
    "Sensitive Archive"
}

ATTACK_BOOST = {
    "Impossible Travel": 8,
    "Credential Stuffing": 8,
    "Device Spoofing": 6,
    "Brute Force": 5,
    "Lateral Movement": 12,
    "Insider Drift": 10,
    "Low-and-Slow Exfiltration": 15
}


def _flag(v):
    if pd.isna(v):
        return 0

    if isinstance(v, str):
        s = v.strip().lower()

        if s in ("attack", "anomaly", "true", "yes"):
            return 1
        if s in ("normal", "false", "no"):
            return 0

        try:
            v = float(s)
        except Exception:
            return 0

    try:
        v = float(v)
        if v in (-1, 1):
            return 1
        return 0
    except Exception:
        return 0


def severity(score):
    if score >= 85:
        return "Critical"
    if score >= 65:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def recommended_action(level):
    actions = {
        "Critical": "Immediately isolate endpoint and notify SOC.",
        "High": "Investigate user and endpoint within 15 minutes.",
        "Medium": "Review activity and monitor closely.",
        "Low": "Continue monitoring."
    }
    return actions[level]


def load_inputs():
    b = pd.read_csv(BEHAVIOR_FILE)
    a = pd.read_csv(ANOMALY_FILE)
    n = min(len(b), len(a))
    return b.iloc[:n].copy(), a.iloc[:n].copy()


def infer_columns(df):
    cols = {c.lower(): c for c in df.columns}
    return {
        "if": cols.get("isolationforest", cols.get("isolation_forest")),
        "lof": cols.get("lof"),
        "svm": cols.get("oneclasssvm", cols.get("one_class_svm"))
    }


def build_report():
    behavior, anomaly = load_inputs()
    mapping = infer_columns(anomaly)

    reports = []

    for i in range(len(behavior)):
        b = behavior.iloc[i]
        a = anomaly.iloc[i]

        bscore = float(b.get("behavior_score", 0))

        if_flag = _flag(a[mapping["if"]])
        lof_flag = _flag(a[mapping["lof"]])
        svm_flag = _flag(a[mapping["svm"]])

        votes = if_flag + lof_flag + svm_flag

        risk = (
            bscore * W_BEHAVIOR +
            if_flag * (100 * W_IF) +
            lof_flag * (100 * W_LOF) +
            svm_flag * (100 * W_OCSVM)
        )

        if votes == 3:
            risk += 10
        elif votes == 2:
            risk += 5

        resource = str(b.get("resource_accessed", ""))
        if resource in CRITICAL_RESOURCES:
            votes = if_flag + lof_flag + svm_flag

        if votes == 3:
            risk += max(5, bscore * 0.10)

        elif votes == 2:
            risk += max(3, bscore * 0.05)

        attack = str(b.get("attack_type", ""))
        risk += ATTACK_BOOST.get(attack, 0)

        risk = max(0, min(risk, 100))
        risk = round(risk, 2)

        confidence = int(60 + risk * 0.40)
        if votes == 3:
            confidence += 8
        elif votes == 2:
            confidence += 4
        confidence = min(confidence, 99)

        sev = severity(risk)

        reasons = []

        txt = str(b.get("behavior_reason", ""))
        if txt and txt != "Matches learned baseline":
            reasons.extend([x.strip() for x in txt.split(";") if x.strip()])

        if if_flag:
            reasons.append("Isolation Forest detected anomaly")
        if lof_flag:
            reasons.append("Local Outlier Factor detected anomaly")
        if svm_flag:
            reasons.append("One-Class SVM detected anomaly")

        if votes == 3:
            reasons.append("All three anomaly detectors agreed")
        elif votes == 2:
            reasons.append("Two anomaly detectors agreed")

        reports.append({
            "alert_id": f"ALT-{i+1:06d}",
            "entity_id": b.get("entity_id"),
            "timestamp": b.get("timestamp"),
            "attack_type": attack,
            "resource_accessed": resource,
            "behavior_score": bscore,
            "risk_score": risk,
            "confidence": confidence,
            "severity": sev,
            "model_agreement": votes,
            "if_flag": if_flag,
            "lof_flag": lof_flag,
            "svm_flag": svm_flag,
            "recommended_action": recommended_action(sev),
            "ai_explanation": " | ".join(reasons) if reasons else "No significant anomalies detected"
        })

    report = pd.DataFrame(reports)
    os.makedirs(RESULT_DIR, exist_ok=True)
    report.to_csv(OUTPUT_FILE, index=False)

    print("=" * 60)
    print("Enterprise AI Risk Engine")
    print("=" * 60)
    print("Saved:", OUTPUT_FILE)
    print("\nSeverity Distribution")
    print(report["severity"].value_counts())
    print("\nTop 10 Alerts")
    print(report.sort_values("risk_score", ascending=False)[[
        "alert_id",
        "entity_id",
        "risk_score",
        "severity",
        "confidence",
        "model_agreement",
        "attack_type"
    ]].head(10))


if __name__ == "__main__":
    build_report()
