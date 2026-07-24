
"""
Combines:
- Behavior score
- Isolation Forest prediction
- Local Outlier Factor prediction
- One-Class SVM prediction

Produces:
- Final Risk Score
- Confidence
- Severity
- AI Explanation

Expected inputs:
data/behavior_scored_logs.csv
results/anomaly_predictions.csv
"""

import os
import pandas as pd

DATA_DIR = "data"
RESULT_DIR = "results"

BEHAVIOR_FILE = os.path.join(DATA_DIR, "behavior_scored_logs.csv")
ANOMALY_FILE = os.path.join(RESULT_DIR, "anomaly_predictions.csv")
OUTPUT_FILE = os.path.join(RESULT_DIR, "final_security_report.csv")

W_BEHAVIOR = 0.55
W_IF = 0.20
W_LOF = 0.125
W_OCSVM = 0.125


def _flag(v):
    """
    Convert different prediction formats into:
    1 = anomaly
    0 = normal

    Supports:
    -1 / 1
    0 / 1
    Attack / Normal
    Anomaly / Normal
    """

    if pd.isna(v):
        return 0

    if isinstance(v, str):
        s = v.strip().lower()

        if s in ["attack", "anomaly", "true", "yes"]:
            return 1

        if s in ["normal", "false", "no"]:
            return 0

        try:
            v = float(s)
        except:
            return 0

    try:
        v = float(v)

        # sklearn format
        if v == -1:
            return 1
        if v == 1:
            return 1
        if v == 0:
            return 0

    except:
        pass

    return 0


def severity(score):
    if score >= 80:
        return "Critical"
    elif score >= 60:
        return "High"
    elif score >= 35:
        return "Medium"
    else:
        return "Low"


def load_inputs():
    if not os.path.exists(BEHAVIOR_FILE):
        raise FileNotFoundError(BEHAVIOR_FILE)
    if not os.path.exists(ANOMALY_FILE):
        raise FileNotFoundError(ANOMALY_FILE)

    b = pd.read_csv(BEHAVIOR_FILE)
    a = pd.read_csv(ANOMALY_FILE)

    # Align row count
    n = min(len(b), len(a))
    return b.iloc[:n].copy(), a.iloc[:n].copy()


def infer_columns(a):
    cols = {c.lower(): c for c in a.columns}
    mapping = {}

    for key in ["isolation_forest", "isolationforest", "if_prediction", "if_pred"]:
        if key in cols:
            mapping["if"] = cols[key]
            break

    for key in ["lof", "lof_prediction", "local_outlier_factor"]:
        if key in cols:
            mapping["lof"] = cols[key]
            break

    for key in ["oneclasssvm", "one_class_svm", "ocsvm", "svm_prediction"]:
        if key in cols:
            mapping["svm"] = cols[key]
            break

    # fallback: use first 3 non-label cols
    if len(mapping) < 3:
        candidates = [c for c in a.columns if c.lower() not in ("label","attack_type")]
        while len(candidates) < 3:
            candidates.append(candidates[-1])
        mapping.setdefault("if", candidates[0])
        mapping.setdefault("lof", candidates[1])
        mapping.setdefault("svm", candidates[2])

    return mapping


def build_report():
    behavior, anomaly = load_inputs()
    m = infer_columns(anomaly)

    reports = []

    for i in range(len(behavior)):
        b = behavior.iloc[i]
        a = anomaly.iloc[i]

        bscore = float(b.get("behavior_score", 0))
        if_flag = _flag(a[m["if"]])
        lof_flag = _flag(a[m["lof"]])
        svm_flag = _flag(a[m["svm"]])

        risk = (
            bscore * W_BEHAVIOR +
            if_flag * 100 * W_IF +
            lof_flag * 100 * W_LOF +
            svm_flag * 100 * W_OCSVM
        )
        
        risk = round(min(risk, 100), 2)

        confidence = min(99, int(55 + risk * 0.45))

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
        if not reasons:
            reasons.append("No significant anomalies detected")

        reports.append({
            "alert_id": f"ALT-{i+1:06d}",
            "entity_id": b.get("entity_id"),
            "timestamp": b.get("timestamp"),
            "attack_type": b.get("attack_type"),
            "behavior_score": bscore,
            "risk_score": risk,
            "confidence": confidence,
            "severity": severity(risk),
            "if_flag": if_flag,
            "lof_flag": lof_flag,
            "svm_flag": svm_flag,
            "ai_explanation": " | ".join(reasons)
        })

    report = pd.DataFrame(reports)
    os.makedirs(RESULT_DIR, exist_ok=True)
    report.to_csv(OUTPUT_FILE, index=False)

    print("Final report saved to:", OUTPUT_FILE)
    print("\nSeverity Distribution")
    print(report["severity"].value_counts())
    print("\nTop 10 Alerts")
    print(report.sort_values("risk_score", ascending=False).head(10)[
        ["alert_id","entity_id","risk_score","severity","attack_type","confidence"]
    ])


if __name__ == "__main__":
    print("="*60)
    print("Enterprise AI Risk Engine")
    print("="*60)
    build_report()
