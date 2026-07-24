
"""
Enterprise behavior profiling engine.

Features
--------
- Learns ONLY from normal activity
- Multiple trusted devices/locations/resources
- Adaptive login-hour baseline
- Resource sensitivity scoring
- Behavior deviation score
- Confidence score
- Final risk score (0-100)
- Severity classification
- Human-readable explanations
"""

import os
import pandas as pd
from collections import Counter

DATA_DIR = "data"

INPUT_FILE = os.path.join(DATA_DIR, "enterprise_logs.csv")
PROFILE_FILE = os.path.join(DATA_DIR, "behavior_profiles.csv")
OUTPUT_FILE = os.path.join(DATA_DIR, "behavior_scored_logs.csv")

RESOURCE_WEIGHT = {
    "IAM": 25,
    "Database": 22,
    "Finance Server": 20,
    "Servers": 18,
    "SIEM": 15,
    "Firewall": 15,
    "Logs": 10,
    "CI/CD": 8,
    "Docker": 8,
    "Kubernetes": 8,
    "GitHub": 6,
    "Jira": 5,
    "Wiki": 3,
    "Email": 4,
    "Dashboard": 4,
    "Reports": 3,
    "ERP": 10,
    "HR Portal": 6,
    "Sensitive Archive": 30
}


def load_logs():
    df = pd.read_csv(INPUT_FILE)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["hour"] = df["timestamp"].dt.hour
    return df


def top_values(series, k=3):
    return list(series.value_counts().head(k).index)


def build_profiles(df):
    normal = df[df["label"] == "Normal"].copy()
    profiles = []

    for emp, grp in normal.groupby("entity_id"):
        profiles.append({
            "entity_id": emp,
            "trusted_locations": "|".join(top_values(grp["geo_location"], 3)),
            "trusted_devices": "|".join(top_values(grp["device_fingerprint"], 3)),
            "trusted_resources": "|".join(top_values(grp["resource_accessed"], 5)),
            "trusted_auth": "|".join(top_values(grp["auth_method"], 2)),
            "avg_session": round(grp["session_duration"].mean(), 2),
            "std_session": round(grp["session_duration"].std(ddof=0), 2),
            "login_start": int(grp["hour"].quantile(0.05)),
            "login_end": int(grp["hour"].quantile(0.95)),
            "events_used": len(grp)
        })

    profiles = pd.DataFrame(profiles)
    profiles.to_csv(PROFILE_FILE, index=False)
    return profiles


def severity(score):
    if score >= 85:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def score_logs(df, profiles):
    pmap = profiles.set_index("entity_id").to_dict("index")
    rows = []

    for _, row in df.iterrows():
        p = pmap.get(row["entity_id"])
        if p is None:
            continue

        score = 0
        reasons = []

        trusted_locations = p["trusted_locations"].split("|")
        trusted_devices = p["trusted_devices"].split("|")
        trusted_resources = p["trusted_resources"].split("|")
        trusted_auth = p["trusted_auth"].split("|")

        if row["geo_location"] not in trusted_locations:
            score += 25
            reasons.append(f"Untrusted location ({row['geo_location']})")

        if row["device_fingerprint"] not in trusted_devices:
            score += 25
            reasons.append("Unknown device")

        if row["auth_method"] not in trusted_auth:
            score += 10
            reasons.append("Different authentication")

        if row["resource_accessed"] not in trusted_resources:
            w = RESOURCE_WEIGHT.get(row["resource_accessed"], 8)
            score += w
            reasons.append(f"Sensitive resource: {row['resource_accessed']}")

        if row["hour"] < p["login_start"] or row["hour"] > p["login_end"]:
            score += 15
            reasons.append("Outside normal login window")

        limit = p["avg_session"] + max(20, 2 * p["std_session"])
        if row["session_duration"] > limit:
            score += 15
            reasons.append("Abnormally long session")

        score = min(score, 100)
        confidence = min(99, 50 + int(score * 0.5))

        out = row.to_dict()
        out["behavior_score"] = score
        out["confidence"] = confidence
        out["severity"] = severity(score)
        out["behavior_reason"] = "; ".join(reasons) if reasons else "Matches learned baseline"
        rows.append(out)

    scored = pd.DataFrame(rows)
    scored.to_csv(OUTPUT_FILE, index=False)
    return scored


def print_summary(scored):
    print("\nSeverity Distribution")
    print(scored["severity"].value_counts())

    print("\nTop Risk Events")
    cols = ["entity_id","behavior_score","confidence","severity","attack_type","behavior_reason"]
    print(scored.sort_values("behavior_score", ascending=False)[cols].head(15))


def main():
    print("="*60)
    print("Honeywell Behavioral Profile Engine")
    print("="*60)

    logs = load_logs()
    profiles = build_profiles(logs)
    scored = score_logs(logs, profiles)

    print(f"\nProfiles created : {len(profiles)}")
    print(f"Behavior records : {len(scored)}")
    print(f"Saved profiles   : {PROFILE_FILE}")
    print(f"Saved scores     : {OUTPUT_FILE}")

    print_summary(scored)


if __name__ == "__main__":
    main()
