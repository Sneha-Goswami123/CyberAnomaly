
"""
Builds a baseline behavior profile for each employee from enterprise logs
and computes a behavior deviation score for every event.
"""

import os
import pandas as pd

DATA_DIR = "data"

INPUT_FILE = os.path.join(DATA_DIR, "enterprise_logs.csv")
PROFILE_FILE = os.path.join(DATA_DIR, "behavior_profiles.csv")
OUTPUT_FILE = os.path.join(DATA_DIR, "behavior_scored_logs.csv")


def load_logs():
    if not os.path.exists(INPUT_FILE):
        raise FileNotFoundError(INPUT_FILE)
    df = pd.read_csv(INPUT_FILE)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["hour"] = df["timestamp"].dt.hour
    return df


def build_profiles(df):
    profiles = []

    for emp_id, grp in df.groupby("entity_id"):

        profiles.append({
            "entity_id": emp_id,
            "normal_location": grp["geo_location"].mode().iloc[0],
            "normal_device": grp["device_fingerprint"].mode().iloc[0],
            "preferred_auth": grp["auth_method"].mode().iloc[0],
            "favorite_resource": grp["resource_accessed"].mode().iloc[0],
            "avg_session_duration": round(grp["session_duration"].mean(), 2),
            "login_start_hour": int(grp["hour"].quantile(0.10)),
            "login_end_hour": int(grp["hour"].quantile(0.90)),
        })

    profiles = pd.DataFrame(profiles)
    profiles.to_csv(PROFILE_FILE, index=False)
    return profiles


def score_logs(df, profiles):

    profile_map = profiles.set_index("entity_id").to_dict("index")

    scored = []

    for _, row in df.iterrows():

        p = profile_map[row["entity_id"]]

        score = 0
        reasons = []

        if row["geo_location"] != p["normal_location"]:
            score += 25
            reasons.append("New Location")

        if row["device_fingerprint"] != p["normal_device"]:
            score += 25
            reasons.append("Unknown Device")

        if row["auth_method"] != p["preferred_auth"]:
            score += 10
            reasons.append("Different Authentication")

        if row["resource_accessed"] != p["favorite_resource"]:
            score += 15
            reasons.append("Unusual Resource")

        if row["hour"] < p["login_start_hour"] or row["hour"] > p["login_end_hour"]:
            score += 15
            reasons.append("Outside Working Hours")

        if row["session_duration"] > p["avg_session_duration"] * 2:
            score += 10
            reasons.append("Long Session")

        score = min(score, 100)

        if score < 20:
            severity = "Low"
        elif score < 40:
            severity = "Medium"
        elif score < 70:
            severity = "High"
        else:
            severity = "Critical"

        r = row.to_dict()
        r["behavior_score"] = score
        r["severity"] = severity
        r["behavior_reason"] = ", ".join(reasons) if reasons else "Normal Behaviour"

        scored.append(r)

    scored_df = pd.DataFrame(scored)
    scored_df.to_csv(OUTPUT_FILE, index=False)
    return scored_df


def main():
    print("Loading enterprise logs...")
    df = load_logs()

    print("Building employee behavior profiles...")
    profiles = build_profiles(df)

    print(f"Created {len(profiles)} employee profiles.")
    print(f"Saved: {PROFILE_FILE}")

    print("Scoring user behavior...")
    scored = score_logs(df, profiles)

    print(f"Saved: {OUTPUT_FILE}")

    print("\nSeverity Distribution:")
    print(scored["severity"].value_counts())

    print("\nTop 10 Highest Risk Events:")
    print(
        scored[
            ["entity_id", "behavior_score", "severity", "behavior_reason", "attack_type"]
        ]
        .sort_values("behavior_score", ascending=False)
        .head(10)
    )


if __name__ == "__main__":
    main()
