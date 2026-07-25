
"""
Enterprise Explainability Engine
"""

import os
import pandas as pd

RESULT_DIR = "results"
INPUT_FILE = os.path.join(RESULT_DIR, "final_security_report.csv")
OUTPUT_FILE = os.path.join(RESULT_DIR, "incident_reports.csv")

MITRE_MAP = {
    "Brute Force": ("T1110", "Brute Force"),
    "Credential Stuffing": ("T1110.004", "Credential Stuffing"),
    "Impossible Travel": ("T1078", "Valid Accounts"),
    "Device Spoofing": ("T1036", "Masquerading"),
    "Lateral Movement": ("T1021", "Remote Services"),
    "Insider Drift": ("T1098", "Account Manipulation"),
    "Low-and-Slow Exfiltration": ("T1041", "Exfiltration Over C2 Channel")
}

def priority(s):
    return {"Critical":"P1","High":"P2","Medium":"P3","Low":"P4"}.get(s,"P4")

def status(s):
    return {
        "Critical":"Immediate Response Required",
        "High":"Investigation Required",
        "Medium":"Under Monitoring",
        "Low":"Observed"
    }.get(s,"Observed")

def recommendation(s):
    if s=="Critical":
        return "Immediately isolate endpoint, disable account, preserve logs and notify SOC."
    if s=="High":
        return "Investigate login history, validate user activity and monitor closely."
    if s=="Medium":
        return "Review user behavior and continue monitoring."
    return "Continue routine monitoring."

def checklist(s):
    if s=="Critical":
        return "Isolate endpoint | Disable account | Preserve logs | Notify SOC | Begin forensics"
    if s=="High":
        return "Review logs | Verify MFA | Validate device | Increase monitoring"
    if s=="Medium":
        return "Review activity | Monitor future logins"
    return "Continue monitoring"

def build_summary(row):
    return (
        f"The AI engine classified this event as {row['severity']} risk "
        f"(Risk Score {row['risk_score']}, Confidence {row['confidence']}%). "
        f"Detected attack pattern: {row.get('attack_type','Unknown')}. "
        f"Primary indicators: {row.get('ai_explanation','')}."
    )

def main():
    if not os.path.exists(INPUT_FILE):
        raise FileNotFoundError(INPUT_FILE)

    df = pd.read_csv(INPUT_FILE)
    reports=[]

    for _,row in df.iterrows():
        if row["severity"] not in ["High","Critical"]:
            continue

        mitre_id,mitre_name = MITRE_MAP.get(
            row.get("attack_type","Unknown"),
            ("N/A","Unknown Technique")
        )

        reports.append({
            "alert_id":row["alert_id"],
            "entity_id":row["entity_id"],
            "timestamp":row["timestamp"],
            "severity":row["severity"],
            "priority":priority(row["severity"]),
            "risk_score":row["risk_score"],
            "confidence":row["confidence"],
            "attack_type":row.get("attack_type","Unknown"),
            "mitre_id":mitre_id,
            "mitre_technique":mitre_name,
            "incident_status":status(row["severity"]),
            "recommended_action":recommendation(row["severity"]),
            "investigation_checklist":checklist(row["severity"]),
            "ai_explanation":row.get("ai_explanation",""),
            "incident_summary":build_summary(row)
        })

    out=pd.DataFrame(reports)
    os.makedirs(RESULT_DIR,exist_ok=True)
    out.to_csv(OUTPUT_FILE,index=False)

    print("="*60)
    print("Enterprise Explainability Engine")
    print("="*60)
    print(f"Generated {len(out)} incident reports")
    print(f"Saved to: {OUTPUT_FILE}")

if __name__=="__main__":
    main()
