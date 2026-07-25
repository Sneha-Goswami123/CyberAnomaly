"""
===========================================================
Honeywell AI CyberSOC Dashboard
Reusable UI Components
===========================================================
"""

import streamlit as st
import pandas as pd


############################################################
# KPI CARD
############################################################

def metric_card(title, value):

    st.markdown(
        f"""
        <div style="
            background:#161B22;
            padding:18px;
            border-radius:12px;
            border:1px solid #30363D;
            text-align:center;
            box-shadow:0px 0px 8px rgba(0,255,255,0.15);
        ">
            <h5 style="margin:0;color:#B8B8B8;">{title}</h5>
            <h2 style="margin:5px;color:#00E5FF;">
                {value}
            </h2>
        </div>
        """,
        unsafe_allow_html=True
    )


############################################################
# INCIDENT TABLE
############################################################

def incident_table(df):

    st.dataframe(
        df,
        use_container_width=True,
        height=450
    )


############################################################
# INCIDENT DETAILS PANEL
############################################################

def incident_details_panel(row):

    st.subheader("📄 Incident Details")

    c1, c2 = st.columns(2)

    with c1:

        st.markdown("### Entity ID")
        st.write(row.get("entity_id", "Unknown"))

        st.markdown("### Severity")
        severity_badge(row.get("severity", "Unknown"))

        st.markdown("### Risk Score")
        risk = float(row.get("risk_score", 0))
        st.progress(min(int(risk), 100))
        st.write(f"{risk:.2f}/100")

        st.markdown("### Confidence")
        confidence = float(row.get("confidence", 0))
        st.progress(min(int(confidence), 100))
        st.write(f"{confidence:.2f}%")

    with c2:

        st.markdown("### Attack Type")
        st.write(row.get("attack_type", "Unknown"))

        st.markdown("### Resource")
        st.write(row.get("resource_accessed", "Unknown"))

        st.markdown("### Timestamp")
        st.write(row.get("timestamp", "Unknown"))

        st.markdown("### Model Agreement")
        st.write(f"{row.get('model_agreement',0)} / 3 Models")

        st.markdown("### Behavior Score")
        st.write(row.get("behavior_score", "N/A"))

    st.markdown("---")

    st.markdown("### 🤖 AI Explanation")
    st.info(
        row.get(
            "ai_explanation",
            "No explanation available."
        )
    )

    st.markdown("### 🛡 Recommended Action")
    st.success(
        row.get(
            "recommended_action",
            "Investigate this incident."
        )
    )


############################################################
# AI SUMMARY PANEL
############################################################

def ai_summary_panel(incident):

    st.markdown("---")

    st.subheader("🧠 AI Incident Report")

    fields = [

        ("Incident Summary", "incident_summary"),

        ("Priority", "priority"),

        ("MITRE ID", "mitre_id"),

        ("MITRE Technique", "mitre_technique"),

        ("Incident Status", "incident_status"),

        ("Recommended Action", "recommended_action"),

        ("Investigation Checklist", "investigation_checklist")

    ]

    for title, column in fields:

        if column in incident.index:

            st.markdown(f"### {title}")

            value = incident[column]

            if pd.notna(value):

                st.write(value)

    st.markdown("### 🤖 AI Explanation")

    st.info(
        incident.get(
            "ai_explanation",
            "No explanation available."
        )
    )


############################################################
# SEVERITY BADGE
############################################################

def severity_badge(level):

    colors = {

        "Critical":"#ff1744",

        "High":"#ff9100",

        "Medium":"#ffd600",

        "Low":"#00e676"

    }

    color = colors.get(level,"#2196f3")

    st.markdown(

        f"""
        <span style="
            background:{color};
            padding:6px 12px;
            border-radius:8px;
            color:white;
            font-weight:bold;
        ">
            {level}
        </span>
        """,

        unsafe_allow_html=True

    )


############################################################
# EMPLOYEE SUMMARY
############################################################

def employee_summary(df):

    st.subheader("👤 Entity Summary")

    entity = st.selectbox(
        "Select Entity",
        sorted(df["entity_id"].unique())
    )

    emp = df[
        df["entity_id"] == entity
    ]

    c1, c2, c3 = st.columns(3)

    with c1:
        metric_card(
            "Total Events",
            len(emp)
        )

    with c2:
        metric_card(
            "Average Risk",
            round(emp["risk_score"].mean(), 2)
        )

    with c3:
        metric_card(
            "Highest Severity",
            emp["severity"].mode().iloc[0]
        )

    st.dataframe(
        emp,
        use_container_width=True
    )