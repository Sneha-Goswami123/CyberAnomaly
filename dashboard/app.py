import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from pathlib import Path
from datetime import datetime

# Local Modules
from utils import load_data
from charts import (
    severity_pie_chart,
    risk_histogram,
    attack_distribution_chart,
    confidence_distribution_chart,
    model_agreement_chart,
    timeline_chart,
    top_risky_users_chart,
    risk_gauge
)

from components import (
    metric_card,
    incident_table,
    incident_details_panel,
    ai_summary_panel,
    employee_summary
)

#############################################################
# PAGE CONFIG
#############################################################

st.set_page_config(
    page_title="Honeywell CyberSOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

#############################################################
# CUSTOM CSS
#############################################################

st.markdown("""
<style>

html, body, [class*="css"]{
    background-color:#0E1117;
    color:white;
}

.main-title{
    font-size:42px;
    font-weight:700;
    color:#00E5FF;
}

.subtitle{
    color:#B8B8B8;
    font-size:17px;
}

.metric-container{
    padding:15px;
    border-radius:10px;
    background:#161B22;
    border:1px solid #2E3440;
}

.block-container{
    padding-top:2rem;
}

.sidebar .sidebar-content{
    background:#111827;
}

hr{
    border:1px solid #2E3440;
}

</style>
""", unsafe_allow_html=True)

#############################################################
# HEADER
#############################################################

st.markdown(
    "<div class='main-title'>🛡️ Honeywell AI Cyber Security Operations Center</div>",
    unsafe_allow_html=True
)

st.markdown(
    "<div class='subtitle'>AI Powered Behavioral Anomaly Detection Dashboard</div>",
    unsafe_allow_html=True
)
# ==========================================================
# Live System Status
# ==========================================================

current_time = datetime.now().strftime("%d %b %Y | %H:%M:%S")

st.markdown(
    f"""
<div style="
background:#161B22;
border:1px solid #00d4ff;
border-radius:12px;
padding:12px 20px;
margin-top:8px;
margin-bottom:18px;
font-size:16px;
">

🟢 <b>AI Engine Online</b>
&nbsp;&nbsp;&nbsp;&nbsp;

🟢 <b>Log Generator Active</b>
&nbsp;&nbsp;&nbsp;&nbsp;

🟢 <b>3 AI Models Running</b>
&nbsp;&nbsp;&nbsp;&nbsp;

🕒 <b>Last Update:</b> {current_time}

</div>
""",
unsafe_allow_html=True
)
st.divider()

#############################################################
# LOAD DATA
#############################################################

security_df, incidents_df = load_data()

if security_df.empty:
    st.error("Unable to load security report.")
    st.stop()

#############################################################
# SIDEBAR FILTERS
#############################################################

st.sidebar.title("⚙ Dashboard Filters")

severity = st.sidebar.multiselect(
    "Severity",
    options=sorted(security_df["severity"].unique()),
    default=sorted(security_df["severity"].unique())
)

attack = st.sidebar.multiselect(
    "Attack Type",
    options=sorted(security_df["attack_type"].unique()),
    default=sorted(security_df["attack_type"].unique())
)

employee = st.sidebar.multiselect(
    "Employee",
    options=sorted(security_df["entity_id"].unique()),
)

risk = st.sidebar.slider(
    "Risk Score",
    0,
    100,
    (0,100)
)

filtered = security_df[
    (security_df["severity"].isin(severity))
    &
    (security_df["attack_type"].isin(attack))
    &
    (security_df["risk_score"]>=risk[0])
    &
    (security_df["risk_score"]<=risk[1])
]

if employee:
    filtered = filtered[
        filtered["entity_id"].isin(employee)
    ]

#############################################################
# KPI SECTION
#############################################################

total_events = len(filtered)

critical = (filtered["severity"]=="Critical").sum()

high = (filtered["severity"]=="High").sum()

medium = (filtered["severity"]=="Medium").sum()

low = (filtered["severity"]=="Low").sum()

avg_risk = round(filtered["risk_score"].mean(),2)

c1,c2,c3,c4,c5,c6 = st.columns(6)

with c1:
    metric_card("📄 Events",total_events)

with c2:
    metric_card("🚨 Critical",critical)

with c3:
    metric_card("⚠ High",high)

with c4:
    metric_card("🟡 Medium",medium)

with c5:
    metric_card("🟢 Low",low)

with c6:
    metric_card("🎯 Avg Risk",avg_risk)

st.markdown("### 🎯 Overall Security Risk")

fig = risk_gauge(
    filtered["risk_score"].mean()
)

st.plotly_chart(
    fig,
    use_container_width=True,
    config={"displayModeBar": False}
)
# ---------------------------------------------------
# AI Security Insights
# ---------------------------------------------------

st.markdown("### 🧠 AI Security Insights")

col1, col2 = st.columns(2)

# ---------------- Left Column ----------------
with col1:

    highest_attack = filtered.loc[
        filtered["risk_score"].idxmax(),
        "attack_type"
    ]

    st.info(
        f"""
📊 **{len(filtered):,} Events** analyzed

🚨 **{(filtered['severity'] == 'Critical').sum()} Critical** alerts detected

⚡ **Highest Risk Attack:** {highest_attack}

🎯 **Average AI Confidence:** {filtered['confidence'].mean():.1f}%
"""
    )

# ---------------- Right Column ----------------
with col2:

    valid_attacks = filtered[
        filtered["attack_type"].notna() &
        (filtered["attack_type"] != "Unknown")
    ]

    if len(valid_attacks) > 0:
        most_common = valid_attacks["attack_type"].mode()[0]
    else:
        most_common = "No attack identified"

    avg_risk = filtered["risk_score"].mean()
    critical = (filtered["severity"] == "Critical").sum()

    if critical > 100:
        status = "🔴 Security Status: Critical"
        recommendation = "Immediate SOC investigation required."

    elif avg_risk >= 40:
        status = "🟡 Security Status: Elevated"
        recommendation = "Increase monitoring of suspicious entities."

    else:
        status = "🟢 Security Status: Stable"
        recommendation = "Maintain continuous monitoring."

    st.success(
        f"""
{status}

🔥 **Most Frequent Attack:** {most_common}

🛡 **Recommendation**

{recommendation}
"""
    )

    
#############################################################
# TABS
#############################################################

overview_tab, alerts_tab, analytics_tab = st.tabs(
    [
        "📊 Overview",
        "🚨 Incident Explorer",
        "📈 Advanced Analytics"
    ]
)

#############################################################
# OVERVIEW TAB
#############################################################

with overview_tab:

    st.subheader("📊 Security Overview")

    col1, col2 = st.columns(2)

    with col1:
        fig = severity_pie_chart(filtered)
        st.plotly_chart(fig, use_container_width=True)

    with col2:
        fig = attack_distribution_chart(filtered)
        st.plotly_chart(fig, use_container_width=True)

    st.markdown("---")

    col3, col4 = st.columns(2)

    with col3:
        fig = risk_histogram(filtered)
        st.plotly_chart(fig, use_container_width=True)

    with col4:
        fig = confidence_distribution_chart(filtered)
        st.plotly_chart(fig, use_container_width=True)

    st.markdown("---")

    col5, col6 = st.columns(2)

    with col5:
        fig = top_risky_users_chart(filtered)
        st.plotly_chart(fig, use_container_width=True)

    with col6:
        fig = model_agreement_chart(filtered)
        st.plotly_chart(fig, use_container_width=True)

    st.markdown("---")

    st.subheader("📅 Incident Timeline")

    fig = timeline_chart(filtered)

    st.plotly_chart(
        fig,
        use_container_width=True
    )


#############################################################
# INCIDENT EXPLORER
#############################################################

with alerts_tab:

    st.subheader("🚨 Incident Explorer")

    st.markdown(
        "Browse every detected security alert."
    )

    search = st.text_input(
        "🔍 Search Employee / Attack"
    )

    display_df = filtered.copy()

    if search:

        search = search.lower()

        display_df = display_df[
            display_df.astype(str)
            .apply(lambda x: x.str.lower())
            .apply(lambda x: x.str.contains(search))
            .any(axis=1)
        ]

    incident_table(display_df)

    st.markdown("---")

    if len(display_df):

        selected = st.selectbox(
            "Select Incident",
            display_df.index
        )

        incident = display_df.loc[selected]

        incident_details_panel(incident)

        if not incidents_df.empty:

            if selected in incidents_df.index:

                ai_summary_panel(
                    incidents_df.loc[selected]
                )


#############################################################
# ADVANCED ANALYTICS
#############################################################

with analytics_tab:

    st.subheader("📈 Advanced Analytics")

    left, right = st.columns(2)

    with left:

        st.write("### Top 10 Highest Risk Events")

        top10 = (
            filtered
            .sort_values(
                "risk_score",
                ascending=False
            )
            .head(10)
        )

        st.dataframe(
            top10[
                [
                    "entity_id",
                    "risk_score",
                    "severity",
                    "attack_type",
                    "confidence"
                ]
            ],
            use_container_width=True
        )

    with right:

        st.write("### Severity Breakdown")

        severity_counts = (
            filtered["severity"]
            .value_counts()
            .reset_index()
        )

        severity_counts.columns = [
            "Severity",
            "Count"
        ]

        fig = px.bar(
            severity_counts,
            x="Severity",
            y="Count",
            color="Severity",
            text="Count"
        )

        fig.update_layout(
            template="plotly_dark",
            height=450
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    st.markdown("---")

    st.write("### Full Security Report")

    st.dataframe(
        filtered,
        use_container_width=True,
        height=450
    )

    csv = filtered.to_csv(index=False)

    st.download_button(
        "⬇ Download Filtered Report",
        csv,
        "filtered_security_report.csv",
        "text/csv"
    )

#############################################################
# FOOTER
#############################################################

st.markdown("---")

st.caption(
    "Honeywell Campus Connect Hackathon 2026 | "
    "AI-Powered Behavioral Anomaly Detection Dashboard"
)