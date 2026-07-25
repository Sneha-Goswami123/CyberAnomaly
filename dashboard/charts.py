"""
===========================================================
Honeywell AI CyberSOC Dashboard
Plotly Charts
===========================================================
"""
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

# ----------------------------------------------------------
# Common Layout
# ----------------------------------------------------------

COLOR_MAP = {
    "Critical": "#ff1744",
    "High": "#ff9100",
    "Medium": "#ffd600",
    "Low": "#00e676"
}


def apply_layout(fig, height=420):
    """
    Apply a common dark theme to every chart.
    """

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#0E1117",
        plot_bgcolor="#161B22",
        font=dict(color="white"),
        height=height,
        margin=dict(l=20, r=20, t=50, b=20),
        legend=dict(
            orientation="h",
            y=1.08
        )
    )

    return fig


# ----------------------------------------------------------
# Severity Pie Chart
# ----------------------------------------------------------

def severity_pie_chart(df):

    severity = (
        df["severity"]
        .value_counts()
        .reset_index()
    )

    severity.columns = [
        "Severity",
        "Count"
    ]

    fig = px.pie(
        severity,
        names="Severity",
        values="Count",
        title="Incident Severity",
        color="Severity",
        color_discrete_map=COLOR_MAP,
        hole=0.55
    )

    fig.update_traces(
        textposition="inside",
        textinfo="percent+label"
    )

    return apply_layout(fig)


# ----------------------------------------------------------
# Risk Histogram
# ----------------------------------------------------------

def risk_histogram(df):

    fig = px.histogram(
    df,
    x="risk_score",
    nbins=25,
    color="severity",
    color_discrete_map=COLOR_MAP,
    title="Risk Score Distribution"
)

    return apply_layout(fig)


# ----------------------------------------------------------
# Attack Distribution
# ----------------------------------------------------------

def attack_distribution_chart(df):

    attack = (
        df["attack_type"]
        .value_counts()
        .reset_index()
    )

    attack.columns = [
        "Attack",
        "Count"
    ]

    fig = px.bar(
        attack,
        x="Attack",
        y="Count",
        color="Attack",
        title="Attack Type Distribution",
        text="Count"
    )

    fig.update_traces(
        textposition="outside"
    )

    fig.update_layout(
        xaxis_tickangle=-25
    )

    return apply_layout(fig)


# ----------------------------------------------------------
# Confidence Distribution
# ----------------------------------------------------------

def confidence_distribution_chart(df):

    fig = px.histogram(
        df,
        x="confidence",
        nbins=20,
        title="Prediction Confidence",
        color_discrete_sequence=["cyan"]
    )

    return apply_layout(fig)


# ----------------------------------------------------------
# Model Agreement
# ----------------------------------------------------------

def model_agreement_chart(df):

    agreement = (
        df["model_agreement"]
        .value_counts()
        .sort_index()
        .reset_index()
    )

    agreement.columns = [
        "Models",
        "Events"
    ]

    fig = px.bar(
        agreement,
        x="Models",
        y="Events",
        text="Events",
        title="Model Agreement"
    )

    return apply_layout(fig)


# ----------------------------------------------------------
# Timeline
# ----------------------------------------------------------

def timeline_chart(df):

    if "timestamp" not in df.columns:

        return go.Figure()

    df = df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"])

    timeline = (
        df.groupby(
            df["timestamp"].dt.date
        )
        .size()
        .reset_index(name="Incidents")
    )
    timeline.columns = ["Date", "Incidents"]

    fig = px.line(
        timeline,
        x="Date",
        y="Incidents",
        markers=True,
        title="Incident Timeline"
    )

    fig.update_traces(
        line_width=3
    )

    return apply_layout(fig)


# ----------------------------------------------------------
# Top Risky Employees
# ----------------------------------------------------------

def top_risky_users_chart(df):

    employees = (
        df.groupby("entity_id")["risk_score"]
        .mean()
        .sort_values(ascending=False)
        .head(10)
        .reset_index()
    )

    fig = px.bar(
        employees,
        x="risk_score",
        y="entity_id",
        orientation="h",
        color="risk_score",
        title="Top 10 High-Risk Employees",
        text="risk_score",
        color_continuous_scale="Reds"
    )

    fig.update_layout(
        yaxis=dict(autorange="reversed")
    )

    return apply_layout(fig)


# ----------------------------------------------------------
# Risk Gauge (Optional)
# ----------------------------------------------------------

def risk_gauge(score):

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": "%"},
            title={"text": "Average Risk Score"},
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": "#00d4ff", "thickness": 0.35},
                "steps": [
                    {"range": [0, 30], "color": "#00e676"},
                    {"range": [30, 60], "color": "#ffd600"},
                    {"range": [60, 80], "color": "#ff9100"},
                    {"range": [80, 100], "color": "#ff1744"},
                ],
                "threshold": {
                    "line": {"color": "white", "width": 4},
                    "value": score,
                },
            },
        )
    )

    fig.update_layout(
        template="plotly_dark",
        height=210,
        margin=dict(l=10, r=10, t=20, b=0),
        paper_bgcolor="#0E1117",
        plot_bgcolor="#161B22",
    )

    return fig