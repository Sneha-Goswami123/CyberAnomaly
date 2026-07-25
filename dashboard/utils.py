"""
===========================================================
Honeywell AI CyberSOC Dashboard
Utility Functions
===========================================================
"""

from pathlib import Path
import pandas as pd
import streamlit as st


# ----------------------------------------------------------
# Project Paths
# ----------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent

RESULTS_DIR = BASE_DIR / "results"

SECURITY_REPORT = RESULTS_DIR / "final_security_report.csv"

INCIDENT_REPORT = RESULTS_DIR / "incident_reports.csv"


# ----------------------------------------------------------
# Load Data
# ----------------------------------------------------------

@st.cache_data(show_spinner=False)
def load_data():
    """
    Loads security report and incident report.

    Returns
    -------
    security_df : DataFrame
    incident_df : DataFrame
    """

    try:
        security_df = pd.read_csv(SECURITY_REPORT)

    except Exception as e:
        st.error(f"Unable to load {SECURITY_REPORT}")
        st.exception(e)
        return pd.DataFrame(), pd.DataFrame()

    try:
        incident_df = pd.read_csv(INCIDENT_REPORT)

    except:
        incident_df = pd.DataFrame()

    # -------------------------------
    # Timestamp Conversion
    # -------------------------------

    if "timestamp" in security_df.columns:
        security_df["timestamp"] = pd.to_datetime(
            security_df["timestamp"],
            errors="coerce"
        )

    # -------------------------------
    # Sort Latest
    # -------------------------------

    if "timestamp" in security_df.columns:
        security_df = security_df.sort_values(
            "timestamp",
            ascending=False
        )

    # -------------------------------
    # Fill Missing Values
    # -------------------------------

    security_df.fillna("Unknown", inplace=True)

    if not incident_df.empty:
        incident_df.fillna("Unknown", inplace=True)

    # -------------------------------
    # Numeric Columns
    # -------------------------------

    numeric_cols = [
        "risk_score",
        "confidence",
        "behavior_score",
        "model_agreement"
    ]

    for col in numeric_cols:
        if col in security_df.columns:
            security_df[col] = pd.to_numeric(
                security_df[col],
                errors="coerce"
            )

    return security_df, incident_df


# ----------------------------------------------------------
# Filter Helper
# ----------------------------------------------------------

def filter_dataframe(
    df,
    severities=None,
    attack_types=None,
    employees=None,
    risk_range=(0, 100),
):
    """
    Returns filtered dataframe.
    """

    filtered = df.copy()

    if severities:
        filtered = filtered[
            filtered["severity"].isin(severities)
        ]

    if attack_types:
        filtered = filtered[
            filtered["attack_type"].isin(attack_types)
        ]

    if employees:
        filtered = filtered[
            filtered["entity_id"].isin(employees)
        ]

    filtered = filtered[
        (filtered["risk_score"] >= risk_range[0])
        &
        (filtered["risk_score"] <= risk_range[1])
    ]

    return filtered


# ----------------------------------------------------------
# Dashboard Metrics
# ----------------------------------------------------------

def dashboard_metrics(df):
    """
    Computes KPI metrics for dashboard cards.
    """

    metrics = {

        "Total Events": len(df),

        "Critical":
            (df["severity"] == "Critical").sum(),

        "High":
            (df["severity"] == "High").sum(),

        "Medium":
            (df["severity"] == "Medium").sum(),

        "Low":
            (df["severity"] == "Low").sum(),

        "Average Risk":
            round(df["risk_score"].mean(), 2),

        "Average Confidence":
            round(df["confidence"].mean(), 2)

    }

    return metrics


# ----------------------------------------------------------
# Top Risky Entities
# ----------------------------------------------------------

def top_employees(df, n=10):
    """
    Returns top N entities with highest average risk.
    """

    if "entity_id" not in df.columns:
        return pd.DataFrame()

    return (
        df.groupby("entity_id")["risk_score"]
        .mean()
        .reset_index()
        .sort_values(
            "risk_score",
            ascending=False
        )
        .head(n)
    )


# ----------------------------------------------------------
# Severity Distribution
# ----------------------------------------------------------

def severity_distribution(df):

    severity = (
        df["severity"]
        .value_counts()
        .reset_index()
    )

    severity.columns = [
        "Severity",
        "Count"
    ]

    return severity


# ----------------------------------------------------------
# Attack Distribution
# ----------------------------------------------------------

def attack_distribution(df):

    attack = (
        df["attack_type"]
        .value_counts()
        .reset_index()
    )

    attack.columns = [
        "Attack",
        "Count"
    ]

    return attack


# ----------------------------------------------------------
# Timeline
# ----------------------------------------------------------

def timeline_data(df):

    if "timestamp" not in df.columns:
        return pd.DataFrame()

    temp = df.copy()

    temp["timestamp"] = pd.to_datetime(
        temp["timestamp"],
        errors="coerce"
    )

    temp = temp.dropna(subset=["timestamp"])

    timeline = (
        temp.groupby(
            temp["timestamp"].dt.date
        )
        .size()
        .reset_index(name="Incidents")
    )

    timeline.columns = [
        "Date",
        "Incidents"
    ]

    return timeline