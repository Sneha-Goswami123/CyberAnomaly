# 🛡 Honeywell AI Cyber Security Operations Center (AI CyberSOC)

An AI-powered Behavioral Anomaly Detection System designed for modern Security Operations Centers (SOC). The system detects insider threats and suspicious user behavior using multiple anomaly detection algorithms, calculates dynamic risk scores, maps incidents to the MITRE ATT&CK framework, generates AI-powered incident reports, and visualizes everything through an interactive Streamlit dashboard.

---

# 📌 Problem Statement

Traditional security solutions primarily rely on signature-based detection, making them less effective against insider threats, credential misuse, and previously unseen attack patterns.

This project introduces an AI-driven behavioral anomaly detection framework capable of identifying suspicious user activities in real time through machine learning.

---

# 🚀 Key Features

- 🔍 Synthetic enterprise log generation
- ⚡ Multiple cyber attack simulation
- 🤖 Behavioral anomaly detection using AI
- 📊 Risk scoring engine
- 🧠 Explainable AI incident reports
- 🛡 MITRE ATTACK mapping
- 📈 Interactive CyberSOC Dashboard
- 📉 Advanced analytics and visualizations

---

# 🧠 AI Models Used

The anomaly detection engine combines multiple unsupervised learning algorithms to improve robustness and reduce false positives.

### • Isolation Forest
Detects anomalies by isolating abnormal observations through random partitioning.

### • Local Outlier Factor (LOF)
Identifies local density deviations compared to neighboring observations.

### • One-Class SVM
Learns the normal behavior boundary and flags deviations as anomalies.

The final anomaly decision is based on model agreement and confidence scoring.

---

# ⚙ Risk Scoring Engine

Each event is assigned a dynamic risk score using:

- Behavioral anomaly score
- AI model agreement
- Confidence score
- Attack severity
- Suspicious behavioral indicators

Risk levels:

| Risk Score | Severity |
|------------|----------|
| 0 – 30 | Low |
| 30 – 60 | Medium |
| 60 – 80 | High |
| 80 – 100 | Critical |

---

# 🛡 MITRE ATTACK Integration

Detected attacks are mapped to the MITRE ATT&CK framework for easier incident investigation.

Examples include:

- T1078 – Valid Accounts
- T1098 – Account Manipulation
- T1036 – Masquerading

---

# 🧩 System Architecture

```
                    Synthetic Log Generator
                             │
                             ▼
                  Feature Engineering
                             │
                             ▼
                 Behavioral Profiling
                             │
                             ▼
            ┌─────────────────────────────────┐
            │     AI Anomaly Detection        │
            │                                 │
            │ • Isolation Forest              │
            │ • Local Outlier Factor          │
            │ • One-Class SVM                 │
            └─────────────────────────────────┘
                             │
                             ▼
                   Risk Scoring Engine
                             │
                             ▼
                 Explainability Engine
                             │
                             ▼
              AI Incident Report Generator
                             │
                             ▼
         Honeywell Cyber Security Dashboard
```

---

# 📂 Project Structure

```
Honeywell-CyberAnomaly/
│
├── dashboard/
│   ├── app.py                 # Streamlit CyberSOC dashboard
│   ├── charts.py              # Interactive visualizations
│   ├── components.py          # Reusable dashboard components
│   └── utils.py               # Helper functions
│
├── data/
│   ├── normal_logs.csv
│   ├── attacked_logs.csv
│   └── processed_logs.csv
│
├── generator/
│   ├── generate_logs.py       # Synthetic enterprise log generation
│   └── attack_generator.py    # Cyber attack simulation
│
├── models/
│   ├── feature_engineering.py # Data preprocessing & feature extraction
│   ├── behavior_profile.py    # User behavior profiling
│   ├── anomaly_detector.py    # Ensemble anomaly detection
│   ├── risk_engine_final.py   # Dynamic Risk Scoring
│   └── explainability.py      # Explainability & MITRE ATT&CK mapping
│
├── results/
│   ├── final_security_report.csv
│   └── incident_reports.csv
│
├── requirements.txt           # Project dependencies
└── README.md                  # Project documentation
```

---

# 📊 Dashboard Features

The interactive Streamlit dashboard provides:

### 📌 Security KPIs

- Total Events
- Critical Alerts
- High Severity Alerts
- Medium Alerts
- Low Alerts
- Average Risk Score

---

### 📈 Visual Analytics

- Incident Severity Distribution
- Attack Type Distribution
- Risk Score Distribution
- Confidence Distribution
- Model Agreement
- Incident Timeline

---

### 🧠 AI Security Insights

- Total analyzed events
- Critical alerts
- Highest risk attack
- Most frequent attack
- AI confidence
- Security recommendation

---

### 🚨 Incident Explorer

View complete incident details including:

- Entity ID
- Risk Score
- Severity
- Confidence
- AI Explanation
- Recommended Action
- MITRE ATT&CK Mapping

---

# 💻 Technology Stack

### Programming

- Python

### Data Processing

- Pandas
- NumPy

### Machine Learning

- Scikit-learn

Algorithms:

- Isolation Forest
- Local Outlier Factor
- One-Class SVM

### Visualization

- Streamlit
- Plotly

---

# ▶ How to Run

## 1. Clone Repository

```bash
git clone https://github.com/YOUR_USERNAME/Honeywell-CyberAnomaly.git

cd Honeywell-CyberAnomaly
```

---

## 2. Create Virtual Environment

```bash
python -m venv venv
```

Windows

```bash
venv\Scripts\activate
```

Linux/Mac

```bash
source venv/bin/activate
```

---

## 3. Install Dependencies

```bash
pip install -r requirements.txt
```

---

## 4. Execute Pipeline

Run in the following order:

```text
generate_logs.py

↓

attack_generator.py

↓

feature_engineering.py

↓

anomaly_detector.py

↓

behavior_profile.py

↓

risk_engine_final.py

↓

explainability.py
```

---

## 5. Launch Dashboard

```bash
streamlit run dashboard/app.py
```

---

# 📈 Sample Outputs

The pipeline generates:

```
results/final_security_report.csv

results/incident_reports.csv
```

---

# 🎯 Future Enhancements

- Real-time log ingestion
- SIEM integration
- Cloud deployment
- SOAR integration
- Streaming anomaly detection
- Threat intelligence feeds
- LLM-powered SOC assistant
- Email & Slack alerting

---

# 🏆 Project Highlights

✔ AI-powered Behavioral Anomaly Detection

✔ Ensemble anomaly detection using three ML models

✔ Dynamic Risk Scoring

✔ Explainable AI

✔ MITRE ATT&CK Mapping

✔ Interactive CyberSOC Dashboard

✔ Incident Prioritization

✔ Enterprise-inspired Security Operations Center Interface

---

# 👩‍💻 Author

**Sneha Goswami**

---

# 📜 License

This project is developed for educational and hackathon purposes.
