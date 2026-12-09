# 🛡️ AI-IDS & SOAR Engine

[![Streamlit App](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://ai-ids-soar-engine-9equfvjnptmfzggzagna7i.streamlit.app/)
![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)
![ML Stack](https://img.shields.io/badge/Ensemble-LightGBM%20%7C%20XGBoost%20%7C%20CatBoost-orange)
![XAI](https://img.shields.io/badge/Explainability-SHAP-green)
![Framework](https://img.shields.io/badge/MITRE-ATT%26CK-red)

An end-to-end **AI-Powered Intrusion Detection System (IDS)** and **SOAR (Security Orchestration, Automation, and Response)** dashboard built for Security Operations Center (SOC) analysts. The engine combines a 4-layer stacking ensemble with Explainable AI (SHAP), MITRE ATT&CK threat mapping, and automated firewall rule generation.

🚀 **[Launch Live SOC Dashboard](https://ai-ids-soar-engine-9equfvjnptmfzggzagna7i.streamlit.app/)**

---

## 🎯 Key Features

* **4-Layer Stacking Ensemble:** Combines **LightGBM**, **XGBoost**, and **CatBoost** as base learners with a **Logistic Regression** meta-model for high-precision, low-false-positive threat classification.
* **Tri-Zone Decision Logic:** Categorizes network flows into clear operational zones (*Benign / Monitor / Critical Block*) to reduce alert fatigue in SOC workflows.
* **Explainable AI (SHAP):** Provides real-time feature attribution for every flagged packet, showing analysts *why* a flow was classified as malicious.
* **MITRE ATT&CK Mapping:** Automatically maps detected anomalies and attack vectors to relevant MITRE ATT&CK tactics and techniques.
* **Automated SOAR Mitigation:** Generates ready-to-deploy Linux `iptables` containment commands to isolate malicious source IPs immediately.

---

## 🏗️ Architecture & Project Structure

```text

```

---

## 💻 Local Setup

To run the SOC dashboard locally:

```bash
```

---

## 📊 Tech Stack

| Component | Technology |
| :--- | :--- |
| **Base Models** | LightGBM, XGBoost, CatBoost |
| **Meta-Learner** | Logistic Regression (Stacking) |
| **Explainability** | SHAP (SHapley Additive exPlanations) |
| **Frontend / SOC UI** | Streamlit |
| **Threat Intel & Response** | MITRE ATT&CK Framework, Automated `iptables` |
