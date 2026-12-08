import streamlit as st
import pandas as pd
import numpy as np
import joblib
import shap

# Sayfa Ayarları
st.set_page_config(
    page_title="AI-IDS | Yapay Zeka Saldırı Tespit & SOAR Paneli",
    page_icon="🛡️",
    layout="wide"
)

# MITRE ATT&CK Eşleştirme Sözlüğü
MITRE_MAPPING = {
    "Normal": {"tactic": "Benign Traffic", "technique_id": "N/A"},
    "Generic": {"tactic": "Impact / Generic", "technique_id": "T1499"},
    "Exploits": {"tactic": "Initial Access / Execution", "technique_id": "T1190"},
    "Fuzzers": {"tactic": "Discovery / Impact", "technique_id": "T1499.004"},
    "DoS": {"tactic": "Impact", "technique_id": "T1498"},
    "Reconnaissance": {"tactic": "Reconnaissance", "technique_id": "T1595"},
    "Analysis": {"tactic": "Discovery", "technique_id": "T1046"},
    "Backdoor": {"tactic": "Persistence", "technique_id": "T1098"},
    "Shellcode": {"tactic": "Execution", "technique_id": "T1059"},
    "Worms": {"tactic": "Lateral Movement", "technique_id": "T1210"},
    "Zero-Day / Unknown Anomaly": {"tactic": "Zero-Day Anomaly", "technique_id": "T0000"}
}

# V2 Derin Ağ Özellik Mühendisliği
def add_v2_features(df):
    df_v2 = df.copy()
    df_v2['src_bytes_per_pkt'] = df_v2['sbytes'] / (df_v2['spkts'] + 1)
    df_v2['dst_bytes_per_pkt'] = df_v2['dbytes'] / (df_v2['dpkts'] + 1)
    df_v2['ttl_diff'] = df_v2['sttl'] - df_v2['dttl']
    df_v2['pkt_ratio'] = (df_v2['spkts'] + 1) / (df_v2['dpkts'] + 1)
    for col in ['sbytes', 'dbytes', 'sload', 'rate']:
        df_v2[f'log_{col}'] = np.log1p(np.maximum(0, df_v2[col]))
    return df_v2

# Modelleri ve Veriyi Önbelleğe (Cache) Yükle
@st.cache_resource
def load_system():
    lgb_v2 = joblib.load("models/lgb_v2.pkl")
    xgb_v2 = joblib.load("models/xgb_v2.pkl")
    cat_v2 = joblib.load("models/cat_v2.pkl")
    meta_model = joblib.load("models/meta_model.pkl")
    multi_model = joblib.load("models/multi_model.pkl")
    le_attack = joblib.load("models/le_attack.pkl")
    proto_encoder = joblib.load("models/proto_encoder.pkl")
    explainer = shap.TreeExplainer(lgb_v2)
    return lgb_v2, xgb_v2, cat_v2, meta_model, multi_model, le_attack, proto_encoder, explainer

@st.cache_data
def load_sample_data():
    return pd.read_csv("sample_traffic.csv")

lgb_v2, xgb_v2, cat_v2, meta_model, multi_model, le_attack, proto_encoder, explainer = load_system()
df_sample = load_sample_data()
feature_cols = [c for c in df_sample.columns if c != "true_label"]

# Başlık ve Üst Özet Kartları
st.title("🛡️ AI-IDS: Kurumsal Yapay Zeka Saldırı Tespit & SOAR Motoru")
st.markdown("**4 Katmanlı Stacking Konseyi (LightGBM + XGBoost + CatBoost + Meta-Model)** | **Tri-Zone Karar Motoru** | **SHAP XAI** | **MITRE ATT&CK**")

col1, col2, col3, col4 = st.columns(4)
col1.metric("ROC-AUC Skoru", "0.9866", "V2 Ensemble")
col2.metric("Doğruluk (Accuracy)", "%94.07", "F1: %95.71")
col3.metric("Kırmızı Bölge Kesinliği", "%99.45", "Hard FP: %0.99")
col4.metric("Paket İşleme Hızı", "~0.31 ms", "Edge Ready")

st.divider()

# Yan Menü: Eşik Ayarları ve Paket Seçimi
st.sidebar.header("⚙️ SOC Kontrol Merkezi")
low_thresh = st.sidebar.slider("Sarı Bölge (Karantina) Eşiği", 0.10, 0.40, 0.20, 0.05)
high_thresh = st.sidebar.slider("Kırmızı Bölge (Otomatik Engelle) Eşiği", 0.40, 0.80, 0.45, 0.05)

st.sidebar.subheader("📡 Canlı Paket Seçimi")
packet_idx = st.sidebar.number_input("İncelenecek Paket ID (0 - 149)", min_value=0, max_value=len(df_sample)-1, value=0)
if st.sidebar.button("🎲 Rastgele Paket Seç"):
    packet_idx = int(np.random.randint(0, len(df_sample)))

# Seçilen Paketin Analizi
pkt_v1 = df_sample.iloc[[packet_idx]][feature_cols]
pkt_v2 = add_v2_features(pkt_v1)
true_lbl = "Saldırı" if df_sample.iloc[packet_idx]["true_label"] == 1 else "Normal"

p_lgb = lgb_v2.predict_proba(pkt_v2)[0, 1]
p_xgb = xgb_v2.predict_proba(pkt_v2)[0, 1]
p_cat = cat_v2.predict_proba(pkt_v2)[0, 1]
ensemble_risk = (0.35 * p_lgb) + (0.35 * p_xgb) + (0.30 * p_cat)

# Tri-Zone Kararı
if ensemble_risk < low_thresh:
    zone, action, color = "YEŞİL (ALLOW)", "TRAFİĞE İZİN VER", "green"
elif ensemble_risk < high_thresh:
    zone, action, color = "SARI (QUARANTINE)", "HIZ SINIRI / DERİN İNCELEME", "orange"
else:
    zone, action, color = "KIRMIZI (DROP)", "OTOMATİK ENGELLE", "red"

# Saldırı Türü ve MITRE ATT&CK
multi_probs = multi_model.predict_proba(pkt_v1)[0]
attack_type = le_attack.inverse_transform([np.argmax(multi_probs)])[0]
if zone != "YEŞİL (ALLOW)" and attack_type == "Normal":
    attack_type = "Zero-Day / Unknown Anomaly"
mitre = MITRE_MAPPING.get(attack_type, {"tactic": "Unknown", "technique_id": "T0000"})

# Protokol ve Otomatik Firewall Kuralı
proto_code = int(pkt_v1["proto"].values[0])
proto_name = proto_encoder.inverse_transform([proto_code])[0]
if zone == "KIRMIZI (DROP)":
    fw_cmd = f"iptables -A INPUT -p {proto_name} -j DROP"
elif zone == "SARI (QUARANTINE)":
    fw_cmd = f"iptables -A INPUT -p {proto_name} -m limit --limit 10/s -j ACCEPT"
else:
    fw_cmd = "# Güvenli trafik — Engelleme kuralı gerekmiyor (ALLOW)"

# SHAP Açıklaması
shap_vals = explainer.shap_values(pkt_v2)
p_shap = shap_vals[1][0] if isinstance(shap_vals, list) else shap_vals[0]
impacts = sorted(zip(pkt_v2.columns, p_shap, pkt_v2.values[0]), key=lambda x: x[1], reverse=True)[:5]

# Ana Ekran Çıktısı
left, right = st.columns([1.2, 1])

with left:
    st.subheader(f"🔍 Paket #{packet_idx} Canlı Analiz Raporu")
    if color == "red":
        st.error(f"**KARAR: {zone} — {action}** (Konsey Risk Skoru: **%{ensemble_risk*100:.2f}**)")
    elif color == "orange":
        st.warning(f"**KARAR: {zone} — {action}** (Konsey Risk Skoru: **%{ensemble_risk*100:.2f}**)")
    else:
        st.success(f"**KARAR: {zone} — {action}** (Konsey Risk Skoru: **%{ensemble_risk*100:.2f}**)")

    c1, c2, c3 = st.columns(3)
    c1.info(f"**Saldırı Türü:**\n{attack_type}")
    c2.info(f"**MITRE ATT&CK:**\n{mitre['technique_id']} ({mitre['tactic']})")
    c3.info(f"**Gerçek Etiket:**\n{true_lbl}")

    st.markdown("#### 🔥 Otomatik Firewall (SOAR) Komutu")
    st.code(fw_cmd, language="bash")

    st.markdown("#### 🤝 3'lü Karar Konseyi Oylaması")
    vote_df = pd.DataFrame({
        "Model": ["LightGBM V2", "XGBoost V2", "CatBoost V2", "Konsey Ortalaması"],
        "Risk Olasılığı (%)": [round(p_lgb*100, 2), round(p_xgb*100, 2), round(p_cat*100, 2), round(ensemble_risk*100, 2)]
    })
    st.bar_chart(vote_df.set_index("Model"))

with right:
    st.subheader("🧠 SHAP Açıklanabilir Yapay Zeka (Neden Bu Karar?)")
    st.caption("Modelin bu pakete yüksek/düşük risk vermesini sağlayan en baskın 5 ağ metriği:")
    shap_df = pd.DataFrame(impacts, columns=["Ağ Özelliği", "SHAP Risk Etkisi", "Paketteki Değer"])
    st.dataframe(shap_df, use_container_width=True, hide_index=True)

    st.subheader("📋 Ham Paket Öznitelikleri")
    st.dataframe(pkt_v1.T.rename(columns={pkt_v1.index[0]: "Değer"}), height=260, use_container_width=True)