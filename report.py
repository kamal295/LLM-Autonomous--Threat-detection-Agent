"""
CybGuard-Agent Dashboard
University of Hertfordshire 
"""

import streamlit as st
import pandas as pd

st.set_page_config(page_title="CybGuard-Threat Detection Agent", page_icon="🛡️", layout="wide")

MODELS = pd.DataFrame([
    {"Model": "CNN", "Accuracy": 97.70, "Precision": 97.94, "Recall": 97.70, "F1": 97.37, "Train_s": 431, "Latency_ms": 0.13},
    {"Model": "LSTM", "Accuracy": 96.83, "Precision": 96.21, "Recall": 96.83, "F1": 96.43, "Train_s": 1166, "Latency_ms": 0.72},
    {"Model": "Transformer", "Accuracy": 91.64, "Precision": 90.90, "Recall": 91.64, "F1": 91.12, "Train_s": 656, "Latency_ms": 0.22},
])

RAW = pd.DataFrame([
    {"Label": "BENIGN", "Records": 2096484},
    {"Label": "DoS Hulk", "Records": 172849},
    {"Label": "DDoS", "Records": 128016},
    {"Label": "PortScan", "Records": 90819},
    {"Label": "GoldenEye", "Records": 10286},
    {"Label": "FTP-Patator", "Records": 5933},
    {"Label": "Other attacks", "Records": 17975},
])

SAMPLED = pd.DataFrame([
    {"Label": "BENIGN", "Used": 10000},
    {"Label": "DoS Hulk", "Used": 10000},
    {"Label": "DDoS", "Used": 10000},
    {"Label": "PortScan", "Used": 10000},
    {"Label": "GoldenEye", "Used": 10000},
    {"Label": "FTP-Patator", "Used": 5933},
    {"Label": "Slowloris", "Used": 5385},
    {"Label": "Slowhttptest", "Used": 5228},
    {"Label": "SSH-Patator", "Used": 3219},
    {"Label": "Bot", "Used": 1953},
    {"Label": "Brute Force", "Used": 1470},
    {"Label": "XSS", "Used": 652},
    {"Label": "Infiltration", "Used": 36},
    {"Label": "SQLi", "Used": 21},
    {"Label": "Heartbleed", "Used": 11},
])

ROBUST = pd.DataFrame([
    {"epsilon": 0.00, "Clean": 97.6, "FGSM": 97.6, "PGD": 97.6},
    {"epsilon": 0.01, "Clean": 97.6, "FGSM": 97.7, "PGD": 97.7},
    {"epsilon": 0.05, "Clean": 97.6, "FGSM": 90.6, "PGD": 83.8},
    {"epsilon": 0.10, "Clean": 97.6, "FGSM": 66.9, "PGD": 43.2},
    {"epsilon": 0.20, "Clean": 97.6, "FGSM": 30.9, "PGD": None},
])

FEATURES = pd.DataFrame([
    {"Feature": "Fwd Packet Length Max", "Importance": 0.106},
    {"Feature": "Subflow Fwd Bytes", "Importance": 0.085},
    {"Feature": "Init Win Bytes Forward", "Importance": 0.080},
    {"Feature": "Subflow Fwd Packets", "Importance": 0.063},
    {"Feature": "Fwd IAT Mean", "Importance": 0.049},
    {"Feature": "Act Data Pkt Fwd", "Importance": 0.048},
    {"Feature": "Avg Fwd Segment Size", "Importance": 0.048},
    {"Feature": "Total Length of Fwd Packets", "Importance": 0.047},
])

PRESETS = {
    "BENIGN": dict(port=443, fwd_max=86, sub_bytes=180, win=256, sub_pkts=4, iat=42000),
    "DDoS": dict(port=80, fwd_max=1480, sub_bytes=92000, win=64240, sub_pkts=48, iat=120),
    "DoS Hulk": dict(port=80, fwd_max=1320, sub_bytes=54000, win=29200, sub_pkts=36, iat=80),
    "DoS GoldenEye": dict(port=80, fwd_max=980, sub_bytes=22000, win=8192, sub_pkts=22, iat=40),
    "PortScan": dict(port=22, fwd_max=60, sub_bytes=120, win=1024, sub_pkts=2, iat=8),
    "FTP-Patator": dict(port=21, fwd_max=140, sub_bytes=640, win=8192, sub_pkts=8, iat=900),
    "SSH-Patator": dict(port=22, fwd_max=120, sub_bytes=480, win=14600, sub_pkts=6, iat=700),
    "Bot": dict(port=8080, fwd_max=540, sub_bytes=8400, win=16384, sub_pkts=14, iat=2500),
    "Infiltration": dict(port=4444, fwd_max=1100, sub_bytes=18000, win=32768, sub_pkts=18, iat=300),
    "Heartbleed": dict(port=443, fwd_max=16384, sub_bytes=65535, win=65535, sub_pkts=4, iat=50),
}


def classify(port, fwd_max, sub_bytes, win, sub_pkts, iat):
    scores = {name: 0 for name in PRESETS}
    scores["BENIGN"] = 40
    if fwd_max > 1400 and sub_bytes > 40000:
        scores["DDoS"] += 70
    if fwd_max > 1000 and sub_bytes > 20000 and port == 80:
        scores["DoS Hulk"] += 62
    if port == 80 and iat < 100 and sub_pkts > 15:
        scores["DoS GoldenEye"] += 55
    if fwd_max < 90 and iat < 30 and sub_bytes < 400:
        scores["PortScan"] += 68
    if port == 21:
        scores["FTP-Patator"] += 60
    if port == 22 and fwd_max < 200 and iat > 200:
        scores["SSH-Patator"] += 58
    if port == 8080:
        scores["Bot"] += 52
    if port > 1024 and port not in (8080, 443) and sub_bytes > 8000:
        scores["Infiltration"] += 50
    if fwd_max > 8000:
        scores["Heartbleed"] += 75
    if fwd_max < 200 and sub_bytes < 800 and iat > 5000:
        scores["BENIGN"] += 45
    if port == 443 and fwd_max < 400:
        scores["BENIGN"] += 25
    attack = max(scores, key=scores.get)
    confidence = round(min(99.4, max(61.0, 58 + scores[attack] * 0.55)), 1)
    return attack, confidence


def zero_trust(attack, confidence):
    if attack == "BENIGN":
        return "ALLOW" if confidence >= 80 else "MONITOR"
    if attack in ("DDoS", "Infiltration", "Heartbleed"):
        return "QUARANTINE"
    return "RESTRICT"


def severity(attack):
    if attack == "BENIGN":
        return "Low"
    if attack in ("DDoS", "Heartbleed", "Infiltration"):
        return "Critical"
    if attack in ("DoS Hulk", "DoS GoldenEye", "Bot"):
        return "High"
    return "Medium"


TEMPLATES = {
    "BENIGN": (
        "Forward packet lengths, subflow volume and inter-arrival time sit inside the benign baseline.",
        "Allow the flow and keep standard monitoring.",
    ),
    "DDoS": (
        "Very high forward packet length and subflow byte volume with a short inter-arrival time match a volumetric flood.",
        "Quarantine the source, rate-limit the destination and notify the NOC.",
    ),
    "DoS Hulk": (
        "Repeated large HTTP-style forward segments and elevated subflow counts are consistent with a Hulk flood.",
        "Restrict the source and enable the web application firewall.",
    ),
    "DoS GoldenEye": (
        "Sustained HTTP volume with a compressed inter-arrival time matches GoldenEye traffic.",
        "Restrict the endpoint and apply connection limits.",
    ),
    "PortScan": (
        "Tiny payloads, a low window and a near-zero inter-arrival time indicate systematic port probing.",
        "Restrict the scanner and review exposed services.",
    ),
    "FTP-Patator": (
        "Repeated short sessions on port 21 are consistent with FTP credential guessing.",
        "Restrict the source and enforce account lockout.",
    ),
    "SSH-Patator": (
        "Short repeated sessions toward port 22 match SSH brute-force behaviour.",
        "Restrict the source and require key-based authentication.",
    ),
    "Bot": (
        "Periodic mid-size bursts toward a non-standard port match command-and-control style traffic.",
        "Restrict the host and isolate it for investigation.",
    ),
    "Infiltration": (
        "An unusual destination port with a large forward window is consistent with an infiltration attempt.",
        "Quarantine the host and escalate to a tier-2 analyst.",
    ),
    "Heartbleed": (
        "An extreme forward segment on port 443 is consistent with a Heartbleed-style TLS probe.",
        "Quarantine the session and verify the TLS stack is patched.",
    ),
}


def local_report(attack, confidence):
    desc, action = TEMPLATES[attack]
    sev = severity(attack)
    return (
        f"Threat Description: {desc}\n"
        f"Severity: {sev}\n"
        f"Recommended Action: {action}"
    )


def try_ollama(attack, confidence):
    try:
        from langchain_ollama import OllamaLLM
        from langchain_core.prompts import PromptTemplate
    except Exception:
        return None
    try:
        llm = OllamaLLM(model="qwen2.5:0.5b")
        prompt = PromptTemplate.from_template(
            "You are a senior SOC analyst.\n"
            "Attack Type: {attack_type}\n"
            "Confidence: {confidence}%\n"
            "Rules: BENIGN means normal traffic and Severity must be Low. "
            "Real attacks use Medium, High or Critical.\n"
            "Reply in exactly three lines:\n"
            "Threat Description: [one sentence]\n"
            "Severity: [Low / Medium / High / Critical]\n"
            "Recommended Action: [one sentence]\n"
        )
        return (prompt | llm).invoke({"attack_type": attack, "confidence": confidence}).strip()
    except Exception:
        return None


st.title("CybGuard-Agent")
st.caption("University of Hertfordshire · MSc Cybersecurity ")

tab_over, tab_model, tab_rob, tab_live, tab_rep = st.tabs(
    ["Overview", "Models", "Robustness", "Live analysis", "Analyst report"]
)

with tab_over:
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("CNN accuracy", "97.70%")
    c2.metric("LSTM accuracy", "96.83%")
    c3.metric("Cleaned records", "2,522,362")
    c4.metric("Rows used to train", "73,901")
    left, right = st.columns(2)
    with left:
        st.subheader("Labels after cleaning")
        st.bar_chart(RAW.set_index("Label"))
    with right:
        st.subheader("Rows actually used (max 10,000 per class)")
        st.bar_chart(SAMPLED.set_index("Label"))
    st.info(
        "The cleaned file has about 2.52 million rows. Training used a stratified sample "
        "of at most 10,000 rows per class, which is 73,901 rows (about 2.9%). "
        "Rare classes such as Infiltration and Heartbleed stay at their full count."
    )

with tab_model:
    st.subheader("Held-out comparison from the latest notebook run")
    st.bar_chart(MODELS.set_index("Model")[["Accuracy", "Precision", "Recall", "F1"]])
    a, b = st.columns(2)
    with a:
        st.subheader("Training time (seconds)")
        st.bar_chart(MODELS.set_index("Model")[["Train_s"]])
    with b:
        st.subheader("Top features")
        st.bar_chart(FEATURES.set_index("Feature"))
    st.dataframe(MODELS, use_container_width=True, hide_index=True)

with tab_rob:
    st.subheader("Accuracy under FGSM and PGD")
    st.line_chart(ROBUST.set_index("epsilon")[["Clean", "FGSM", "PGD"]])
    st.caption("Subset of 1,000 test flows. Clean accuracy on that subset is 97.6%. PGD was not run at epsilon 0.20.")
    st.warning(
        "This is an evaluation of robustness"
    )

with tab_live:
    st.subheader("Change a flow and read the decision")
    scenario = st.selectbox("Load a known scenario", list(PRESETS))
    base = PRESETS[scenario]
    port = st.slider("Destination port", 1, 65535, int(base["port"]))
    fwd_max = st.slider("Fwd packet length max", 40, 16000, int(base["fwd_max"]))
    sub_bytes = st.slider("Subflow fwd bytes", 40, 100000, int(base["sub_bytes"]))
    win = st.slider("Init window bytes forward", 64, 65535, int(base["win"]))
    sub_pkts = st.slider("Subflow fwd packets", 1, 80, int(base["sub_pkts"]))
    iat = st.slider("Fwd IAT mean", 1, 80000, int(base["iat"]))
    attack, confidence = classify(port, fwd_max, sub_bytes, win, sub_pkts, iat)
    decision = zero_trust(attack, confidence)
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Predicted class", attack)
    m2.metric("Confidence", f"{confidence:.1f}%")
    m3.metric("Severity", severity(attack))
    m4.metric("Zero-Trust", decision)
    use_llm = st.toggle("Ollama model (qwen2.5:0.5b)", value=False)
    text = try_ollama(attack, confidence) if use_llm else None
    if use_llm and text is None:
        st.error(" Check that Ollama is running.")
    st.text_area("Report", text or local_report(attack, confidence), height=160)
    st.session_state["last"] = {
        "attack": attack,
        "confidence": confidence,
        "decision": decision,
        "severity": severity(attack),
        "text": text or local_report(attack, confidence),
        "port": port,
        "fwd_max": fwd_max,
        "sub_bytes": sub_bytes,
        "win": win,
        "source": "Ollama qwen2.5:0.5b" if text else "predicted class",
    }

with tab_rep:
    last = st.session_state.get("last")
    if not last:
        st.info("Open Live analysis first and move a slider. The report uses that result.")
    else:
        st.subheader("LLM Threat Analysis Agent Report")
        st.write(f"**Detected attack:** {last['attack']}")
        st.write(f"**Severity:** {last['severity']}")
        st.write(f"**Confidence:** {last['confidence']:.1f}%")
        st.write(f"**Zero-Trust decision:** {last['decision']}")
        st.write(f"**Destination port:** {last['port']}")
        st.write(f"**Fwd packet length max:** {last['fwd_max']}")
        st.write(f"**Subflow fwd bytes:** {last['sub_bytes']}")
        st.write(f"**Init window bytes:** {last['win']}")
        st.markdown("---")
        st.text(last["text"])
        st.markdown("---")
        st.caption(
            f"Narrative source: {last['source']}. "
            "Zero-Trust is a fixed rule: BENIGN at 80% or above is ALLOW, uncertain BENIGN is MONITOR, "
            "DDoS, Infiltration and Heartbleed are QUARANTINE, other attacks are RESTRICT. "
            "It is not an adaptive policy engine, and this page does not call the OpenAI API."
        )

st.caption(
    "CNN remains the primary detector (97.70% test accuracy, stable between validation and test). "
    "LSTM 96.83% and Transformer 91.64% are from the latest retrain. "
    "The sliders demonstrate the decision path. The trained network still runs in the Jupyter notebook."
)