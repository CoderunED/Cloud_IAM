import streamlit as st
import requests

API_BASE = "http://127.0.0.1:8000"

st.set_page_config(page_title="Cloud IAM Attack Graph Dashboard", layout="wide")

st.title("Cloud IAM Attack Graph Dashboard")

col1, col2, col3 = st.columns([1, 1, 2])

with col1:
    if st.button("Run Scan"):
        with st.spinner("Running scan..."):
            r = requests.post(f"{API_BASE}/scan", timeout=300)
        st.session_state["scan_resp"] = r.json()

with col2:
    if st.button("Refresh Data"):
        st.session_state["refresh"] = True

with col3:
    st.caption("Backend: FastAPI on 127.0.0.1:8000")

# Show scan logs if available
if "scan_resp" in st.session_state:
    resp = st.session_state["scan_resp"]
    if resp.get("status") == "scan_completed":
        st.success("Scan completed.")
    else:
        st.error(f"Scan failed at: {resp.get('failed_step')}")
    with st.expander("Scan Logs"):
        st.json(resp)

# Load findings
findings = {}
paths = {}
report = {}
ai_expl = {}
graph = {}

try:
    findings = requests.get(f"{API_BASE}/findings", timeout=30).json()
    paths = requests.get(f"{API_BASE}/paths", timeout=30).json()
    report = requests.get(f"{API_BASE}/report", timeout=30).json()
    ai_expl = requests.get(f"{API_BASE}/ai-explanations", timeout=30).json()
    graph = requests.get(f"{API_BASE}/graph", timeout=30).json()
except Exception as e:
    st.warning(f"Could not fetch from API yet: {e}")

st.divider()

left, right = st.columns([1, 1])

with left:
    st.subheader("Findings (JSON)")
    st.json(findings)

    st.subheader("Report (Markdown)")
    st.markdown(report.get("report_md", "No report yet."))

with right:
    st.subheader("AI Explanations (Markdown)")
    st.markdown(ai_expl.get("ai_explanations_md", "No AI explanations yet."))

    st.subheader("Graph (Nodes/Edges)")
    st.json(graph)

st.divider()

st.subheader("Top Paths")
st.json(paths)
