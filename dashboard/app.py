"""
WAF Dashboard — real-time visualization of WAF logs and attack statistics.
"""
import os
import time
import requests
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

LOGGING_URL = os.getenv("LOGGING_SERVICE_URL", "http://logging-service:8003")
WAF_URL = os.getenv("WAF_URL", "http://waf-gateway:8000")
REFRESH_INTERVAL = 5  # seconds

st.set_page_config(
    page_title="AI WAF Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    .metric-card { background: #1e1e2e; border-radius: 8px; padding: 16px; }
    .blocked { color: #ff6b6b; }
    .allowed { color: #51cf66; }
</style>
""", unsafe_allow_html=True)


def fetch_stats() -> dict:
    try:
        return requests.get(f"{LOGGING_URL}/logs/stats", timeout=5).json()
    except Exception:
        return {}


def fetch_logs(limit=200, decision=None, attack_type=None, ip=None) -> list:
    try:
        params = {"limit": limit}
        if decision:
            params["decision"] = decision
        if attack_type and attack_type != "All":
            params["attack_type"] = attack_type
        if ip:
            params["ip"] = ip
        return requests.get(f"{LOGGING_URL}/logs", params=params, timeout=5).json()
    except Exception:
        return []


def fetch_waf_status() -> dict:
    try:
        return requests.get(f"{WAF_URL}/_waf/status", timeout=5).json()
    except Exception:
        return {}


def block_ip(ip: str):
    try:
        requests.post(f"{WAF_URL}/_waf/block/{ip}", timeout=5)
        st.success(f"IP {ip} blocked")
    except Exception as e:
        st.error(f"Failed to block IP: {e}")


def unblock_ip(ip: str):
    try:
        requests.delete(f"{WAF_URL}/_waf/block/{ip}", timeout=5)
        st.success(f"IP {ip} unblocked")
    except Exception as e:
        st.error(f"Failed to unblock IP: {e}")


# Sidebar
with st.sidebar:
    st.title("🛡️ AI WAF Control")
    st.divider()

    auto_refresh = st.toggle("Auto Refresh", value=True)
    refresh_rate = st.slider("Refresh interval (s)", 3, 30, REFRESH_INTERVAL)

    st.divider()
    st.subheader("Filters")
    filter_decision = st.selectbox("Decision", ["All", "blocked", "allowed", "rate_limited"])
    filter_attack = st.selectbox("Attack Type", ["All", "normal", "sqli", "xss", "command_injection", "blocked_ip", "rate_limit"])
    filter_ip = st.text_input("Filter by IP", placeholder="e.g. 192.168.1.1")

    st.divider()
    st.subheader("IP Management")
    ip_to_block = st.text_input("Block IP", placeholder="Enter IP address")
    col1, col2 = st.columns(2)
    with col1:
        if st.button("Block", use_container_width=True) and ip_to_block:
            block_ip(ip_to_block)
    with col2:
        if st.button("Unblock", use_container_width=True) and ip_to_block:
            unblock_ip(ip_to_block)

    st.divider()
    waf_status = fetch_waf_status()
    if waf_status:
        st.subheader("WAF Status")
        blocked_ips = waf_status.get("blocked_ips", [])
        st.metric("Blocked IPs", len(blocked_ips))
        if blocked_ips:
            st.write("**Currently Blocked:**")
            for bip in blocked_ips:
                st.code(bip)


# Main content
st.title("🛡️ AI-Powered WAF Dashboard")

stats = fetch_stats()
decision_filter = None if filter_decision == "All" else filter_decision
logs = fetch_logs(
    limit=200,
    decision=decision_filter,
    attack_type=filter_attack if filter_attack != "All" else None,
    ip=filter_ip or None,
)

# KPI Metrics
col1, col2, col3, col4, col5 = st.columns(5)
with col1:
    st.metric("Total Requests", stats.get("total", 0))
with col2:
    st.metric("🔴 Blocked", stats.get("blocked", 0), delta=None)
with col3:
    st.metric("🟢 Allowed", stats.get("allowed", 0))
with col4:
    st.metric("⚠️ Rate Limited", stats.get("rate_limited", 0))
with col5:
    total = stats.get("total", 1) or 1
    block_rate = round(stats.get("blocked", 0) / total * 100, 1)
    st.metric("Block Rate", f"{block_rate}%")

st.divider()

# Charts row
col_left, col_right = st.columns(2)

with col_left:
    st.subheader("Decision Distribution")
    if stats:
        decision_data = {
            "Decision": ["Blocked", "Allowed", "Rate Limited"],
            "Count": [stats.get("blocked", 0), stats.get("allowed", 0), stats.get("rate_limited", 0)],
        }
        fig = px.pie(
            decision_data,
            values="Count",
            names="Decision",
            color_discrete_map={"Blocked": "#ff6b6b", "Allowed": "#51cf66", "Rate Limited": "#ffd43b"},
            hole=0.4,
        )
        fig.update_layout(margin=dict(t=0, b=0), height=300)
        st.plotly_chart(fig, use_container_width=True)

with col_right:
    st.subheader("Attack Type Breakdown")
    attack_data = stats.get("attack_breakdown", {})
    if attack_data:
        df_attacks = pd.DataFrame(
            [{"type": k, "count": v} for k, v in attack_data.items() if k != "normal"]
        )
        if not df_attacks.empty:
            fig2 = px.bar(
                df_attacks,
                x="type",
                y="count",
                color="type",
                color_discrete_sequence=px.colors.qualitative.Bold,
            )
            fig2.update_layout(showlegend=False, margin=dict(t=0, b=0), height=300)
            st.plotly_chart(fig2, use_container_width=True)
        else:
            st.info("No attacks detected yet")

# Timeline chart
if logs:
    df = pd.DataFrame(logs)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"])

    if not df.empty:
        st.subheader("Request Timeline")
        df["minute"] = df["timestamp"].dt.floor("min")
        timeline = df.groupby(["minute", "decision"]).size().reset_index(name="count")
        fig3 = px.line(
            timeline,
            x="minute",
            y="count",
            color="decision",
            color_discrete_map={"blocked": "#ff6b6b", "allowed": "#51cf66", "rate_limited": "#ffd43b"},
        )
        fig3.update_layout(margin=dict(t=0, b=0), height=250)
        st.plotly_chart(fig3, use_container_width=True)

# Top blocked IPs
top_ips = stats.get("top_blocked_ips", [])
if top_ips:
    st.subheader("Top Blocked IPs")
    df_ips = pd.DataFrame(top_ips)
    fig4 = px.bar(df_ips, x="ip", y="count", color_discrete_sequence=["#ff6b6b"])
    fig4.update_layout(margin=dict(t=0, b=0), height=200)
    st.plotly_chart(fig4, use_container_width=True)

# Logs table
st.subheader(f"Request Logs ({len(logs)} entries)")
if logs:
    df_display = pd.DataFrame(logs)[
        ["timestamp", "ip", "method", "endpoint", "decision", "attack_type", "confidence", "status_code"]
    ]
    df_display["confidence"] = df_display["confidence"].apply(lambda x: f"{x:.2%}")

    def color_decision(val):
        colors = {"blocked": "background-color: #3d1515", "allowed": "background-color: #153d15", "rate_limited": "background-color: #3d3d15"}
        return colors.get(val, "")

    styled = df_display.style.applymap(color_decision, subset=["decision"])
    st.dataframe(styled, use_container_width=True, height=400)
else:
    st.info("No logs found. Send some requests through the WAF to see data here.")

# Auto-refresh
if auto_refresh:
    time.sleep(refresh_rate)
    st.rerun()
