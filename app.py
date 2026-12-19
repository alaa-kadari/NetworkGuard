from pathlib import Path
from struct import error as StructError

import streamlit as st
from scapy.error import Scapy_Exception

from networkguard import (
    assets,
    explorer,
    history,
    investigation,
    live,
    ml,
    network,
    overview,
    response,
    rules,
    threats,
)
from networkguard.behavior import behavior_page
from networkguard.capture import analyze_pcap
from networkguard.db import initialize_database
from networkguard.detector import correlate_dns_alerts
from networkguard.engine import analyze
from networkguard.intelligence import device_page, intelligence_page
from networkguard.providers import ip_context
from networkguard.ui import navigation

# ---------- Page Configuration ----------

st.set_page_config(
    page_title="NetworkGuard | Security Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

selected_page, dataset_slot = navigation()

initialize_database()
if selected_page == "Incident History":
    st.title(selected_page)
    history.render()
    st.stop()
if selected_page == "Live Monitoring":
    st.title(selected_page)
    live.page()
    st.stop()
# ---------- Select the capture ----------

capture_folder = Path(__file__).resolve().parent / "captures"
capture_files = sorted(
    list(capture_folder.glob("*.pcap")) + list(capture_folder.glob("*.pcapng"))
)

monitor = st.session_state.get("live_monitor")
options = capture_files.copy()
live_df = None
if monitor is not None:
    live_df, _, _, _ = monitor.snapshot()
    if not live_df.empty:
        options.append(Path(monitor.scope + "-snapshot"))
if not options:
    st.warning("Put a PCAP into captures/ or start a live capture.")
    st.stop()
selected_file = dataset_slot.selectbox(
    "Active dataset", options, format_func=lambda path: path.name
)
is_live = monitor is not None and selected_file == Path(monitor.scope + "-snapshot")
try:
    if is_live:
        df = live_df
        total_packets = len(df)
        st.info(
            "Analyzing a retained live metadata snapshot. Refresh to obtain the next snapshot."
        )
        if st.sidebar.button("Refresh snapshot"):
            st.rerun()
    else:
        df, total_packets = analyze_pcap(
            str(selected_file),
            selected_file.stat().st_size,
            selected_file.stat().st_mtime,
        )
    if df.empty:
        st.warning("No IPv4 packets were found in this dataset.")
        st.stop()
except (OSError, EOFError, ValueError, Scapy_Exception, StructError) as error:
    st.error(f"Could not read the capture: {error}")
    st.stop()

try:
    all_alerts = analyze(df)
except (OSError, ValueError, TypeError) as exc:
    st.warning(
        f"Custom rules could not be loaded: {exc}. Running built-in detection only."
    )
    all_alerts = analyze(df, [])
correlated_dns_alerts = correlate_dns_alerts(all_alerts)

# ---------- Page Navigation ----------

if selected_page != "Overview":
    st.title(selected_page)

    # ---------- Network Analysis ----------

    if selected_page == "Threat Intelligence":
        intelligence_page(df, all_alerts, correlated_dns_alerts, selected_file.name)

    elif selected_page == "Network Topology":
        assets.topology_page(df)
    elif selected_page == "Asset Inventory":
        assets.asset_page(df, all_alerts)
    elif selected_page == "ML Anomalies":
        ml.page(df)
    elif selected_page == "Custom Rules":
        rules.page(df)
    elif selected_page == "Response Center":
        response.page(all_alerts, monitor.scope if is_live else selected_file.name)

    elif selected_page == "My Device":
        device_page(df, selected_file.name)

    elif selected_page in ("IP Reputation", "GeoIP Map"):
        ip_context(df, all_alerts, selected_page == "GeoIP Map")

    elif selected_page == "Behavioral Analysis":
        behavior_page(df)

    elif selected_page == "Network Analysis":
        network.render(df)
    elif selected_page == "Threat Detection":
        threats.render(all_alerts, correlated_dns_alerts)
    elif selected_page == "Alert Investigation":
        investigation.render(all_alerts, selected_file)
    elif selected_page == "PCAP Explorer":
        explorer.render(df)
else:
    overview.render(df, total_packets, all_alerts, selected_file)
