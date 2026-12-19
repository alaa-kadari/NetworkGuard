import time

import pandas as pd
import streamlit as st

from networkguard.attack import ATTACK_RULES
from networkguard.behavior import behavior_findings
from networkguard.export import csv_bytes
from networkguard.reports import intelligence_pdf
from networkguard.triage import local_candidates, rank_sources


def device_page(packets, capture):
    st.caption(
        "Local analysis · Only private IPv4 addresses observed in this capture are listed."
    )
    candidates = local_candidates(packets)
    if candidates.empty:
        st.info(
            "No private IPv4 addresses found. This capture cannot suggest a local computer."
        )
        return
    lead = candidates.iloc[0]
    n = int(lead["Client signals"])
    tied = int(candidates["Client signals"].eq(n).sum()) > 1
    a, b, c = st.columns(3)
    a.metric("Private addresses", len(candidates))
    b.metric("Suggested IP", "Uncertain" if tied or n < 2 else lead["Private IP"])
    c.metric("Confidence", "Moderate" if n >= 3 and not tied else "Low")
    if tied or n < 2:
        st.info(
            "Several devices look alike or there is too little evidence to choose one."
        )
    else:
        st.info(
            f"{lead['Private IP']} shows {n} of 4 client signals. "
            "A router, virtual machine or another client could also match."
        )
    st.caption(
        "One signal each for two-way traffic, initiating TCP, sending DNS queries "
        "and contacting at least three IPs. This heuristic cannot prove ownership."
    )
    st.dataframe(candidates, hide_index=True, width="stretch")
    st.markdown("#### Compare with Windows")
    st.write(
        "Run ipconfig on the capture computer. Check the IPv4 address of the active adapter. "
        "Addresses can change, especially in older captures."
    )
    typed = st.text_input(
        "Local IPv4 address (optional)", key="local_" + capture
    ).strip()
    if typed:
        if typed in candidates["Private IP"].values:
            st.success("This private address appears in the capture.")
        else:
            st.warning("No matching private IPv4 address in this capture.")
    host = st.selectbox(
        "Inspect local traffic",
        candidates["Private IP"].tolist(),
        index=int(candidates.index[candidates["Private IP"] == typed][0])
        if typed in candidates["Private IP"].values
        else 0,
    )
    tx = packets.loc[packets["Source IP"] == host, "Destination IP"].value_counts()
    rx = packets.loc[packets["Destination IP"] == host, "Source IP"].value_counts()
    peers = (
        pd.concat([tx.rename("Sent"), rx.rename("Received")], axis=1)
        .fillna(0)
        .astype(int)
    )
    peers["Packets"] = peers.sum(axis=1)
    st.dataframe(
        peers.sort_values("Packets", ascending=False)
        .head(15)
        .rename_axis("Peer")
        .reset_index(),
        hide_index=True,
        width="stretch",
    )


def intelligence_page(packets, alerts, correlations, capture):
    settings = st.session_state.get("ng_behavior_settings", (12, 6, 5))
    patterns = behavior_findings(packets, *settings)
    table = rank_sources(
        packets,
        alerts,
        patterns,
        correlations,
        st.session_state.get("ng_lookups", {}),
        time.time(),
    )
    st.caption(
        "Investigation priorities for this capture · Scores are heuristic. "
        "Only existing session lookups are used. No automatic external requests."
    )
    a, b, c, d = st.columns(4)
    a.metric("Source IPs", len(table))
    b.metric("Critical", int(table.Score.ge(75).sum()))
    c.metric("High", int(table.Priority.eq("High").sum()))
    d.metric(
        "Alerts + behavior", int(((table.Alerts > 0) & (table.Findings > 0)).sum())
    )
    with st.expander("How the score works"):
        st.write(
            "Highest alert severity gives 75, 50, 25 or 10 points for Critical, High, Medium or Low. "
            "Each extra distinct rule adds 5 points up to 10. Each distinct behavioral pattern adds "
            "10 points up to 20. A traffic burst adds nothing when high traffic is already flagged. "
            "A cached AbuseIPDB score contributes 15% rounded to whole points. Total capped at 100."
        )
        st.write(
            "Critical starts at 75, High at 50, Medium at 25 and Low at 1. "
            "Zero means unscored. Unchecked reputation adds zero. Geography, MITRE labels "
            "and DNS correlations provide context only. Events may occur at different times."
        )
        st.caption(
            f"Current behavior settings · {settings[0]} destinations · "
            f"{settings[1]} TCP attempts · {settings[2]}× burst threshold"
        )
    chosen = st.selectbox(
        "Priority filter", ["All", "Critical", "High", "Medium", "Low", "Unscored"]
    )
    subset = table if chosen == "All" else table[table.Priority == chosen]
    if subset.empty:
        st.info("No matching sources.")
        return
    st.dataframe(
        subset.iloc[:, :10],
        hide_index=True,
        width="stretch",
        column_config={
            "Score": st.column_config.ProgressColumn(
                "Score", min_value=0, max_value=100, format="%d"
            )
        },
    )
    st.download_button(
        "Export filtered intelligence CSV",
        csv_bytes(subset),
        "networkguard_intelligence.csv",
        "text/csv",
        key="intel_csv",
    )
    st.download_button(
        "Download intelligence PDF",
        intelligence_pdf(subset, capture, chosen, settings),
        "networkguard_intelligence.pdf",
        "application/pdf",
        key="intel_pdf",
    )
    ip = st.selectbox(
        "Investigate source", subset["Source IP"].tolist(), key="intel_ip"
    )
    row = subset[subset["Source IP"] == ip].iloc[0]
    with st.container(border=True):
        st.markdown(f"#### {ip} · {row.Priority} · {row.Score}/100")
        st.caption(
            f"Severity +{row['Severity points']}   ·   Extra rules +{row['Additional rules']}   ·   "
            f"Behavior +{row['Behavior points']}   ·   Reputation +{row['Reputation points']}"
        )
        st.text(
            f"Country: {row.Country}   |   ISP: {row.ISP}   |   AbuseIPDB: {row.AbuseIPDB}"
        )
        if row.Alerts:
            st.markdown("**Detection evidence**")
            evidence = alerts[alerts["Source IP"] == ip]
            cols = [
                "Alert",
                "Severity",
                "Target IP",
                "Start time",
                "End time",
                "Details",
            ]
            st.dataframe(
                evidence[[x for x in cols if x in evidence]],
                width="stretch",
                hide_index=True,
            )
            for name in evidence["Alert"].unique():
                if name in ATTACK_RULES:
                    rule = ATTACK_RULES[name]
                    st.markdown(
                        f"Candidate [{rule['ID']} · {rule['Technique']}]({rule['Reference']})"
                    )
        if row.Findings:
            st.markdown("**Behavioral evidence**")
            st.dataframe(
                patterns[patterns["Source IP"] == ip], hide_index=True, width="stretch"
            )
        if row["DNS correlation"]:
            st.markdown("**Correlated DNS evidence**")
            st.dataframe(
                correlations[correlations["Source IP"] == ip],
                hide_index=True,
                width="stretch",
            )
        if not row.Alerts and not row.Findings:
            st.caption("No local rule or behavioral evidence for this source.")
