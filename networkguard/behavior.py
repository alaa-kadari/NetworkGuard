from collections import Counter

import pandas as pd
import streamlit as st

from networkguard.export import csv_bytes


def behavior_findings(packets, fanout=12, repeats=6, factor=5):
    """Independent review candidates. Keep one strongest window per source and rule."""
    rows = []
    data = packets[
        ["Time", "Source IP", "Destination IP", "TCP SYN", "Destination Port"]
    ].copy()
    data["Time"] = pd.to_numeric(data["Time"], errors="coerce")
    data = (
        data[data["Time"].between(0, 9223372036)]
        .dropna(subset=["Source IP", "Destination IP"])
        .sort_values("Time")
    )

    def emit(name, src, dst, start, end, evidence, review):
        rows.append(
            {
                "Pattern": name,
                "Source IP": src,
                "Destination": dst,
                "Start UTC": pd.to_datetime(start, unit="s", utc=True),
                "End UTC": pd.to_datetime(end, unit="s", utc=True),
                "Evidence": evidence,
                "Review": review,
            }
        )

    for src, group in data.groupby("Source IP"):
        if len(group) < min(fanout, 30):
            continue
        t = group["Time"].to_numpy()
        dst = group["Destination IP"].to_numpy()
        active = Counter()
        left = best = 0
        for i, target in enumerate(dst):
            active[target] += 1
            while t[i] - t[left] > 10:
                old = dst[left]
                active[old] -= 1
                if not active[old]:
                    del active[old]
                left += 1
            if len(active) > best:
                best, first, last = len(active), t[left], t[i]
        if best >= fanout:
            emit(
                "Destination fan-out",
                src,
                "Multiple",
                first,
                last,
                f"{best} destination IPs within 10 seconds",
                "Check browser traffic, resolvers and authorized discovery tools.",
            )
        buckets = (group["Time"] // 5).astype("int64").value_counts().sort_index()
        # Require six consecutive occupied reference bins to avoid sparse-baseline spikes.
        median = buckets.shift(1).rolling(6).median()
        ratio = (
            (buckets / median)
            .where((buckets.index.to_series().diff(6) == 6) & (buckets >= 30))
            .dropna()
        )
        if not ratio.empty and ratio.max() >= factor:
            k = ratio.idxmax()
            sample = group[(group["Time"] // 5) == k]
            emit(
                "Traffic burst",
                src,
                "All destinations",
                sample["Time"].min(),
                sample["Time"].max(),
                f"{buckets[k]} packets in 5 s · {ratio[k]:.1f}× prior 30 s median ({median[k]:g} per 5 s)",
                "Compare with scheduled backups, updates and file transfers.",
            )
    syn = data[data["TCP SYN"].eq(True)].dropna(subset=["Destination Port"])
    for (src, dst, port), group in syn.groupby(
        ["Source IP", "Destination IP", "Destination Port"]
    ):
        if len(group) < repeats:
            continue
        times = group["Time"].drop_duplicates()
        gaps = times.diff().dropna()
        if (
            len(times) >= repeats
            and gaps.mean() >= 2
            and gaps.std(ddof=0) <= gaps.mean() * 0.15
        ):
            emit(
                "Periodic TCP attempts",
                src,
                f"{dst}:{int(port)}",
                times.iloc[0],
                times.iloc[-1],
                f"{len(times)} SYN times · mean gap {gaps.mean():.2f} s · variation {gaps.std(ddof=0) / gaps.mean():.1%}",
                "Check polling, keepalives and retries against endpoint logs.",
            )
    return pd.DataFrame(rows)


def behavior_page(packets):
    st.caption(
        "Offline analysis · These patterns are separate from rule-based alerts and incident counts."
    )
    settings = st.session_state.get("ng_behavior_settings", (12, 6, 5))
    with st.expander("Detection settings and methods"):
        fanout = st.slider("Distinct destinations in 10 seconds", 5, 50, settings[0])
        repeats = st.slider("Minimum TCP connection attempts", 4, 20, settings[1])
        factor = st.slider("Burst multiplier", 3, 15, settings[2])
        st.write(
            "Fan-out uses a rolling window. Bursts require at least 30 packets in a fixed "
            "5-second interval and six preceding active intervals. The baseline is their median. "
            "Periodic TCP attempts share a source, destination and port, with a mean gap of at least "
            "2 seconds and a standard deviation at most 15% of that mean."
        )
    st.session_state["ng_behavior_settings"] = (fanout, repeats, factor)
    results = behavior_findings(packets, fanout, repeats, factor)
    if results.empty:
        st.info(
            "No patterns met these thresholds. Short captures may lack enough baseline data."
        )
        return
    a, b, c = st.columns(3)
    a.metric("Findings", len(results))
    b.metric("Sources", results["Source IP"].nunique())
    c.metric("Pattern types", results["Pattern"].nunique())
    st.markdown("#### Review findings")
    selected = st.selectbox(
        "Source IP", ["All sources", *sorted(results["Source IP"].unique())]
    )
    if selected != "All sources":
        results = results[results["Source IP"] == selected]
    results = results.sort_values("Start UTC", ascending=False)
    st.dataframe(results.drop(columns="Review"), hide_index=True, width="stretch")
    focus = st.selectbox(
        "Inspect evidence",
        results.index.tolist(),
        format_func=lambda i: " · ".join(
            results.loc[i, ["Pattern", "Source IP", "Destination"]]
        ),
    )
    row = results.loc[focus]
    st.info(row["Evidence"])
    st.write(row["Review"])
    st.download_button(
        "Download behavior findings",
        csv_bytes(results),
        "networkguard_behavior.csv",
        "text/csv",
        key="ng_behavior_export",
    )
