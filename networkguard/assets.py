from networkguard.export import csv_bytes

"""Passive inventory and an interactive graph of observed IP conversations."""

from ipaddress import ip_address, ip_network

import pandas as pd
import streamlit as st

PRIVATE = tuple(
    ip_network(c) for c in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def address_type(value):
    addr = ip_address(value)
    if any(addr in c for c in PRIVATE):
        return "Private"
    if addr.is_global and not (addr.is_multicast or addr.is_reserved):
        return "Public"
    return "Special"


def inventory(df):
    outgoing = df.groupby("Source IP")
    incoming = df.groupby("Destination IP")
    ip_list = sorted(set(outgoing.groups) | set(incoming.groups))
    rows = []
    for ip in ip_list:
        tx = outgoing.get_group(ip) if ip in outgoing.groups else df.iloc[:0]
        rx = incoming.get_group(ip) if ip in incoming.groups else df.iloc[:0]
        seen = pd.concat([tx["Time"], rx["Time"]])
        rows.append(
            {
                "IP": ip,
                "Address type": address_type(ip),
                "Sent": len(tx),
                "Received": len(rx),
                "Bytes sent": int(tx["Length (bytes)"].sum()),
                "Bytes received": int(rx["Length (bytes)"].sum()),
                "Peers": len(set(tx["Destination IP"]) | set(rx["Source IP"])),
                "First seen": pd.to_datetime(seen.min(), unit="s", utc=True),
                "Last seen": pd.to_datetime(seen.max(), unit="s", utc=True),
            }
        )
    return pd.DataFrame(rows)


def links(df, focus=None, limit=30):
    if focus:
        df = df[(df["Source IP"] == focus) | (df["Destination IP"] == focus)]
    edges = (
        df.groupby(["Source IP", "Destination IP"])
        .agg(Packets=("Time", "size"), Bytes=("Length (bytes)", "sum"))
        .reset_index()
    )
    return edges.sort_values(
        ["Packets", "Source IP", "Destination IP"], ascending=[False, True, True]
    ).head(limit)


def asset_page(df, alerts):
    table = inventory(df)
    counts = (
        alerts["Source IP"].value_counts() if not alerts.empty else pd.Series(dtype=int)
    )
    table["Alerts"] = table["IP"].map(counts).fillna(0).astype(int)
    a, b, c = st.columns(3)
    a.metric("Observed addresses", len(table))
    b.metric("Private", int(table["Address type"].eq("Private").sum()))
    c.metric("Public", int(table["Address type"].eq("Public").sum()))
    st.caption(
        "Automatically discovered from packet endpoints. NAT, DHCP and shared addresses may represent different devices over time. No network scan is performed."
    )
    scope = st.selectbox("Address class", ["All", "Private", "Public", "Special"])
    if scope != "All":
        table = table[table["Address type"] == scope]
    st.dataframe(
        table.sort_values(["Alerts", "Sent"], ascending=False),
        hide_index=True,
        width="stretch",
    )
    st.download_button(
        "Export inventory",
        csv_bytes(table),
        "networkguard-assets.csv",
        "text/csv",
    )
    if not table.empty:
        focus = st.selectbox("Inspect asset", table["IP"].tolist())
        st.dataframe(links(df, focus), hide_index=True, width="stretch")


def flow_chart(edges):
    """Keep each endpoint on its own row, even when an IP has both roles."""
    import altair as alt

    source, dest = "Source IP", "Destination IP"
    sources = (
        edges.groupby(source)["Packets"]
        .sum()
        .sort_values(ascending=False)
        .index.tolist()
    )
    targets = (
        edges.assign(rank=edges[source].map(dict(zip(sources, range(len(sources))))))
        .sort_values(["rank", "Packets"], ascending=[True, False])[dest]
        .unique()
        .tolist()
    )
    rows = max(len(sources), len(targets))
    positions = {}
    nodes = []
    for side, ips in [(source, sources), (dest, targets)]:
        positions[side] = {ip: (i + 0.5) / len(ips) for i, ip in enumerate(ips)}
        for ip in ips:
            subset = edges[edges[side] == ip]
            nodes.append(
                {
                    "IP": ip,
                    "Role": side,
                    "Class": address_type(ip),
                    "Packets": int(subset.Packets.sum()),
                    "Links": len(subset),
                    "x": 0 if side == source else 1,
                    "y": positions[side][ip],
                }
            )
    data = edges.copy()
    data["start"] = data[source].map(positions[source])
    data["end"] = data[dest].map(positions[dest])
    data["left"], data["right"] = 0, 1
    xscale = alt.Scale(domain=[-0.36, 1.36], nice=False)
    yscale = alt.Scale(domain=[1, 0], nice=False)
    hover = alt.selection_point(
        on="pointerover", clear="pointerout", fields=[source, dest]
    )
    lines = (
        alt.Chart(data)
        .mark_rule(color="#55c4fc", strokeCap="round")
        .encode(
            x=alt.X("left:Q", axis=None, scale=xscale),
            x2="right:Q",
            y=alt.Y("start:Q", axis=None, scale=yscale),
            y2="end:Q",
            opacity=alt.condition(hover, alt.value(0.66), alt.value(0.12)),
            size=alt.Size(
                "Packets:Q", scale=alt.Scale(type="sqrt", range=[2, 11]), legend=None
            ),
            tooltip=[source, dest, "Packets:Q", "Bytes:Q"],
        )
        .add_params(hover)
    )
    base = alt.Chart(pd.DataFrame(nodes)).encode(
        x=alt.X("x:Q", axis=None, scale=xscale),
        y=alt.Y("y:Q", axis=None, scale=yscale),
        tooltip=["IP:N", "Role:N", "Class:N", "Packets:Q", "Links:Q"],
    )
    dots = base.mark_circle(
        size=185, stroke="#0b1120", strokeWidth=2, opacity=1
    ).encode(
        color=alt.Color(
            "Class:N",
            scale=alt.Scale(
                domain=["Private", "Public", "Special"],
                range=["#2dd4bf", "#38bdf8", "#b39afa"],
            ),
            legend=alt.Legend(
                orient="top", title=None, labelFontSize=13, symbolSize=115
            ),
        )
    )
    labels = [
        base.transform_filter(alt.datum.Role == role)
        .mark_text(
            align=alignment, dx=offset, fontSize=13, fontWeight=500, color="#dce9f8"
        )
        .encode(text="IP:N")
        for role, alignment, offset in [(source, "right", -13), (dest, "left", 13)]
    ]
    return (
        alt.layer(lines, dots, *labels)
        .properties(height=max(265, rows * 28))
        .configure_view(stroke=None)
    )


def topology_page(df):
    st.caption(
        "Traffic flows from sources on the left to destinations on the right. An address can appear on both sides."
    )
    ips = sorted(set(df["Source IP"]) | set(df["Destination IP"]), key=ip_address)
    left, right = st.columns([2, 1])
    focus = left.selectbox("Focus address", ["All visible traffic", *ips])
    limit = right.slider("Maximum conversation links", 5, 40, 15)
    edges = links(df, None if focus == "All visible traffic" else focus, limit)
    packets = int(edges.Packets.sum())
    with st.container(border=True):
        st.markdown(f"#### {len(edges)} connections · {packets:,} packets")
        st.caption(
            f"{packets / len(df):.1%} of analyzed IPv4 packets shown. Thicker lines carry more packets. Hover for counts and bytes."
        )
        st.altair_chart(flow_chart(edges), width="stretch", theme=None)
    st.markdown("#### Conversation details")
    st.dataframe(edges, hide_index=True, width="stretch")
