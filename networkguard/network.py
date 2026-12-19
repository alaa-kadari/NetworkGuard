import altair as alt
import pandas as pd
import streamlit as st


def ranked(frame, category, color, total):
    data = frame.copy()
    data["Share"] = data["Packets"] / total
    base = alt.Chart(data).encode(
        y=alt.Y(
            f"{category}:N",
            sort="-x",
            title=None,
            axis=alt.Axis(labelFontSize=13, labelLimit=150),
        ),
        x=alt.X(
            "Packets:Q",
            axis=alt.Axis(title="Packets", tickMinStep=1, tickCount=4),
            scale=alt.Scale(domain=[0, int(data.Packets.max() * 1.28) + 1]),
        ),
        tooltip=[category, "Packets:Q", alt.Tooltip("Share:Q", format=".1%")],
    )
    chart = base.mark_bar(color=color, cornerRadiusEnd=5, size=16) + base.mark_text(
        align="left", dx=6, fontSize=13, color="#d7ebfa"
    ).encode(text=alt.Text("Packets:Q", format=","))
    st.altair_chart(
        chart.properties(height=max(130, 32 * len(data)))
        .configure_axis(
            gridColor="#27364a",
            domain=False,
            labelColor="#c6d6eb",
            titleColor="#abbdd6",
        )
        .configure_view(stroke=None),
        width="stretch",
        theme=None,
    )


def render(df):

    st.caption("Analyze network traffic and communication patterns.")

    # Protocol Distribution and Top Source IPs
    left, right = st.columns([1, 1.35])

    with left, st.container(border=True):
        st.markdown("#### Protocol Distribution")

        protocol_counts = (
            df["Protocol"]
            .value_counts()
            .rename_axis("Protocol")
            .reset_index(name="Packets")
        )

        ranked(protocol_counts, "Protocol", "#38BDF8", len(df))
        top = protocol_counts.iloc[0]
        st.metric(
            "Most frequent protocol", f"{top.Protocol} · {top.Packets / len(df):.1%}"
        )

    with right, st.container(border=True):
        st.markdown("#### Top Source IPs")

        source_counts = (
            df["Source IP"]
            .value_counts()
            .head(10)
            .rename_axis("Source IP")
            .reset_index(name="Packets")
        )

        ranked(source_counts, "Source IP", "#818CF8", len(df))

    # Top Destination Ports
    port_data = df.dropna(subset=["Destination Port"]).copy()

    port_data["Destination Port"] = (
        port_data["Destination Port"].astype(int).astype(str)
    )

    port_counts = (
        port_data["Destination Port"]
        .value_counts()
        .head(10)
        .rename_axis("Destination Port")
        .reset_index(name="Packets")
    )

    with st.container(border=True):
        st.markdown("#### Top Destination Ports")

        if port_counts.empty:
            st.info("No destination port data is available.")
        else:
            ranked(port_counts, "Destination Port", "#2DD4BF", len(port_data))

    # Network Traffic Over Time
    st.markdown("#### Network Traffic Over Time")

    traffic_df = df.dropna(subset=["Time"]).copy()

    if traffic_df.empty:
        st.info("No valid packet timestamps are available.")
    else:
        traffic_df["Timestamp"] = pd.to_datetime(traffic_df["Time"], unit="s", utc=True)

        interval = st.selectbox(
            "Aggregation interval",
            options=["1 second", "5 seconds", "10 seconds", "1 minute"],
            index=1,
            key="network_traffic_interval",
        )

        interval_map = {
            "1 second": "1s",
            "5 seconds": "5s",
            "10 seconds": "10s",
            "1 minute": "1min",
        }

        packets_per_interval = (
            traffic_df.set_index("Timestamp")
            .resample(interval_map[interval])
            .size()
            .rename("Packets")
        )

        with st.container(border=True):
            st.line_chart(packets_per_interval, color="#38BDF8", height=350)
