import streamlit as st

from networkguard.export import csv_bytes


def render(df):

    st.caption("Search, filter, and inspect packets from the active capture.")

    st.markdown("### Packet Filters")

    col1, col2 = st.columns(2)

    protocol_options = sorted(df["Protocol"].dropna().unique())

    with col1:
        selected_protocols = st.multiselect(
            "Protocol",
            options=protocol_options,
            default=protocol_options,
            key="pcap_protocol_filter",
        )

    with col2:
        search_ip = st.text_input(
            "Search IP address",
            placeholder="Example: 192.168.1.3",
            key="pcap_ip_search",
        )

    # Apply protocol filter
    explorer_df = df[df["Protocol"].isin(selected_protocols)].copy()

    # Apply IP search
    if search_ip.strip():
        search_value = search_ip.strip()

        matches = explorer_df["Source IP"].str.contains(
            search_value, regex=False, na=False
        ) | explorer_df["Destination IP"].str.contains(
            search_value, regex=False, na=False
        )

        explorer_df = explorer_df[matches]

    st.divider()

    # ---------- Packet Summary ----------

    matching_packets = len(explorer_df)

    metric1, metric2, metric3 = st.columns(3)

    metric1.metric("Matching Packets", f"{matching_packets:,}")
    metric2.metric("Source IPs", explorer_df["Source IP"].nunique())
    metric3.metric("Destination IPs", explorer_df["Destination IP"].nunique())

    # ---------- Packet Records ----------

    st.markdown("### Packet Records")

    st.caption(f"Displaying {matching_packets:,} matching packet records.")

    if explorer_df.empty:
        st.info("No packets match your selected filters.")

    else:
        st.dataframe(explorer_df, width="stretch", hide_index=True)

        # ---------- CSV Export ----------

        csv_data = csv_bytes(explorer_df)

        st.download_button(
            label="Download Packet Records",
            data=csv_data,
            file_name="networkguard_packets.csv",
            mime="text/csv",
            key="pcap_explorer_download",
        )
