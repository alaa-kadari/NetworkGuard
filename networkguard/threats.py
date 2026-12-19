import streamlit as st

from networkguard.attack import attack_filter
from networkguard.detector import get_recommendation
from networkguard.export import csv_bytes


def render(all_alerts, correlated_dns_alerts):

    st.caption("Monitor detected threats, assess severity, and review security alerts.")

    # ---------- DNS Intelligence Correlation ----------

    st.markdown("### DNS Intelligence Correlation")

    st.caption(
        "Correlated DNS findings identify sources that triggered "
        "multiple DNS detection rules."
    )

    if correlated_dns_alerts.empty:
        st.info("No correlated DNS activity detected.")

    else:
        col1, col2 = st.columns(2)

        with col1:
            st.metric("Correlated Sources", len(correlated_dns_alerts))

        with col2:
            critical_dns_count = (correlated_dns_alerts["Severity"] == "Critical").sum()

            st.metric("Critical DNS Findings", int(critical_dns_count))

        st.dataframe(correlated_dns_alerts, width="stretch", hide_index=True)

        csv_data = csv_bytes(correlated_dns_alerts)

        st.download_button(
            label="Download Correlated DNS Report",
            data=csv_data,
            file_name="networkguard_dns_correlation.csv",
            mime="text/csv",
        )

    st.divider()

    # ---------- Original Threat Detection ----------

    if all_alerts.empty:
        st.success("No security threats detected in this capture.")

    else:
        # ---------- Threat Summary ----------

        severity_counts = all_alerts["Severity"].value_counts()

        critical_count = int(severity_counts.get("Critical", 0))
        high_count = int(severity_counts.get("High", 0))
        medium_count = int(severity_counts.get("Medium", 0))

        st.markdown("### Threat Overview")

        col1, col2, col3, col4, col5 = st.columns(5)

        col1.metric("Total Alerts", len(all_alerts))
        col2.metric("Critical", critical_count)
        col3.metric("High", high_count)
        col4.metric("Medium", medium_count)
        col5.metric("Low", int(severity_counts.get("Low", 0)))

        st.divider()

        # ---------- Alert Filters ----------

        st.markdown("### Filter Security Alerts")

        col1, col2 = st.columns(2)

        severity_options = ["Critical", "High", "Medium", "Low"]
        alert_types = sorted(all_alerts["Alert"].dropna().unique())

        with col1:
            selected_severities = st.multiselect(
                "Filter by Severity",
                options=severity_options,
                default=severity_options,
                key="threat_severity_filter",
            )

        with col2:
            selected_types = st.multiselect(
                "Filter by Alert Type",
                options=alert_types,
                default=alert_types,
                key="threat_type_filter",
            )

        filtered_alerts = all_alerts[
            all_alerts["Severity"].isin(selected_severities)
            & all_alerts["Alert"].isin(selected_types)
        ].copy()

        filtered_alerts = attack_filter(filtered_alerts)

        # ---------- Recommendations ----------

        if not filtered_alerts.empty:
            filtered_alerts["Recommendation"] = filtered_alerts.apply(
                lambda row: get_recommendation(
                    row["Alert"],
                    row["Severity"],
                    row.get("Traffic Pattern"),
                    row.get("Unique Destination IPs"),
                ),
                axis=1,
            )

        st.divider()

        # ---------- Alert Results ----------

        st.markdown("### Detected Security Alerts")

        st.caption(f"{len(filtered_alerts)} alert(s) match your filters.")

        if filtered_alerts.empty:
            st.info("No alerts match your selected filters.")

        else:
            st.dataframe(filtered_alerts, width="stretch", hide_index=True)

            # ---------- CSV Export ----------

            csv_data = csv_bytes(filtered_alerts)

            st.download_button(
                label="Download Filtered Alerts",
                data=csv_data,
                file_name="networkguard_threat_alerts.csv",
                mime="text/csv",
                key="threat_alerts_download",
            )
