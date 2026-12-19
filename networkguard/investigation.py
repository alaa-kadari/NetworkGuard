import streamlit as st

from networkguard.attack import attack_fields, show_attack
from networkguard.db import generate_incident_id, get_incident, save_incident
from networkguard.detector import get_recommendation
from networkguard.export import csv_bytes
from networkguard.reports import generate_incident_pdf


def render(all_alerts, selected_file):

    st.caption(
        "Investigate detected threats, examine evidence, "
        "and review recommended security responses."
    )

    if all_alerts.empty:
        st.success("No security alerts available for investigation.")
        st.stop()

    investigation_alerts = all_alerts.copy().reset_index(drop=True)

    investigation_alerts["Recommendation"] = investigation_alerts.apply(
        lambda row: get_recommendation(
            row["Alert"],
            row["Severity"],
            row.get("Traffic Pattern"),
            row.get("Unique Destination IPs"),
        ),
        axis=1,
    )

    # -----------------------------------------
    # ALERT SELECTION
    # -----------------------------------------

    st.markdown("### Select an Alert")

    selected_alert_index = st.selectbox(
        "Choose an alert to investigate",
        options=list(investigation_alerts.index),
        format_func=lambda index: (
            f"{investigation_alerts.loc[index, 'Severity']} | "
            f"{investigation_alerts.loc[index, 'Alert']} | "
            f"{investigation_alerts.loc[index, 'Source IP']}"
        ),
        key="investigation_alert_selector",
    )

    alert = investigation_alerts.loc[selected_alert_index]

    alert_type = str(alert.get("Alert", "Unknown Alert"))
    severity = str(alert.get("Severity", "Unknown"))
    source_ip = str(alert.get("Source IP", "N/A"))
    target_ip = str(alert.get("Target IP", "N/A"))

    if target_ip in ["N/A", "nan", "None"]:
        target_ip = "Multiple / Not specified"

    st.divider()

    # -----------------------------------------
    # ALERT OVERVIEW
    # -----------------------------------------

    st.markdown("### Alert Overview")

    col1, col2, col3 = st.columns(3)

    with col1:
        st.metric("Severity", severity)

    with col2:
        st.metric("Alert Type", alert_type)

    with col3:
        st.metric("Source IP", source_ip)

    # -----------------------------------------
    # NETWORK CONTEXT
    # -----------------------------------------

    st.markdown("### Network Context")

    col1, col2 = st.columns(2)

    with col1:
        st.markdown("**Source IP**")
        st.code(source_ip)

    with col2:
        st.markdown("**Target IP**")
        st.code(target_ip)

    # -----------------------------------------
    # DETECTION EVIDENCE
    # -----------------------------------------

    st.markdown("### Detection Evidence")

    if alert_type == "Possible TCP port scan":
        st.warning(
            "Multiple TCP SYN connection attempts were detected. "
            "This may indicate port scanning activity."
        )

        st.write(f"**Unique TCP ports:** {alert.get('Unique TCP ports', 'N/A')}")

    elif alert_type == "High Traffic Volume":
        st.warning(
            "A high number of packets was detected from this source "
            "within a short time window."
        )

        st.write(f"**Traffic pattern:** {alert.get('Traffic Pattern', 'N/A')}")

        st.write(
            f"**Unique destination IPs:** {alert.get('Unique Destination IPs', 'N/A')}"
        )

    elif alert_type == "High DNS Query Volume":
        st.warning(
            "An unusually high number of DNS queries was detected from this source."
        )

        st.write(f"**DNS query count:** {alert.get('Query Count', 'N/A')}")

    elif alert_type == "Unusually Long DNS Query":
        st.warning("A DNS query with an unusually long domain name was detected.")

        st.write(f"**DNS query:** {alert.get('DNS Query', 'N/A')}")

    elif alert_type == "Possible DNS Tunneling":
        st.error(
            "Suspicious DNS query patterns were detected. "
            "Long, high-entropy domain labels may indicate DNS tunneling."
        )

        st.write(f"**Suspicious query count:** {alert.get('Query Count', 'N/A')}")

        st.write(f"**Detection details:** {alert.get('Details', 'N/A')}")

    else:
        st.info(
            "Review the alert information below to understand the detected activity."
        )

    # -----------------------------------------
    show_attack(alert_type)

    # TIME INFORMATION
    # -----------------------------------------

    st.markdown("### Timeline")

    col1, col2 = st.columns(2)

    with col1:
        st.write("**Start time**")
        st.code(str(alert.get("Start time", "N/A")))

    with col2:
        st.write("**End time**")
        st.code(str(alert.get("End time", "N/A")))

    st.write(f"**Detection window:** {alert.get('Window (seconds)', 'N/A')} seconds")

    # -----------------------------------------
    # FULL ALERT DETAILS
    # -----------------------------------------

    with st.expander("View Complete Alert Information"):
        details = alert.drop(labels=["Recommendation"], errors="ignore")

        st.dataframe(
            details.astype("string").fillna("N/A").to_frame(name="Value"),
            width="stretch",
        )

    # -----------------------------------------
    # RECOMMENDED RESPONSE
    # -----------------------------------------

    st.markdown("### Recommended Investigation")

    st.info(str(alert["Recommendation"]))

    # -----------------------------------------
    # INVESTIGATION CHECKLIST
    # -----------------------------------------

    st.markdown("### Analyst Investigation Checklist")

    st.checkbox(
        "Review the source IP address", key=f"investigate_source_{selected_alert_index}"
    )

    st.checkbox(
        "Examine related network traffic",
        key=f"investigate_traffic_{selected_alert_index}",
    )

    st.checkbox(
        "Review the detection evidence",
        key=f"investigate_evidence_{selected_alert_index}",
    )

    st.checkbox(
        "Document the investigation findings",
        key=f"investigate_findings_{selected_alert_index}",
    )

    # -----------------------------------------
    # INCIDENT MANAGEMENT
    # -----------------------------------------

    st.divider()

    st.markdown("### Incident Management")

    # Generate a stable ID for the selected alert
    incident_id = generate_incident_id(alert, selected_file.name, selected_alert_index)

    status_key = f"incident_status_{incident_id}"
    notes_key = f"incident_notes_{incident_id}"

    # Load saved incident from SQLite
    saved_incident = get_incident(incident_id)

    if status_key not in st.session_state:
        st.session_state[status_key] = (
            saved_incident["status"] if saved_incident else "Open"
        )

    if notes_key not in st.session_state:
        st.session_state[notes_key] = (
            saved_incident["analyst_notes"] if saved_incident else ""
        )

    status_options = ["Open", "Investigating", "Resolved"]

    st.selectbox("Incident Status", options=status_options, key=status_key)

    st.text_area(
        "Analyst Notes",
        placeholder=(
            "Record what you investigated, "
            "what you discovered, and any actions taken..."
        ),
        height=150,
        key=notes_key,
    )

    if st.button("Save Incident", type="primary", width="stretch"):
        save_incident(
            incident_id=incident_id,
            alert=alert,
            status=st.session_state[status_key],
            analyst_notes=st.session_state[notes_key],
        )

        st.success(f"Incident {incident_id} saved successfully!")

    st.caption("Save the incident to keep its status and notes in the local database.")

    # -----------------------------------------
    # INCIDENT REPORT EXPORT
    # -----------------------------------------

    st.divider()

    st.markdown("### Incident Report Generator")

    st.caption(
        "Export the selected security alert for documentation "
        "and further investigation."
    )

    # Prepare report data

    # Add incident management information to the report
    incident_alert = alert.copy()

    for field, value in attack_fields(alert_type).items():
        if value:
            incident_alert[field] = value

    incident_alert["Incident Status"] = st.session_state[status_key]
    incident_alert["Analyst Notes"] = st.session_state[notes_key]

    report_data = (
        incident_alert.drop(labels=["Recommendation"], errors="ignore").to_frame().T
    )

    report_data["Recommendation"] = alert["Recommendation"]

    csv_data = csv_bytes(report_data)

    pdf_data = generate_incident_pdf(incident_alert, alert["Recommendation"])

    col1, col2 = st.columns(2)

    with col1:
        st.download_button(
            label="Download CSV Report",
            data=csv_data,
            file_name="networkguard_incident_report.csv",
            mime="text/csv",
            width="stretch",
        )

    with col2:
        st.download_button(
            label="Download PDF Report",
            data=pdf_data,
            file_name="networkguard_incident_report.pdf",
            mime="application/pdf",
            width="stretch",
        )
