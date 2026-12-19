import pandas as pd
import streamlit as st

from networkguard.db import (
    delete_incident,
    get_all_incidents,
    get_incident,
    save_incident,
)


def render():

    st.caption("Browse, search, and manage previously saved security incidents.")

    # -----------------------------------------
    # LOAD INCIDENTS
    # -----------------------------------------

    incidents = get_all_incidents()

    if not incidents:
        st.info(
            "No saved incidents yet. Investigate an alert "
            "and click Save Incident to create one."
        )

    else:
        history_df = pd.DataFrame(incidents)

        # -----------------------------------------
        # INCIDENT OVERVIEW
        # -----------------------------------------

        st.markdown("### Incident Overview")

        total = len(incidents)
        open_count = sum(item["status"] == "Open" for item in incidents)
        investigating_count = sum(
            item["status"] == "Investigating" for item in incidents
        )
        resolved_count = sum(item["status"] == "Resolved" for item in incidents)

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Incidents", total)
        col2.metric("Open", open_count)
        col3.metric("Investigating", investigating_count)
        col4.metric("Resolved", resolved_count)

        st.divider()

        # -----------------------------------------
        # SEARCH AND FILTER
        # -----------------------------------------

        st.markdown("### Search and Filter")

        search_query = st.text_input(
            "Search by incident ID, alert type, or source IP",
            key="incident_history_search",
        )

        status_filter = st.multiselect(
            "Filter by status",
            options=["Open", "Investigating", "Resolved"],
            default=["Open", "Investigating", "Resolved"],
            key="incident_history_status_filter",
        )

        filtered_df = history_df[history_df["status"].isin(status_filter)].copy()

        if search_query:
            searchable = (
                filtered_df["incident_id"].astype(str)
                + " "
                + filtered_df["alert_type"].astype(str)
                + " "
                + filtered_df["source_ip"].astype(str)
            )

            filtered_df = filtered_df[
                searchable.str.contains(search_query, case=False, regex=False, na=False)
            ]

        st.markdown("### Saved Incidents")

        st.caption(f"{len(filtered_df)} incident(s) found.")

        display_columns = [
            "incident_id",
            "alert_type",
            "severity",
            "source_ip",
            "status",
            "updated_at",
        ]

        st.dataframe(filtered_df[display_columns], width="stretch", hide_index=True)

        # -----------------------------------------
        # INCIDENT DETAILS
        # -----------------------------------------

        st.divider()

        st.markdown("### Incident Details")

        if filtered_df.empty:
            st.info("No incidents match your search or filters.")

        else:
            incident_ids = filtered_df["incident_id"].tolist()

            alert_type_lookup = dict(
                zip(filtered_df["incident_id"], filtered_df["alert_type"])
            )

            selected_incident_id = st.selectbox(
                "Choose an incident",
                options=incident_ids,
                format_func=lambda incident_id: (
                    f"{incident_id} | {alert_type_lookup.get(incident_id, '')}"
                ),
                key="history_incident_selector",
            )

            selected_incident = get_incident(selected_incident_id)

            if selected_incident:
                st.write("**Alert type:**", selected_incident["alert_type"])

                st.write("**Severity:**", selected_incident["severity"])

                st.write("**Source IP:**", selected_incident["source_ip"])

                st.write("**Target IP:**", selected_incident["target_ip"])

                st.write("**Created:**", selected_incident["created_at"])

                st.write("**Last updated:**", selected_incident["updated_at"])

                st.markdown("#### Update Incident")

                history_status_key = f"history_status_{selected_incident_id}"

                history_notes_key = f"history_notes_{selected_incident_id}"

                if history_status_key not in st.session_state:
                    st.session_state[history_status_key] = selected_incident["status"]

                if history_notes_key not in st.session_state:
                    st.session_state[history_notes_key] = selected_incident[
                        "analyst_notes"
                    ]

                st.selectbox(
                    "Incident Status",
                    ["Open", "Investigating", "Resolved"],
                    key=history_status_key,
                )

                st.text_area("Analyst Notes", height=150, key=history_notes_key)

                if st.button(
                    "Save Changes",
                    type="primary",
                    key=f"save_history_{selected_incident_id}",
                ):
                    import json

                    saved_alert = json.loads(selected_incident["alert_data"])

                    save_incident(
                        incident_id=selected_incident_id,
                        alert=saved_alert,
                        status=st.session_state[history_status_key],
                        analyst_notes=st.session_state[history_notes_key],
                    )

                    st.success("Incident updated successfully!")

                    st.rerun()

                # -----------------------------------------
                # DELETE INCIDENT
                # -----------------------------------------

                st.divider()

                st.markdown("#### Danger Zone")

                confirm_delete_key = f"confirm_delete_{selected_incident_id}"

                confirm_delete = st.checkbox(
                    "I understand that this incident will be permanently deleted.",
                    key=confirm_delete_key,
                )

                if st.button(
                    "Delete Incident",
                    type="secondary",
                    key=f"delete_incident_{selected_incident_id}",
                    disabled=not confirm_delete,
                ):
                    deleted = delete_incident(selected_incident_id)

                    if deleted:
                        st.success("Incident deleted successfully!")

                        st.rerun()

                    else:
                        st.error("Could not find the incident to delete.")
