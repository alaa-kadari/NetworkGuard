"""Local response orchestration with explicit opt-in. Does not change the network."""

import hashlib
import json

import streamlit as st

from networkguard import db

HIGH = {"High", "Critical"}


def queue_incidents(alerts, scope, automatic=False):
    """Create a case once per source, rule and capture/session."""
    created = 0
    if alerts.empty:
        return created
    for _, row in alerts.iterrows():
        if automatic and row.get("Severity") not in HIGH:
            continue
        ident = (
            "AUTO-"
            + hashlib.sha256(
                json.dumps(
                    [
                        scope,
                        db.clean_value(row.get("Source IP")),
                        db.clean_value(row.get("Alert")),
                    ],
                    sort_keys=True,
                ).encode()
            )
            .hexdigest()[:16]
            .upper()
        )
        evidence = db.snapshot(row)
        evidence["Capture"] = scope
        evidence["Response"] = "Analyst review required"
        # INSERT OR IGNORE keeps existing analyst notes and status.
        if db.create_case_once(
            ident,
            evidence,
            "Open",
            "Review evidence and follow the response checklist.",
        ):
            created += 1
    return created


def page(alerts, scope):
    st.caption(
        "Local incident-response workflow · Capture evidence, create investigation cases and track analyst decisions."
    )
    if alerts.empty:
        st.info("No alerts are available in this dataset.")
        return
    st.markdown("#### Response queue")
    if st.button("Queue High / Critical cases", type="primary"):
        n = queue_incidents(alerts, scope, automatic=True)
        st.success(f"{n} new cases created. Existing cases and notes were preserved.")
    labels = [
        f"{r.get('Severity', '?')} · {r.get('Source IP', '?')} · {r.get('Alert', '?')}"
        for _, r in alerts.iterrows()
    ]
    i = st.selectbox(
        "Select alert for response", range(len(labels)), format_func=lambda n: labels[n]
    )
    selected = alerts.iloc[[i]]
    if st.button("Create investigation case"):
        n = queue_incidents(selected, scope)
        st.success(
            "Case created. Open Incident History to investigate."
            if n
            else "Case already exists."
        )
    st.markdown("#### Analyst playbook")
    steps = [
        "Validate the alert and confirm the source IP and traffic window.",
        "Review endpoint and network logs. Compare with approved applications or scanning tools.",
        "If malicious activity is confirmed, notify the network owner and obtain containment approval.",
        "Apply approved containment outside NetworkGuard; verify service availability and document the outcome.",
        "Preserve relevant evidence and update the incident status in Incident History.",
    ]
    for step in steps:
        st.markdown("- " + step)
    record = selected.iloc[0]
    plan = {
        "capture": scope,
        "alert": db.snapshot(record),
        "steps": steps,
        "state": "Proposed — review required",
    }
    st.download_button(
        "Download response plan (JSON)",
        json.dumps(plan, indent=2),
        "networkguard-response.json",
        "application/json",
    )
    st.caption(
        "Automatic case creation can also be enabled when starting Live Monitoring. Firewall changes, host isolation and blocking remain under analyst control."
    )
