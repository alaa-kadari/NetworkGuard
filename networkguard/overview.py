from html import escape

import pandas as pd
import streamlit as st

from networkguard.timeline import severity_colors, show_activity


def render(df, total_packets, all_alerts, selected_file):
    st.title("Security dashboard")
    count = len(all_alerts)
    counts = all_alerts["Severity"].value_counts() if count else {}
    critical_count, high_count, medium_count, low_count = [
        int(counts.get(key, 0)) for key in ("Critical", "High", "Medium", "Low")
    ]
    total_alerts = count
    flagged = all_alerts["Source IP"].nunique() if count else 0
    sources = df["Source IP"].nunique()
    destinations = df["Destination IP"].nunique()
    size = int(df["Length (bytes)"].sum())
    volume = (
        f"{size / 1048576:,.2f} MiB" if size >= 1048576 else f"{size / 1024:,.2f} KiB"
    )
    duration = df["Time"].max() - df["Time"].min()
    st.html(
        f'<div class="ng-context"><strong>{escape(selected_file.name)}</strong>'
        f"<span>{duration:,.2f} seconds</span><span>{volume} IPv4</span>"
        f"<span>{sources:,} source IPs</span><span>{destinations:,} destination IPs</span></div>"
    )
    cards = [
        ("Total packets", total_packets, f"{len(df):,} IPv4 analyzed", "#38bdf8"),
        (
            "Rule alerts",
            count,
            f"{medium_count:,} medium · {low_count:,} low",
            "#a78bfa",
        ),
        (
            "High or critical",
            high_count + critical_count,
            f"{critical_count:,} critical · {high_count:,} high",
            "#fb7185" if critical_count else "#ffb353",
        ),
        (
            "Flagged sources",
            flagged,
            f"{flagged / sources:.1%} of source IPs" if sources else "No source IPs",
            "#2dd4bf",
        ),
    ]
    st.html(
        '<div class="ng-kpis">'
        + "".join(
            f'<div class="ng-card" style="--accent:{color}"><header>{name}</header><b>{value:,}</b><small>{detail}</small></div>'
            for name, value, detail, color in cards
        )
        + "</div>"
    )
    if critical_count:
        st.error(
            "Critical alerts detected. Review the affected sources in Alert Investigation."
        )
    with st.container(border=True):
        show_activity(df["Time"], all_alerts)

    left, right = st.columns([1, 1])

    with left, st.container(border=True):
        st.markdown("#### Alerts by severity")

        severity_chart = pd.DataFrame(
            {
                "Severity": ["Critical", "High", "Medium", "Low"],
                "Alerts": [critical_count, high_count, medium_count, low_count],
            }
        )

        if total_alerts > 0:
            max_severity_count = total_alerts
            for _, item in severity_chart.iterrows():
                severity = item["Severity"]
                count = int(item["Alerts"])
                width = count / max_severity_count * 100
                color = severity_colors[severity]
                st.markdown(
                    f"""
                        <div style="margin: 13px 0;">
                            <div style="display:flex; justify-content:space-between; font-size:15px; margin-bottom:6px;">
                                <span style="color:{color}; font-weight:700;">{severity}</span>
                                <span style="color:#CBD5E1;">{count} · {width:.0f}%</span>
                            </div>
                            <div style="height:10px; background:#263449; border-radius:8px; overflow:hidden;">
                                <div style="height:10px; width:{width:.1f}%; background:{color}; border-radius:8px;"></div>
                            </div>
                        </div>
                        """,
                    unsafe_allow_html=True,
                )
        else:
            st.info("No alert severity data is available.")

    with right, st.container(border=True):
        st.markdown("#### Sources by alert count")

        if not all_alerts.empty and "Source IP" in all_alerts.columns:
            source_data = all_alerts.copy()
            source_data["Source IP"] = (
                source_data["Source IP"].fillna("Unknown").astype(str)
            )

            source_summary = (
                source_data.groupby("Source IP")
                .agg(
                    **{
                        "Alert Count": ("Alert", "count"),
                        "Alert Types": ("Alert", "nunique"),
                    }
                )
                .reset_index()
                .sort_values("Alert Count", ascending=False)
                .head(5)
            )

            if not source_summary.empty:
                max_source_count = max(source_summary["Alert Count"].max(), 1)
                for _, item in source_summary.iterrows():
                    source_ip = escape(str(item["Source IP"]))
                    alert_count = int(item["Alert Count"])
                    alert_types_count = int(item["Alert Types"])
                    width = alert_count / max_source_count * 100
                    st.markdown(
                        f"""
                            <div style="margin: 11px 0;">
                                <div style="display:flex; justify-content:space-between; font-size:15px; margin-bottom:5px;">
                                    <code style="color:#CBD5E1;">{source_ip}</code>
                                    <span style="color:#38BDF8; font-weight:700;">{alert_count} alerts</span>
                                </div>
                                <div style="height:8px; background:#263449; border-radius:8px; overflow:hidden;">
                                    <div style="height:8px; width:{width:.1f}%; background:#38BDF8; border-radius:8px;"></div>
                                </div>
                                <div style="color:#94A3B8; font-size:14px; margin-top:4px;">
                                    {alert_types_count} distinct alert type(s)
                                </div>
                            </div>
                            """,
                        unsafe_allow_html=True,
                    )
            else:
                st.info("No source IP information is available.")
        else:
            st.info("No threat source data is available.")

    # ---------- Recent security alerts ----------

    st.markdown("### Recent security alerts")

    if all_alerts.empty:
        st.info("There are no recent alerts to display.")
    else:
        recent_columns = [
            column
            for column in ["End time", "Severity", "Alert", "Source IP", "Target IP"]
            if column in all_alerts.columns
        ]

        recent_alerts = all_alerts.copy()

        if "End time" in recent_alerts.columns:
            recent_alerts = recent_alerts.sort_values(
                by="End time", ascending=False, na_position="last"
            )

        recent_display = recent_alerts[recent_columns].head(5).copy()

        def style_severity(value):
            color = severity_colors.get(str(value), "#CBD5E1")
            return f"color: {color}; font-weight: 700;"

        if "Severity" in recent_display.columns:
            styled_alerts = recent_display.style.map(
                style_severity, subset=["Severity"]
            )
            st.dataframe(styled_alerts, width="stretch", hide_index=True)
        else:
            st.dataframe(recent_display, width="stretch", hide_index=True)

    st.caption(
        "Security status and threat metrics are based on alerts generated "
        "by the configured detection rules. An alert is an indication for "
        "investigation, not proof of malicious activity."
    )

    st.divider()
