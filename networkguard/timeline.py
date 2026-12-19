import pandas as pd
import streamlit as st

# ---------- Network Activity Timeline ----------


def activity_bins(times, requested=0):
    """Count IPv4 packets in UTC-aligned intervals, including quiet periods."""
    seconds = pd.to_numeric(times, errors="coerce")
    seconds = seconds[seconds.between(-9223372036, 9223372036)]
    valid = pd.to_datetime(seconds, unit="s", utc=True, errors="coerce").notna()
    seconds = seconds[valid]
    if seconds.empty:
        return pd.DataFrame(), 0

    span = float(seconds.max() - seconds.min())
    # Bound the number of intervals before filling gaps in sparse captures.
    steps = (1, 5, 10, 30, 60, 300, 900, 3600, 21600, 86400)
    target = max(requested, span / 1500) if requested else span / 120
    width = next((step for step in steps if step >= target), int(target) + 1)
    buckets = (seconds // width).astype("int64")
    counts = buckets.value_counts().reindex(
        range(int(buckets.min()), int(buckets.max()) + 1), fill_value=0
    )
    return pd.DataFrame(
        {
            "UTC": pd.to_datetime(counts.index * width, unit="s", utc=True),
            "Packets": counts.to_numpy(),
        }
    ), width


# Consistent severity palette used throughout the Overview page.
severity_colors = {
    "Critical": "#EF4444",
    "High": "#F97316",
    "Medium": "#EAB308",
    "Low": "#22C55E",
}


def alert_events(alerts, times, width):
    """Assign raw alerts to packet buckets using their recorded times only."""
    events = alerts.reindex(columns=["Alert", "Source IP", "Severity"]).copy()
    events = events.fillna("Unknown").astype(str)
    events["Severity"] = events["Severity"].str.strip().str.title()
    events.loc[~events["Severity"].isin(severity_colors), "Severity"] = "Other"
    stamp = pd.Series(pd.NaT, index=alerts.index, dtype="datetime64[ns, UTC]")
    events["Time field"] = ""
    for name in ("End time", "Time", "Start time"):
        if name not in alerts:
            continue
        raw = alerts[name]
        if pd.api.types.is_datetime64_any_dtype(raw):
            parsed = pd.to_datetime(raw, errors="coerce", utc=True)
        else:
            text = raw.astype("string").str.strip()
            numeric = pd.to_numeric(text, errors="coerce")
            parsed = pd.to_datetime(
                text.where(numeric.isna()), format="mixed", errors="coerce", utc=True
            )
            epoch = pd.to_datetime(
                numeric.where(numeric.between(-9223372036, 9223372036)),
                unit="s",
                utc=True,
                errors="coerce",
            )
            parsed = parsed.fillna(epoch)
        use = stamp.isna() & parsed.notna()
        events.loc[use, "Time field"] = name
        stamp = stamp.fillna(parsed)

    seconds = pd.to_numeric(times, errors="coerce")
    seconds = seconds[seconds.between(-9223372036, 9223372036)]
    limits = pd.to_datetime([seconds.min(), seconds.max()], unit="s", utc=True)
    valid = stamp.between(*limits)
    events = events.loc[valid].copy()
    events["UTC"] = stamp[valid].dt.floor(f"{width}s")
    events["Event (UTC)"] = stamp[valid].dt.strftime("%Y-%m-%d %H:%M:%S.%f")
    events["Priority"] = (
        events["Severity"]
        .map({name: i for i, name in enumerate(severity_colors)})
        .fillna(4)
    )
    return events.sort_values(["UTC", "Priority", "Event (UTC)"])


def add_markers(series, events, spec):
    # One marker per interval. Keep all underlying alerts in the detail view.
    groups = events.groupby("UTC", sort=False)
    summary = groups.first()
    summary["Alerts"] = groups.size()
    plotted = series.join(summary, on="UTC")
    plotted["Alerts"] = plotted["Alerts"].fillna(0).astype(int)
    palette = {**severity_colors, "Other": "#CBD5E1"}
    marked = [{"filter": "datum.Alerts > 0"}]
    spec["layer"].extend(
        [
            {
                "transform": marked,
                "mark": {
                    "type": "rule",
                    "strokeDash": [3, 4],
                    "color": "#94A3B8",
                    "opacity": 0.5,
                },
                "encoding": {"y2": {"datum": 0}},
            },
            {
                "transform": marked,
                "mark": {
                    "type": "point",
                    "shape": "diamond",
                    "filled": True,
                    "opacity": 1,
                    "stroke": "#0B1120",
                    "strokeWidth": 1.4,
                    "size": 165,
                },
                "encoding": {
                    "color": {
                        "field": "Severity",
                        "type": "nominal",
                        "scale": {
                            "domain": list(palette),
                            "range": list(palette.values()),
                        },
                        "legend": {
                            "orient": "bottom",
                            "labelFontSize": 13,
                            "titleFontSize": 13,
                            "title": "Highest severity",
                            "values": [
                                s for s in palette if s in set(summary["Severity"])
                            ],
                            "labelColor": "#CBD5E1",
                            "titleColor": "#94A3B8",
                        },
                    },
                    "tooltip": [
                        {
                            "field": key,
                            "type": "quantitative"
                            if key in ("Packets", "Alerts")
                            else "nominal",
                        }
                        for key in (
                            "Start (UTC)",
                            "Packets",
                            "Alerts",
                            "Severity",
                            "Alert",
                            "Source IP",
                            "Event (UTC)",
                            "Time field",
                        )
                    ],
                },
            },
        ]
    )
    return plotted


def show_activity(times, alerts):
    intervals = {
        "Auto": 0,
        "1 second": 1,
        "5 seconds": 5,
        "10 seconds": 10,
        "30 seconds": 30,
        "1 minute": 60,
    }
    heading, overlay, control = st.columns([2.5, 1.4, 1], vertical_alignment="center")
    heading.markdown("#### Traffic and alerts")
    choice = control.selectbox("Interval", list(intervals), key="overview_interval")
    requested = intervals[choice]
    series, width = activity_bins(times, requested)
    if series.empty:
        st.info("No valid packet timestamps are available.")
        return

    peak = series.loc[series["Packets"].idxmax()]
    start = peak["UTC"].strftime("%Y-%m-%d %H:%M:%S")
    st.caption(
        f"IPv4 packets per {width:,} s  ·  Peak of {int(peak['Packets']):,} "
        f"packets in the interval starting {start} UTC"
    )
    if requested and width > requested:
        st.caption("The interval was widened to fit this long capture.")
    if len(series) == 1:
        st.caption(
            "All packets fall within one interval. Choose a shorter interval for more detail."
        )

    # Use the same UTC scale for tick marks, hover details and the peak label.
    series["Start (UTC)"] = series["UTC"].dt.strftime("%Y-%m-%d %H:%M:%S")
    series["Peak"] = series.index == peak.name
    spec = {
        "height": 255,
        "background": "transparent",
        "encoding": {
            "x": {
                "field": "UTC",
                "type": "temporal",
                "scale": {"type": "utc"},
                "axis": {
                    "title": None,
                    "grid": False,
                    "tickCount": 6,
                    "format": "%H:%M:%S"
                    if width * len(series) < 86400
                    else "%b %d %H:%M",
                },
            },
            "y": {
                "field": "Packets",
                "type": "quantitative",
                "axis": {"title": None, "tickMinStep": 1, "tickCount": 4},
            },
            "tooltip": [
                {"field": "Start (UTC)", "type": "nominal"},
                {"field": "Packets", "type": "quantitative", "format": ",d"},
            ],
        },
        "layer": [
            {"mark": {"type": "area", "color": "#38BDF8", "opacity": 0.14}},
            {"mark": {"type": "line", "color": "#38BDF8", "strokeWidth": 2}},
            {
                "mark": {
                    "type": "point",
                    "filled": True,
                    "color": "#38BDF8",
                    "size": 70,
                    "opacity": 0.01,
                }
            },
            {
                "transform": [{"filter": "datum.Peak"}],
                "mark": {
                    "type": "point",
                    "filled": True,
                    "color": "#5EEAD4",
                    "stroke": "#0B1120",
                    "size": 110,
                },
            },
        ],
        "config": {
            "view": {"stroke": None},
            "axis": {
                "labelColor": "#CBD5E1",
                "gridColor": "#263449",
                "domain": False,
                "ticks": False,
                "labelFontSize": 13,
                "labelPadding": 8,
            },
        },
    }
    events = alert_events(alerts, times, width)
    omitted = len(alerts) - len(events)
    if not events.empty:
        options = (
            ["All severities"]
            + [
                level
                for level in [*severity_colors, "Other"]
                if level in set(events["Severity"])
            ]
            + ["Traffic only"]
        )
        choice = overlay.selectbox("Alert overlay", options, key="timeline_overlay")
        if choice != "All severities":
            events = events[events["Severity"] == choice]
    if not events.empty:
        spec["layer"][-1]["mark"].update(
            size=390, stroke="#5EEAD4", strokeWidth=2, filled=False, opacity=1
        )
        series = add_markers(series, events, spec)
    st.vega_lite_chart(series, spec, width="stretch", theme=None)
    if not events.empty:
        st.caption(
            "Diamonds show the highest selected severity per interval. "
            "Hover for one alert and the interval count. The teal ring marks peak traffic."
        )
        with st.expander(f"Alerts on timeline ({len(events):,})"):
            details = events.copy()
            details["Interval (UTC)"] = details["UTC"].dt.strftime("%Y-%m-%d %H:%M:%S")
            details["Packets"] = details["UTC"].map(series.set_index("UTC")["Packets"])
            st.dataframe(
                details[
                    [
                        "Interval (UTC)",
                        "Packets",
                        "Event (UTC)",
                        "Time field",
                        "Severity",
                        "Alert",
                        "Source IP",
                    ]
                ],
                hide_index=True,
                width="stretch",
            )
    if omitted:
        st.caption(
            f"{omitted:,} raw alert(s) have no usable timestamp within the capture. "
            "They remain in the alert totals."
        )
    if alerts.empty:
        st.caption("No raw alerts were detected in this capture.")
