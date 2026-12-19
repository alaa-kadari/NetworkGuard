from collections import Counter
from math import log2

import pandas as pd


def detect_port_scans(df, threshold=15, window_seconds=60):
    """
    Detect possible TCP port scans.

    Rule:
    - Consider TCP SYN packets without ACK.
    - Group packets by source IP and target IP.
    - Alert when the source contacts at least `threshold`
      unique destination ports within `window_seconds`.

    Returns:
        A pandas DataFrame containing detected alerts.
    """
    alerts = []

    # Handle missing or empty input safely
    if df is None or df.empty:
        return pd.DataFrame(alerts)

    required_columns = {
        "Time",
        "Source IP",
        "Destination IP",
        "Protocol",
        "Destination Port",
        "TCP SYN",
    }

    missing_columns = required_columns - set(df.columns)

    if missing_columns:
        raise ValueError(
            "Missing required columns: " + ", ".join(sorted(missing_columns))
        )

    # Only inspect initial TCP SYN packets
    syn_df = df[(df["Protocol"] == "TCP") & (df["TCP SYN"] == True)].dropna(
        subset=[
            "Time",
            "Source IP",
            "Destination IP",
            "Destination Port",
        ]
    )

    # Examine each source-target pair independently
    for (source, target), group in syn_df.groupby(["Source IP", "Destination IP"]):
        group = group.sort_values("Time").reset_index(drop=True)

        left = 0
        port_counts = Counter()
        alert_active = False

        for right in range(len(group)):
            current = group.iloc[right]
            port = int(current["Destination Port"])

            port_counts[port] += 1

            # Remove packets outside the rolling time window
            while (
                left <= right
                and current["Time"] - group.iloc[left]["Time"] > window_seconds
            ):
                old_port = int(group.iloc[left]["Destination Port"])
                port_counts[old_port] -= 1

                if port_counts[old_port] == 0:
                    del port_counts[old_port]

                left += 1

            # Alert when the unique-port threshold is reached
            if len(port_counts) >= threshold and not alert_active:
                alerts.append(
                    {
                        "Source IP": source,
                        "Target IP": target,
                        "Unique TCP ports": len(port_counts),
                        "Window (seconds)": window_seconds,
                        "Start time": pd.to_datetime(
                            group.iloc[left]["Time"],
                            unit="s",
                            utc=True,
                        ),
                        "End time": pd.to_datetime(
                            current["Time"],
                            unit="s",
                            utc=True,
                        ),
                        "Severity": "Medium",
                        "Alert": "Possible TCP port scan",
                    }
                )

                alert_active = True

            elif len(port_counts) < threshold:
                alert_active = False

    return pd.DataFrame(alerts)


def detect_high_traffic(df, threshold=100, window_seconds=10):
    """
    Detect high packet volume per source IP within a rolling
    time window and provide destination-IP context.
    """
    alerts = []

    if df is None or df.empty:
        return pd.DataFrame(alerts)

    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    if window_seconds <= 0:
        raise ValueError("window_seconds must be greater than 0")

    required_columns = {"Time", "Source IP"}
    missing_columns = required_columns - set(df.columns)

    if missing_columns:
        raise ValueError(
            "Missing required columns: " + ", ".join(sorted(missing_columns))
        )

    # Keep valid packets and sort by timestamp
    packets = df.dropna(subset=["Time", "Source IP"]).sort_values("Time")

    if packets.empty:
        return pd.DataFrame(alerts)

    has_destinations = "Destination IP" in packets.columns

    # Analyze each source IP independently
    for source_ip, group in packets.groupby("Source IP"):
        group = group.reset_index(drop=True)
        left = 0
        active_alert_index = None

        for right in range(len(group)):
            current_time = group.loc[right, "Time"]

            # Remove packets outside the rolling time window
            while (
                left <= right
                and current_time - group.loc[left, "Time"] > window_seconds
            ):
                left += 1

            packet_count = right - left + 1

            # No active alert when volume is below the threshold
            if packet_count < threshold:
                active_alert_index = None
                continue

            # Preserve the existing severity boundaries
            if packet_count >= 500:
                severity = "Critical"
            elif packet_count >= 200:
                severity = "High"
            else:
                severity = "Medium"

            # Count distinct destinations in this window
            if has_destinations:
                window_destinations = group.loc[left:right, "Destination IP"].dropna()

                unique_destinations = window_destinations.nunique()

                if window_destinations.empty:
                    traffic_pattern = "Destination data unavailable"
                elif unique_destinations == 1:
                    traffic_pattern = "Single destination"
                else:
                    traffic_pattern = "Multiple destinations"
            else:
                unique_destinations = None
                traffic_pattern = "Destination data unavailable"

            alert_data = {
                "Source IP": source_ip,
                "Packet Count": packet_count,
                "Unique Destination IPs": unique_destinations,
                "Traffic Pattern": traffic_pattern,
                "Window (seconds)": window_seconds,
                "Start time": pd.to_datetime(
                    group.loc[left, "Time"], unit="s", utc=True
                ),
                "End time": pd.to_datetime(current_time, unit="s", utc=True),
                "Severity": severity,
                "Alert": "High Traffic Volume",
            }

            if active_alert_index is None:
                alerts.append(alert_data)
                active_alert_index = len(alerts) - 1
            else:
                # Update the active alert with the current window
                if (
                    alert_data["Packet Count"]
                    > alerts[active_alert_index]["Packet Count"]
                ):
                    alerts[active_alert_index].update(**alert_data)

    return pd.DataFrame(alerts)


def detect_suspicious_dns(df, threshold=20, window_seconds=10, max_domain_length=50):
    """
    Detect potentially suspicious DNS activity.

    Rules:
    1. High DNS query volume from one source IP.
    2. Unusually long DNS query names.

    Invalid timestamps and empty DNS values are ignored.
    Repeated volume alerts are consolidated and updated
    with the peak query count.
    """

    alerts = []

    if df is None or df.empty:
        return pd.DataFrame(alerts)

    # Validate configuration
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    if window_seconds <= 0:
        raise ValueError("window_seconds must be greater than 0")

    if max_domain_length < 1:
        raise ValueError("max_domain_length must be at least 1")

    required_columns = {"Time", "Source IP", "DNS Query"}
    missing_columns = required_columns - set(df.columns)

    if missing_columns:
        raise ValueError(
            "Missing required columns: " + ", ".join(sorted(missing_columns))
        )

    # -----------------------------------------
    # CLEAN AND VALIDATE DNS DATA
    # -----------------------------------------

    dns_df = df.copy()

    # Convert timestamps to numeric values
    dns_df["Time"] = pd.to_numeric(dns_df["Time"], errors="coerce")

    # Remove invalid timestamps and missing values
    dns_df = dns_df.dropna(subset=["Time", "Source IP", "DNS Query"]).copy()

    if dns_df.empty:
        return pd.DataFrame(alerts)

    # Remove infinite timestamps
    dns_df = dns_df[
        dns_df["Time"].between(float("-inf"), float("inf"), inclusive="neither")
    ].copy()

    # Normalize source IP and domain names
    dns_df["Source IP"] = dns_df["Source IP"].astype(str).str.strip()

    dns_df["DNS Query"] = (
        dns_df["DNS Query"].astype(str).str.strip().str.lower().str.rstrip(".")
    )

    # Ignore empty or invalid textual values
    dns_df = dns_df[
        (dns_df["Source IP"] != "")
        & (~dns_df["Source IP"].str.lower().isin(["nan", "none", "unknown"]))
        & (dns_df["DNS Query"] != "")
        & (~dns_df["DNS Query"].isin(["nan", "none"]))
    ].copy()

    if dns_df.empty:
        return pd.DataFrame(alerts)

    dns_df = dns_df.sort_values("Time").reset_index(drop=True)

    # -----------------------------------------
    # RULE 1: HIGH DNS QUERY VOLUME
    # -----------------------------------------

    for source_ip, group in dns_df.groupby("Source IP"):
        group = group.reset_index(drop=True)

        left = 0
        active_alert_index = None

        for right in range(len(group)):
            current_time = group.loc[right, "Time"]

            # Keep only queries inside the time window
            while (
                left <= right
                and current_time - group.loc[left, "Time"] > window_seconds
            ):
                left += 1

            query_count = right - left + 1

            if query_count < threshold:
                active_alert_index = None
                continue

            alert_data = {
                "Source IP": source_ip,
                "Target IP": "Multiple",
                "Query Count": query_count,
                "Window (seconds)": window_seconds,
                "Start time": pd.to_datetime(
                    group.loc[left, "Time"], unit="s", utc=True
                ),
                "End time": pd.to_datetime(current_time, unit="s", utc=True),
                "Severity": "Medium",
                "Alert": "High DNS Query Volume",
                "Details": (
                    f"{query_count} DNS queries were observed "
                    f"from {source_ip} within "
                    f"{window_seconds} seconds."
                ),
            }

            if active_alert_index is None:
                alerts.append(alert_data)
                active_alert_index = len(alerts) - 1

            else:
                # Update the existing alert with current evidence
                if (
                    alert_data["Query Count"]
                    > alerts[active_alert_index]["Query Count"]
                ):
                    alerts[active_alert_index].update(**alert_data)

    # -----------------------------------------
    # RULE 2: UNUSUALLY LONG DNS QUERY NAMES
    # -----------------------------------------

    for _, row in dns_df.iterrows():
        domain = row["DNS Query"]
        domain_length = len(domain)

        if domain_length > max_domain_length:
            alerts.append(
                {
                    "Source IP": row["Source IP"],
                    "Target IP": row.get("Destination IP", "Unknown"),
                    "DNS Query": domain,
                    "Domain Length": domain_length,
                    "End time": pd.to_datetime(row["Time"], unit="s", utc=True),
                    "Severity": "Medium",
                    "Alert": "Unusually Long DNS Query",
                    "Details": (
                        f"The DNS query contains {domain_length} "
                        f"characters, exceeding the configured "
                        f"limit of {max_domain_length}."
                    ),
                }
            )

    return pd.DataFrame(alerts)


def detect_dns_tunneling(
    df,
    label_length_threshold=25,
    entropy_threshold=3.5,
    query_threshold=3,
    window_seconds=60,
):
    """
    Detect potential DNS tunneling indicators.

    Looks for repeated DNS queries containing long,
    high-entropy subdomain labels.
    """

    alerts = []

    if df is None or df.empty:
        return pd.DataFrame(alerts)

    required_columns = {"Time", "Source IP", "DNS Query"}
    missing_columns = required_columns - set(df.columns)

    if missing_columns:
        raise ValueError(
            "Missing required columns: " + ", ".join(sorted(missing_columns))
        )

    if label_length_threshold < 1 or query_threshold < 1:
        raise ValueError("Length and query thresholds must be positive")

    if entropy_threshold < 0:
        raise ValueError("entropy_threshold cannot be negative")

    if window_seconds <= 0:
        raise ValueError("window_seconds must be greater than 0")

    dns_df = df.copy()

    # Clean and validate timestamps
    dns_df["Time"] = pd.to_numeric(dns_df["Time"], errors="coerce")

    # Clean source IP addresses
    dns_df["Source IP"] = dns_df["Source IP"].astype("string").str.strip()

    # Clean DNS query names
    dns_df["DNS Query"] = (
        dns_df["DNS Query"].astype("string").str.strip().str.lower().str.rstrip(".")
    )

    # Remove invalid records
    dns_df = dns_df.dropna(subset=["Time", "Source IP", "DNS Query"])

    dns_df = dns_df[
        (dns_df["Source IP"] != "")
        & (dns_df["DNS Query"] != "")
        & (dns_df["DNS Query"] != "<na>")
    ].copy()

    if dns_df.empty:
        return pd.DataFrame(alerts)

    def calculate_entropy(label):
        counts = Counter(label)
        total = len(label)

        return -sum((count / total) * log2(count / total) for count in counts.values())

    # Identify DNS queries with suspicious labels
    suspicious_rows = []

    for _, row in dns_df.iterrows():
        domain = row["DNS Query"]
        labels = domain.split(".")

        suspicious_labels = [
            label
            for label in labels
            if len(label) >= label_length_threshold
            and calculate_entropy(label) >= entropy_threshold
        ]

        if suspicious_labels:
            suspicious_rows.append(
                {
                    "Time": float(row["Time"]),
                    "Source IP": row["Source IP"],
                    "Destination IP": row.get("Destination IP", "Unknown"),
                    "DNS Query": domain,
                }
            )

    if not suspicious_rows:
        return pd.DataFrame(alerts)

    suspicious_df = pd.DataFrame(suspicious_rows)

    # Detect repeated suspicious DNS queries per source IP
    for source_ip, group in suspicious_df.groupby("Source IP"):
        group = group.sort_values("Time").reset_index(drop=True)

        left = 0
        alert_created = False

        for right in range(len(group)):
            current_time = group.loc[right, "Time"]

            while (
                left <= right
                and current_time - group.loc[left, "Time"] > window_seconds
            ):
                left += 1

            window = group.loc[left:right]
            unique_queries = window["DNS Query"].nunique()

            if unique_queries < query_threshold:
                alert_created = False
            elif not alert_created:
                alerts.append(
                    {
                        "Source IP": source_ip,
                        "Target IP": "Multiple",
                        "Query Count": unique_queries,
                        "Window (seconds)": window_seconds,
                        "Start time": pd.to_datetime(
                            group.loc[left, "Time"], unit="s", utc=True
                        ),
                        "End time": pd.to_datetime(current_time, unit="s", utc=True),
                        "Severity": "High",
                        "Alert": "Possible DNS Tunneling",
                        "Details": (
                            "Repeated DNS queries contain long, "
                            "high-entropy subdomain labels. "
                            "Investigate possible DNS tunneling."
                        ),
                    }
                )

                alert_created = True

    return pd.DataFrame(alerts)


def get_recommendation(
    alert_type, severity, traffic_pattern=None, unique_destinations=None
):
    """Return an investigation recommendation for a security alert."""

    # TCP Port Scan
    if alert_type == "Possible TCP port scan":
        return (
            "Investigate the source IP and targeted TCP ports. "
            "Verify whether the scanning activity is authorized."
        )

    # High Traffic Volume
    if alert_type == "High Traffic Volume":
        if severity == "Critical":
            recommendation = (
                "Prioritize investigation. Check packet timing, "
                "traffic destinations, and whether the activity is legitimate."
            )
        elif severity == "High":
            recommendation = (
                "Investigate unusual traffic patterns and identify "
                "the destination services receiving the traffic."
            )
        else:
            recommendation = (
                "Review the source IP and traffic volume to determine "
                "whether the activity is expected."
            )

        if traffic_pattern == "Multiple destinations":
            recommendation += (
                " The source contacted multiple destination IPs. "
                "Investigate whether this behavior is expected."
            )

        elif traffic_pattern == "Single destination":
            recommendation += (
                " Most observed traffic was directed toward one destination. "
                "Check whether this communication is legitimate."
            )

        elif traffic_pattern == "Destination data unavailable":
            recommendation += (
                " Destination information is unavailable. "
                "Review the original packet capture."
            )

        if unique_destinations is not None and pd.notna(unique_destinations):
            recommendation += (
                f" Unique destinations observed: {int(unique_destinations)}."
            )

        return recommendation

    # High DNS Query Volume
    if alert_type == "High DNS Query Volume":
        return (
            "Investigate the source IP and examine its DNS query frequency. "
            "Check whether repeated requests are legitimate and identify "
            "the domains being queried."
        )

    # Unusually Long DNS Query
    if alert_type == "Unusually Long DNS Query":
        return (
            "Inspect the queried domain carefully. Look for unusually "
            "long subdomains, random-looking characters, or suspicious "
            "DNS patterns that could indicate DNS tunneling. "
            "Correlate with other network activity before concluding."
        )

    if alert_type == "Possible DNS Tunneling":
        return (
            "Investigate the source IP and review the suspicious DNS "
            "queries. Examine subdomain length, character patterns, "
            "query frequency, and destination DNS servers. "
            "Correlate with other network activity before confirming "
            "DNS tunneling."
        )

    return "Review the alert details and investigate the activity."


def correlate_dns_alerts(alerts_df):
    """Correlate distinct DNS rules per source within a single capture."""
    if alerts_df is None or alerts_df.empty:
        return pd.DataFrame()
    weights = {
        "High DNS Query Volume": 25,
        "Unusually Long DNS Query": 25,
        "Possible DNS Tunneling": 50,
    }
    dns = (
        alerts_df[alerts_df["Alert"].isin(weights)].dropna(subset=["Source IP"]).copy()
    )
    dns["Source IP"] = dns["Source IP"].astype(str).str.strip()
    rows = []
    for ip, group in dns.groupby("Source IP"):
        names = sorted(set(group["Alert"]))
        if len(names) < 2 or ip.lower() in {"", "nan", "unknown", "none", "n/a"}:
            continue
        score = sum(weights[name] for name in names)
        rows.append(
            {
                "Source IP": ip,
                "Detection Types": len(names),
                "Evidence": " · ".join(names),
                "Risk Score": score,
                "Severity": "Critical" if score >= 75 else "High",
                "Alert": "Correlated DNS Activity",
                "Details": "Review original alerts. Rules matched the same IP within the capture and may differ in time.",
            }
        )
    return pd.DataFrame(rows)
