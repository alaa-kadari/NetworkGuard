import json

# ---------- v6–v8 · Optional IP context and offline behavior ----------
import os
import time
from http.client import HTTPException, HTTPSConnection
from ipaddress import IPv4Address

import pandas as pd
import streamlit as st


def public_ip(value):
    try:
        addr = IPv4Address(str(value))
        return addr.is_global and not (addr.is_multicast or addr.is_reserved)
    except ValueError:
        return False


def provider_query(ip, geo, key=""):
    """One read-only HTTPS request. No redirects or automatic retries."""
    if not public_ip(ip):
        raise ValueError("Select a public IPv4 address.")
    headers = {"Accept": "application/json"}
    if geo:
        host, path = "ipwho.is", "/" + ip
    else:
        if not key or not key.isascii() or not key.isprintable():
            raise ValueError("Check your AbuseIPDB key.")
        host = "api.abuseipdb.com"
        path = "/api/v2/check?ipAddress=" + ip + "&maxAgeInDays=30&verbose=true"
        headers["Key"] = key
    conn = HTTPSConnection(host, timeout=8)
    try:
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        if response.status == 429:
            raise ValueError("Lookup quota reached. Please try again later.")
        if response.status in (401, 403):
            raise ValueError("Access denied. Check your provider credentials or plan.")
        if response.status != 200:
            raise ValueError(f"Provider returned HTTP {response.status}.")
        payload = json.loads(response.read(2_000_000))
    finally:
        conn.close()
    if geo:
        if payload.get("success") is not True or payload.get("ip") != ip:
            raise ValueError("No verified location returned for this address.")
        lat, lon = float(payload["latitude"]), float(payload["longitude"])
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise ValueError("Invalid coordinates returned.")
        return {
            "IP": ip,
            "Country": payload.get("country"),
            "Region": payload.get("region"),
            "City": payload.get("city"),
            "lat": lat,
            "lon": lon,
            "ISP": (payload.get("connection") or {}).get("isp"),
        }
    data = payload["data"]
    score = int(data["abuseConfidenceScore"])
    if data["ipAddress"] != ip or not 0 <= score <= 100:
        raise ValueError("Unexpected reputation response.")
    history = [
        {
            "Reported at": r.get("reportedAt"),
            "Reporter country": r.get("reporterCountryCode"),
            "Category IDs": ", ".join(map(str, r.get("categories", []))),
        }
        for r in data.get("reports", [])[:20]
    ]
    return {
        "IP": ip,
        "Score": score,
        "Reports": int(data["totalReports"]),
        "Reporters": int(data["numDistinctUsers"]),
        "Last report": data.get("lastReportedAt"),
        "Country": data.get("countryName") or data.get("countryCode"),
        "ISP": data.get("isp"),
        "History": history,
    }


def ip_context(packets, alerts, geo):
    provider = "ipwho.is" if geo else "AbuseIPDB"
    mode = "geo" if geo else "reputation"
    sources = packets["Source IP"].value_counts()
    targets = packets["Destination IP"].value_counts()
    counts = sources.add(targets, fill_value=0).sort_values(ascending=False)
    eligible = [ip for ip in counts.index if public_ip(ip)]
    cache = st.session_state.setdefault("ng_lookups", {})
    now = time.time()
    for k in list(cache):
        if now - cache[k][0] >= 3600:
            del cache[k]
    st.caption(
        f"{len(eligible):,} public IPv4 addresses in this capture · "
        f"{len(counts) - len(eligible):,} non-public or special addresses excluded"
    )
    st.info(
        f"Clicking the lookup button sends the selected IP to {provider}. "
        "The capture stays local. Successful lookups are reused for one hour in this session."
    )
    if st.button("Clear both lookup caches", key=mode + "_clear"):
        cache.clear()
    if not eligible:
        st.info(
            "This capture has no eligible public addresses. Try a capture containing internet traffic."
        )
        return
    ip = st.selectbox("Public IP from this capture", eligible, key=mode + "_ip")
    left, middle, right = st.columns(3)
    left.metric("Packets sent", int(sources.get(ip, 0)))
    middle.metric("Packets received", int(targets.get(ip, 0)))
    right.metric(
        "Source alerts", int(alerts.get("Source IP", pd.Series(dtype=str)).eq(ip).sum())
    )
    key = ""
    if not geo:
        key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        if not key:
            key = st.text_input(
                "AbuseIPDB API key",
                type="password",
                key="ng_secret",
                help="Or set ABUSEIPDB_API_KEY before starting Streamlit.",
            ).strip()
        st.caption(
            "The confidence score describes reported abuse. Check the date and network owner before acting."
        )
    item = (mode, ip)
    button = "Locate selected IP" if geo else "Check reputation"
    if st.button(
        button, type="primary", disabled=item in cache or (not geo and not key)
    ):
        try:
            with st.spinner(f"Checking {provider}…"):
                result = provider_query(ip, geo, key)
            cache[item] = (time.time(), result)
            st.rerun()
        except (HTTPException, OSError):
            st.error(
                "The provider could not be reached. Check the connection and retry."
            )
        except (
            KeyError,
            IndexError,
            TypeError,
            AttributeError,
            OverflowError,
            ValueError,
        ) as exc:
            st.error(
                str(exc)
                if type(exc) is ValueError
                and str(exc).startswith(
                    (
                        "Lookup quota",
                        "Access denied",
                        "Provider returned",
                        "Check your",
                        "No verified",
                    )
                )
                else "The provider returned incomplete or invalid data."
            )
    if item in cache:
        stamp, record = cache[item]
        st.caption(
            "Retrieved " + time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(stamp))
        )
        if not geo:
            a, b, c = st.columns(3)
            a.metric("Abuse confidence", f"{record['Score']} / 100")
            b.metric("Reports · 30 days", record["Reports"])
            c.metric("Distinct reporters", record["Reporters"])
            st.progress(record["Score"] / 100)
            st.dataframe(
                pd.DataFrame(
                    [{k: record[k] for k in ("IP", "Country", "ISP", "Last report")}]
                ),
                hide_index=True,
                width="stretch",
            )
            st.markdown("#### Recent reports · up to 20")
            if record["History"]:
                st.dataframe(
                    pd.DataFrame(record["History"]), hide_index=True, width="stretch"
                )
            else:
                st.caption("No recent report details returned.")
    if geo:
        known = pd.DataFrame(
            [cache[(mode, x)][1] for x in eligible if (mode, x) in cache]
        )
        if known.empty:
            return
        st.markdown("#### Locations in this capture")
        st.caption(
            "Locations are approximate network locations. Map tiles load from an external map service."
        )
        scope = st.radio(
            "Map view", ["All located IPs", "Selected IP"], horizontal=True
        )
        if scope == "Selected IP":
            known = known[known["IP"] == ip]
        if known.empty:
            st.info("Locate the selected IP first.")
            return
        st.map(
            known[["lat", "lon"]],
            color="#38BDF8",
            size=12000,
            zoom=3 if len(known) == 1 else 1,
            height=360,
        )
        st.dataframe(known, hide_index=True, width="stretch")
