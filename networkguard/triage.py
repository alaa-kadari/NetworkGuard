# ---------- v9 · Capture-level triage ----------
from ipaddress import IPv4Address, IPv4Network

import pandas as pd

from networkguard.attack import ATTACK_RULES

LAN_RANGES = tuple(
    IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
SEVERITY_POINTS = {"Critical": 75, "High": 50, "Medium": 25, "Low": 10}


def local_candidates(packets):
    sent = packets["Source IP"].value_counts()
    received = packets["Destination IP"].value_counts()
    outgoing = packets.groupby("Source IP")
    peers = outgoing["Destination IP"].nunique()
    syn = outgoing["TCP SYN"].sum()
    dns = outgoing["DNS Query"].count()
    rows = []
    for ip in sent.index.union(received.index):
        if not any(IPv4Address(ip) in net for net in LAN_RANGES):
            continue
        tx, rx = int(sent.get(ip, 0)), int(received.get(ip, 0))
        starts, queries = int(syn.get(ip, 0)), int(dns.get(ip, 0))
        contacts = int(peers.get(ip, 0))
        evidence = sum((bool(tx and rx), starts > 0, queries > 0, contacts >= 3))
        rows.append(
            {
                "Private IP": ip,
                "Client signals": evidence,
                "Sent": tx,
                "Received": rx,
                "Peers contacted": contacts,
                "TCP SYN": starts,
                "DNS queries": queries,
            }
        )
    if not rows:
        return pd.DataFrame()
    return (
        pd.DataFrame(rows)
        .sort_values(["Client signals", "Peers contacted", "Sent"], ascending=False)
        .reset_index(drop=True)
    )


def rank_sources(packets, alerts, patterns, correlations, cache, now):
    def groups(frame):
        return dict(iter(frame.groupby("Source IP"))) if "Source IP" in frame else {}

    def recent(kind, ip):
        stamp, data = cache.get((kind, ip), (0, {}))
        return data if 0 <= now - stamp < 3600 else {}

    raw, behavior, dns = map(groups, (alerts, patterns, correlations))
    rows = []
    for ip, count in packets["Source IP"].value_counts().items():
        group = raw.get(ip)
        rules = set(group["Alert"].dropna()) if group is not None else set()
        levels = group["Severity"].dropna() if group is not None else []
        base = max((SEVERITY_POINTS.get(level, 0) for level in levels), default=0)
        extra = min(10, max(0, len(rules) - 1) * 5)
        found = behavior.get(ip)
        kinds = set(found["Pattern"]) if found is not None else set()
        distinct = kinds.copy()
        if "High Traffic Volume" in rules:
            distinct.discard("Traffic burst")
        pattern_points = min(20, len(distinct) * 10)
        rep = recent("reputation", ip)
        geo = recent("geo", ip)
        score = rep.get("Score")
        rep_points = round(0.15 * score) if score is not None else 0
        total = min(100, base + extra + pattern_points + rep_points)
        priority = (
            "Critical"
            if total >= 75
            else "High"
            if total >= 50
            else "Medium"
            if total >= 25
            else "Low"
            if total
            else "Unscored"
        )
        ids = sorted(
            {ATTACK_RULES[name]["ID"] for name in rules if name in ATTACK_RULES}
        )
        rows.append(
            {
                "Source IP": ip,
                "Priority": priority,
                "Score": total,
                "Alerts": 0 if group is None else len(group),
                "Findings": 0 if found is None else len(found),
                "Candidate ATT&CK": ", ".join(ids) or "—",
                "DNS correlation": ip in dns,
                "Packets sent": int(count),
                "AbuseIPDB": str(score) if score is not None else "Unchecked",
                "Country": geo.get("Country") or rep.get("Country") or "Unknown",
                "ISP": geo.get("ISP") or rep.get("ISP") or "Unknown",
                "Severity points": base,
                "Additional rules": extra,
                "Behavior points": pattern_points,
                "Reputation points": rep_points,
                "Rules": " | ".join(sorted(rules)),
                "Patterns": " | ".join(sorted(kinds)),
            }
        )
    return pd.DataFrame(rows).sort_values(
        ["Score", "Alerts", "Packets sent"], ascending=False
    )
