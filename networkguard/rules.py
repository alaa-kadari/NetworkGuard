"""Validated, declarative detection rules. Never execute user input as code."""

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile

import pandas as pd
import streamlit as st

RULE_PATH = Path(__file__).resolve().parents[1] / "data" / "rules.json"
METRICS = ("Packets", "Destinations", "TCP SYN ports", "DNS queries")
SEVERITIES = ("Low", "Medium", "High", "Critical")


@dataclass(frozen=True)
class Rule:
    name: str
    metric: str
    threshold: int
    seconds: int
    severity: str
    enabled: bool = True

    def __post_init__(self):
        if (
            not isinstance(self.name, str)
            or not self.name.strip()
            or self.name.strip().casefold() == "new rule"
            or len(self.name) > 64
            or any(ord(c) < 32 for c in self.name)
        ):
            raise ValueError("Choose a rule name of 1–64 printable characters.")
        if self.metric not in METRICS or self.severity not in SEVERITIES:
            raise ValueError("Unknown metric or severity.")
        if (
            type(self.threshold) is not int
            or not 1 <= self.threshold <= 10000
            or type(self.seconds) is not int
            or not 1 <= self.seconds <= 60
        ):
            raise ValueError("Threshold 1–10000 and window 1–60 seconds required.")
        if type(self.enabled) is not bool:
            raise ValueError("Enabled must be true or false.")


def load_rules(path=None):
    path = path or RULE_PATH
    if not path.exists():
        return []
    rows = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(rows, list) or len(rows) > 32:
        raise ValueError("Rule file must contain at most 32 rules.")
    rules = [Rule(**row) for row in rows]
    if len({r.name.casefold() for r in rules}) != len(rules):
        raise ValueError("Rule names must be unique.")
    return rules


def save_rules(rules, path=None):
    path = path or RULE_PATH
    rules = list(rules)
    if len(rules) > 32 or len({r.name.casefold() for r in rules}) != len(rules):
        raise ValueError("A maximum of 32 uniquely named rules is supported.")
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as f:
        json.dump([asdict(r) for r in rules], f, indent=2)
        temp = Path(f.name)
    try:
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def evaluate_rules(df, rules):
    from collections import Counter

    rows = []
    if df.empty:
        return pd.DataFrame()
    cleaned = df.copy()
    cleaned["Time"] = pd.to_numeric(cleaned["Time"], errors="coerce")
    cleaned = (
        cleaned[cleaned["Time"].between(0, 9223372036)]
        .dropna(subset=["Source IP"])
        .sort_values("Time")
    )
    for rule in rules:
        if not rule.enabled:
            continue
        for ip, g in cleaned.groupby("Source IP"):
            if rule.metric == "TCP SYN ports":
                g = g[g["TCP SYN"].eq(True)].dropna(subset=["Destination Port"])
                values = g["Destination Port"].tolist()
            elif rule.metric == "Destinations":
                g = g.dropna(subset=["Destination IP"])
                values = g["Destination IP"].tolist()
            elif rule.metric == "DNS queries":
                g = g.dropna(subset=["DNS Query"])
                g = g[g["DNS Query"].astype(str).str.strip().ne("")]
                values = [1] * len(g)
            else:
                values = [1] * len(g)
            unique = rule.metric in ("Destinations", "TCP SYN ports")
            times = g["Time"].to_numpy()
            counts = Counter()
            left = 0
            best = 0
            for i, value in enumerate(values):
                counts[value] += 1
                while times[i] - times[left] > rule.seconds:
                    old = values[left]
                    counts[old] -= 1
                    if not counts[old]:
                        del counts[old]
                    left += 1
                n = len(counts) if unique else i - left + 1
                if n > best:
                    best = n
                    start, end = times[left], times[i]
            if best >= rule.threshold:
                rows.append(
                    {
                        "Alert": "Custom: " + rule.name,
                        "Source IP": ip,
                        "Target IP": "Multiple / unspecified",
                        "Severity": rule.severity,
                        "Start time": pd.to_datetime(start, unit="s", utc=True),
                        "End time": pd.to_datetime(end, unit="s", utc=True),
                        "Window (seconds)": rule.seconds,
                        "Details": f"{best} {rule.metric.lower()} in {rule.seconds} s (threshold {rule.threshold}).",
                    }
                )
    return pd.DataFrame(rows)


def page(df):
    st.caption(
        "Define local, per-source rules using rolling windows. Changes apply to the next offline analysis or live refresh."
    )
    try:
        rules = load_rules()
    except (ValueError, OSError, TypeError) as exc:
        st.error(f"Rules could not be loaded: {exc}")
        return
    names = ["New rule"] + [r.name for r in rules]
    choice = st.selectbox("Rule to edit", names, key="rule_edit")
    current = next((r for r in rules if r.name == choice), None)
    with st.form("rule_editor_" + choice):
        name = st.text_input(
            "Name", value=current.name if current else "", max_chars=64
        )
        metric = st.selectbox(
            "Metric", METRICS, index=METRICS.index(current.metric) if current else 0
        )
        threshold = st.number_input(
            "Threshold", 1, 10000, current.threshold if current else 20
        )
        seconds = st.number_input(
            "Window (seconds)", 1, 60, current.seconds if current else 10
        )
        severity = st.selectbox(
            "Severity",
            SEVERITIES,
            index=SEVERITIES.index(current.severity) if current else 1,
        )
        enabled = st.checkbox("Enabled", value=current.enabled if current else True)
        if st.form_submit_button("Save rule", type="primary"):
            try:
                new = Rule(
                    name.strip(),
                    metric,
                    int(threshold),
                    int(seconds),
                    severity,
                    enabled,
                )
                save_rules([r for r in rules if r is not current] + [new])
                st.rerun()
            except (ValueError, OSError) as exc:
                st.error(str(exc))
    if (
        current
        and st.checkbox(
            "Confirm removal of this custom rule", key="delete_rule_confirm_" + choice
        )
        and st.button("Delete rule", key="delete_rule")
    ):
        save_rules([r for r in rules if r is not current])
        st.rerun()
    if rules:
        st.dataframe(
            pd.DataFrame([asdict(r) for r in rules]), hide_index=True, width="stretch"
        )
        st.markdown("#### Matches in selected dataset")
        hits = evaluate_rules(df, rules)
        st.dataframe(
            hits, hide_index=True, width="stretch"
        ) if not hits.empty else st.info("No custom rule matches.")
    else:
        st.info("Create a rule to extend the built-in detectors.")
