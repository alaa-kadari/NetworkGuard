"""Shared pipeline across offline files and live metadata."""

import pandas as pd

from networkguard.detector import (
    detect_dns_tunneling,
    detect_high_traffic,
    detect_port_scans,
    detect_suspicious_dns,
)
from networkguard.rules import evaluate_rules, load_rules


def analyze(df, rules=None):
    if df.empty:
        return pd.DataFrame()
    if rules is None:
        rules = load_rules()
    return pd.concat(
        [
            detect_port_scans(df),
            detect_high_traffic(df),
            detect_suspicious_dns(df),
            detect_dns_tunneling(df),
            evaluate_rules(df, rules),
        ],
        ignore_index=True,
        sort=False,
    )
