from networkguard.export import csv_bytes

"""Isolation Forest over chronological per-source traffic windows."""

import pandas as pd
import streamlit as st
from sklearn.ensemble import IsolationForest

FEATURES = ["Packets", "Bytes", "Destinations", "Ports", "SYNs", "DNS queries"]


def windows(df, seconds=5):
    work = df.copy()
    work["Window"] = (pd.to_numeric(work["Time"]) // seconds) * seconds
    return (
        work.groupby(["Window", "Source IP"])
        .agg(
            Packets=("Time", "size"),
            Bytes=("Length (bytes)", "sum"),
            Destinations=("Destination IP", "nunique"),
            Ports=("Destination Port", "nunique"),
            SYNs=("TCP SYN", "sum"),
            **{"DNS queries": ("DNS Query", "count")},
        )
        .reset_index()
        .sort_values("Window")
    )


def detect(df, seconds=5, fraction=0.6, sensitivity=0.05):
    data = windows(df, seconds)
    ticks = sorted(data["Window"].unique())
    if len(ticks) < 10:
        return None, None, None
    cut = ticks[max(1, min(len(ticks) - 1, int(len(ticks) * fraction)))]
    train = data[data["Window"] < cut]
    evals = data[data["Window"] >= cut].copy()
    if len(train) < 20 or len(evals) < 5:
        return None, None, None
    model = IsolationForest(
        n_estimators=100,
        random_state=42,
        n_jobs=1,
        contamination="auto",
        max_samples=min(len(train), 256),
    )
    model.fit(train[FEATURES])
    threshold = float(
        pd.Series(model.score_samples(train[FEATURES])).quantile(sensitivity)
    )
    evals["Anomaly score"] = -model.score_samples(evals[FEATURES])
    evals["Candidate"] = evals["Anomaly score"] > -threshold
    evals["UTC"] = pd.to_datetime(evals["Window"], unit="s", utc=True)
    return (
        evals.sort_values("Anomaly score", ascending=False),
        train[FEATURES].median(),
        -threshold,
    )


def page(df):
    st.caption(
        "Unsupervised Isolation Forest · Learns from earlier time windows and evaluates later windows. Anomaly scores are relative to the baseline and do not establish malicious intent."
    )
    a, b, c = st.columns(3)
    seconds = a.selectbox("Window seconds", [5, 10, 30])
    fraction = b.slider("Baseline fraction", 0.4, 0.8, 0.6, 0.1)
    sensitivity = c.select_slider(
        "Baseline tail cutoff", options=[0.01, 0.05, 0.1], value=0.05
    )
    results, med, threshold = detect(df, seconds, fraction, sensitivity)
    if results is None:
        st.info(
            "Insufficient chronological data. Use traffic_model_demo.pcap or a longer capture (at least 20 training source-windows, 5 evaluation windows and 10 occupied time bins)."
        )
        return
    a, b, c = st.columns(3)
    a.metric("Evaluation windows", len(results))
    b.metric("Anomaly candidates", int(results.Candidate.sum()))
    c.metric("Score cutoff", f"{threshold:.3f}")
    st.dataframe(results.drop(columns="Window"), hide_index=True, width="stretch")
    chosen = st.selectbox(
        "Review source-window",
        results.index.tolist(),
        format_func=lambda i: (
            f"{results.loc[i, 'Source IP']} · {results.loc[i, 'UTC']}"
        ),
    )
    row = results.loc[chosen]
    st.dataframe(
        pd.DataFrame(
            {
                "Feature": FEATURES,
                "Observed": [row[x] for x in FEATURES],
                "Baseline median": [med[x] for x in FEATURES],
            }
        ),
        hide_index=True,
        width="stretch",
    )
    st.caption(
        "Baseline medians provide investigation context, not explanations of individual tree decisions. A compromised or unrepresentative baseline can produce misleading scores."
    )
    st.download_button(
        "Export evaluated windows",
        csv_bytes(results),
        "networkguard-ml.csv",
        "text/csv",
    )
