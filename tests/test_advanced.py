import time
from pathlib import Path
from threading import Event, Thread
from unittest.mock import patch

import pandas as pd
import pytest
from scapy.all import rdpcap
from streamlit.testing.v1 import AppTest

from networkguard import db, live, ml, rules
from networkguard.assets import inventory, links
from networkguard.capture import analyze_pcap
from networkguard.engine import analyze
from networkguard.response import queue_incidents

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def isolate(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "DATABASE_PATH", tmp_path / "db.sqlite")
    monkeypatch.setattr(rules, "RULE_PATH", tmp_path / "rules.json")
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    db.initialize_database()


def demo(name="portfolio_demo.pcap"):
    p = ROOT / "captures" / name
    return analyze_pcap(str(p), p.stat().st_size, p.stat().st_mtime)[0]


def test_inventory():
    df = demo()
    inv = inventory(df)
    assert inv.Sent.sum() == inv.Received.sum() == len(df)
    assert len(inv) == len(set(df["Source IP"]) | set(df["Destination IP"]))
    assert inv.set_index("IP").loc["192.168.1.20", "Address type"] == "Private"
    focused = links(df, "192.168.1.20", 40)
    assert (
        (focused["Source IP"] == "192.168.1.20")
        | (focused["Destination IP"] == "192.168.1.20")
    ).all()


def test_custom_rules_persistence():
    df = demo()
    r = rules.Rule("Scan lab", "TCP SYN ports", 15, 60, "High")
    rules.save_rules([r])
    assert rules.load_rules() == [r]
    alerts = analyze(df)
    assert alerts["Alert"].str.startswith("Custom:").sum() == 1
    r2 = rules.Rule("Scan lab", "TCP SYN ports", 15, 60, "High", False)
    rules.save_rules([r2])
    assert not analyze(df)["Alert"].str.startswith("Custom:").any()
    rules.save_rules([])
    assert rules.load_rules() == []


@pytest.mark.parametrize(
    "args",
    [
        ("", "Packets", 1, 1, "High"),
        ("x", "__import__", 1, 1, "High"),
        ("x", "Packets", 0, 10, "High"),
        ("x", "Packets", 1, 61, "High"),
        ("x", "Packets", 1, 1, "Risk"),
    ],
)
def test_invalid_rule(args):
    with pytest.raises(ValueError):
        rules.Rule(*args)


def test_custom_window_boundary():
    df = pd.DataFrame(
        {
            "Time": [0, 0, 10, 11],
            "Source IP": ["10.1.1.1"] * 4,
            "Destination IP": ["192.0.2.1"] * 4,
            "TCP SYN": [True] * 4,
            "Destination Port": [1, 1, 2, 3],
            "DNS Query": [None] * 4,
        }
    )
    hits = rules.evaluate_rules(
        df, [rules.Rule("unique ports", "TCP SYN ports", 2, 10, "Medium")]
    )
    assert len(hits) == 1 and "2 tcp syn ports" in hits.iloc[0].Details
    assert rules.evaluate_rules(
        df, [rules.Rule("unique ports", "TCP SYN ports", 3, 10, "Medium")]
    ).empty


def test_ml_demo():
    result, baseline, cut = ml.detect(demo("traffic_model_demo.pcap"))
    assert cut > 0 and len(baseline) == 6
    assert result[result["Source IP"] == "10.10.0.99"].Candidate.all()
    result2, _, _ = ml.detect(demo("traffic_model_demo.pcap"))
    pd.testing.assert_frame_equal(result, result2)
    assert ml.detect(demo().head(2))[0] is None


def test_response_idempotent():
    a = analyze(demo())
    assert queue_incidents(a, "test", automatic=True) == 1
    before = db.get_all_incidents()[0]
    db.save_incident(
        before["incident_id"], a.iloc[0], "Resolved", "Verified by analyst"
    )
    assert queue_incidents(a, "test", automatic=True) == 0
    assert db.get_all_incidents()[0]["analyst_notes"] == "Verified by analyst"
    assert queue_incidents(a, "test") == 1


def test_driver_and_buffer():
    packets = rdpcap(str(ROOT / "captures/portfolio_demo.pcap"))

    class FakeSniffer:
        def __init__(self, **kwargs):
            assert kwargs["store"] is False and kwargs["promisc"] is False
            self.kwargs = kwargs
            self.running = False
            self.signal = Event()

        def start(self):
            self.running = True

            def sender():
                self.kwargs["started_callback"]()
                for packet in packets:
                    self.kwargs["prn"](packet)
                self.signal.wait(2)
                self.running = False

            self.thread = Thread(target=sender)
            self.thread.start()

        def stop(self, join=False):
            self.signal.set()

        def join(self, timeout):
            self.thread.join(timeout)

    m = live.Monitor("test", duration=5, automatic=True, sniffer_factory=FakeSniffer)
    m.start()
    assert m.ready.wait(2)
    deadline = time.monotonic() + 3
    while m.count < len(packets) and time.monotonic() < deadline:
        time.sleep(0.01)
    m.stop()
    m.thread.join(10)
    assert not m.active and m.status == "Stopped", m.error
    data, events, seen, total = m.snapshot()
    assert seen == total == len(data) == 98
    assert len(events) == 2 and m.created == 1
    assert len(db.get_all_incidents()) == 1
    b = live.Monitor("test", capacity=3)
    for p in packets[:5]:
        b._packet(p)
    assert len(b.snapshot()[0]) == 3 and b.count == 5


def test_driver_error():
    def broken(**kwargs):
        raise PermissionError("driver unavailable")

    m = live.Monitor("test", sniffer_factory=broken)
    m.start()
    m.thread.join(2)
    assert m.status == "Error" and "driver unavailable" in m.error


def test_replay_no_live_driver():
    m = live.Monitor(None, replay=ROOT / "captures/portfolio_demo.pcap")
    m.stop_signal.wait = lambda delay: False
    with patch("networkguard.live.monotonic", return_value=0):
        m._run()
    assert m.status == "Stopped" and m.count == 98 and len(m.snapshot()[1]) == 2


def test_ml_page_and_rule_form():
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=20).run()
    next(b for b in at.sidebar.button if b.label == "Custom Rules").click().run()
    at.text_input[0].set_value("Review packets")
    next(b for b in at.button if b.label == "Save rule").click().run()
    assert not at.exception and rules.load_rules()[0].name == "Review packets"
    next(b for b in at.sidebar.button if b.label == "ML Anomalies").click().run()
    assert not at.exception
    # Extra captures can change the alphabetic ordering of the sidebar.
    dataset = next(box for box in at.sidebar.selectbox if box.label == "Active dataset")
    target = "traffic_model_demo.pcap"
    assert target in dataset.options, f"Missing {target} in captures/"
    dataset.select_index(dataset.options.index(target)).run()
    assert not at.exception
    metrics = {metric.label: metric.value for metric in at.metric}
    assert "Anomaly candidates" in metrics, [info.value for info in at.info]
    assert int(metrics["Anomaly candidates"]) > 0


def test_csv_formula_escape():
    import pandas as pd

    from networkguard.export import csv_bytes

    values = ["=SUM(A1:A2)", "  +1", "@example", "\ttext", "safe"]
    frame = pd.DataFrame({"Evidence": values, "Count": [1, 2, 3, 4, -5]})
    exported = csv_bytes(frame).decode("utf-8-sig")
    assert "'=SUM(A1:A2)" in exported
    assert "'  +1" in exported
    assert "'@example" in exported
    assert "'\ttext" in exported
    assert "safe,-5" in exported
    assert frame["Evidence"].tolist() == values
