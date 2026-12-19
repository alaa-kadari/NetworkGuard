from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import pandas as pd
import pytest
from pypdf import PdfReader
from streamlit.testing.v1 import AppTest

from networkguard import db
from networkguard import detector as d
from networkguard.behavior import behavior_findings
from networkguard.capture import analyze_pcap
from networkguard.providers import provider_query, public_ip
from networkguard.reports import intelligence_pdf
from networkguard.timeline import activity_bins
from networkguard.triage import local_candidates, rank_sources

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def packets():
    path = ROOT / "captures/portfolio_demo.pcap"
    return analyze_pcap(str(path), path.stat().st_size, path.stat().st_mtime)[0]


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DATABASE_PATH", tmp_path / "test.sqlite3")
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    from networkguard import rules

    monkeypatch.setattr(rules, "RULE_PATH", tmp_path / "rules.json")


@pytest.mark.parametrize(
    "n,level",
    [
        (99, None),
        (100, "Medium"),
        (199, "Medium"),
        (200, "High"),
        (499, "High"),
        (500, "Critical"),
    ],
)
def test_threshold(n, level):
    data = pd.DataFrame({"Time": [1] * n, "Source IP": ["10.0.0.1"] * n})
    result = d.detect_high_traffic(data)
    if level:
        assert result.iloc[0]["Severity"] == level
    else:
        assert result.empty


def test_demo(packets):
    assert d.detect_port_scans(packets).iloc[0]["Unique TCP ports"] == 15
    assert d.detect_dns_tunneling(packets).iloc[0]["Query Count"] == 3
    assert d.detect_suspicious_dns(packets).empty
    assert len(behavior_findings(packets)) == 3
    assert local_candidates(packets).iloc[0]["Private IP"] == "192.168.1.20"


def test_correlation():
    a = pd.DataFrame(
        {
            "Source IP": ["a", "a", "a", "b"],
            "Alert": ["High DNS Query Volume"] * 2
            + ["Possible DNS Tunneling", "Unusually Long DNS Query"],
        }
    )
    result = d.correlate_dns_alerts(a)
    assert result["Risk Score"].tolist() == [75]
    assert result.iloc[0].Severity == "Critical"


def test_unique_low_entropy():
    data = pd.DataFrame(
        {
            "Source IP": ["a"] * 3,
            "Time": [1, 2, 3],
            "DNS Query": [c * 30 + ".example.test" for c in "abc"],
        }
    )
    assert d.detect_dns_tunneling(data).empty


def test_dns_windows(packets):
    q = packets.dropna(subset=["DNS Query"]).copy()
    q["Time"] = [1, 2, 62]
    assert d.detect_dns_tunneling(q).empty
    q["Time"] = [1, 2, 61]
    assert len(d.detect_dns_tunneling(q)) == 1
    q["DNS Query"] = q["DNS Query"].iloc[0]
    assert d.detect_dns_tunneling(q).empty


def test_timeline():
    bins, _ = activity_bins(pd.Series([0, 0, 2, None, float("inf")]), 1)
    assert bins.Packets.tolist() == [2, 0, 1]


def test_score_and_report(packets):
    alerts = pd.concat([d.detect_port_scans(packets), d.detect_dns_tunneling(packets)])
    ranking = rank_sources(
        packets, alerts, behavior_findings(packets), pd.DataFrame(), {}, 1
    )
    assert ranking.iloc[0].Score == 55
    pdf = intelligence_pdf(pd.concat([ranking, ranking]), "demo", "All", (12, 6, 5))
    doc = PdfReader(BytesIO(pdf))
    assert len(doc.pages) == 2 and "192.168.1.20" in doc.pages[0].extract_text()


def test_db():
    db.initialize_database()
    db.initialize_database()
    a = {"Alert": "test", "Target IP": float("nan")}
    ident = db.generate_incident_id(a, "demo", 0)
    db.save_incident(ident, a, "Open", "")
    first = db.get_incident(ident)
    db.save_incident(ident, a, "Resolved", "analyst's note")
    assert len(db.get_all_incidents()) == 1
    assert db.get_incident(ident)["created_at"] == first["created_at"]
    assert db.get_incident(ident)["status"] == "Resolved"
    assert first["target_ip"] == "Not specified"
    assert db.delete_incident(ident) and not db.delete_incident(ident)


@pytest.mark.parametrize(
    "ip", ["10.0.0.1", "127.0.0.1", "192.0.2.10", "224.0.0.1", "invalid"]
)
def test_no_disclosure(ip):
    assert not public_ip(ip)
    with patch("networkguard.providers.HTTPSConnection") as client:
        with pytest.raises(ValueError):
            provider_query(ip, True)
        client.assert_not_called()


def test_provider():
    with patch("networkguard.providers.HTTPSConnection") as client:
        response = client.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = (
            b'{"ip":"8.8.8.8","success":true,"latitude":4,"longitude":5}'
        )
        assert provider_query("8.8.8.8", True)["lat"] == 4
        response.status = 429
        with pytest.raises(ValueError, match="quota"):
            provider_query("8.8.8.8", False, "fake")


def test_navigation():
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=20).run()
    assert not at.exception
    pages = [b.label for b in at.sidebar.button if b.key and b.key.startswith("nav_")]
    assert len(pages) == 17
    for page in pages:
        next(b for b in at.sidebar.button if b.label == page).click().run()
        assert not at.exception and not at.error, page
        if page == "Alert Investigation":
            next(b for b in at.button if b.label == "Save Incident").click().run()
            assert len(db.get_all_incidents()) == 1
        if page == "Incident History":
            at.text_area[0].set_value("Updated").run()
            next(b for b in at.button if b.label == "Save Changes").click().run()
            assert db.get_all_incidents()[0]["analyst_notes"] == "Updated"
            assert next(b for b in at.button if b.label == "Delete Incident").disabled
            at.checkbox[0].check().run()
            next(b for b in at.button if b.label == "Delete Incident").click().run()
            assert db.get_all_incidents() == []
