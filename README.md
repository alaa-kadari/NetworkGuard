# NetworkGuard

[![Tests](https://github.com/alaa-kadari/NetworkGuard/actions/workflows/tests.yml/badge.svg)](https://github.com/alaa-kadari/NetworkGuard/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.12-3776AB)
![Release](https://img.shields.io/badge/version-18.0-087F73)

**A local SOC dashboard for investigating IPv4 traffic.** Load a packet capture or monitor an authorized interface, follow alerts back to packet evidence, and document the investigation in SQLite.

Maintained by [@alaa-kadari](https://github.com/alaa-kadari) · [Quick start](#quick-start) · [Demo](#demonstration-workflow) · [Sample report](docs/sample-report.pdf)

![Security dashboard](docs/dashboard.png)

[Network topology](docs/topology.png) · [Network analysis](docs/network-analysis.png) · [Live replay](docs/replay.png)

*Generated from the bundled synthetic captures. No private network data is included.*

[Architecture and scoring](docs/architecture.md) · [Sample PDF intelligence report](docs/sample-report.pdf) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## Capabilities

| Area | Features |
| --- | --- |
| Traffic monitoring | PCAP/PCAPNG analysis, selectable interfaces, time-limited passive IPv4 capture and synthetic replay |
| Threat detection | Rolling port scan, volume, suspicious DNS and potential DNS tunneling rules; alert timeline and capture-wide DNS correlation |
| Threat intelligence | MITRE ATT&CK candidate references, optional AbuseIPDB and GeoIP lookups, explainable source risk ranking |
| Network awareness | Interactive observed-conversation graph, passive IP inventory, probable local device identification |
| Behavior and ML | Destination fan-out, traffic bursts, periodic SYN attempts and Isolation Forest source-window analysis |
| Rule management | Persistent local declarative rules for packet count, destination fan-out, SYN port count and DNS query count |
| Response | Deduplicated high-priority case creation, optional live-session auto-queue, response plan export, SQLite incident status and notes |
| Reporting | CSV evidence and filtered reports, incident and intelligence PDFs, spreadsheet-safe text exports |

## How it works

```mermaid
flowchart LR
  A[PCAP or PCAPNG] --> C[IPv4 metadata]
  B[Live interface or replay] --> D[Bounded buffer]
  D --> C
  C --> E[Detection rules]
  C --> F[Behavioral patterns]
  C --> G[Isolation Forest review]
  E --> H[Source ranking]
  F --> H
  H --> J[PDF and CSV reports]
  E --> K[Incident queue]
  K --> L[(SQLite)]
```

The dashboard uses Python, Streamlit and Altair. Scapy reads traffic, pandas aggregates packet records, scikit-learn scores unusual activity, and ReportLab generates PDFs.

## Dashboard guide

Choose the active dataset at the top of the sidebar. The 17 pages are grouped under Monitor, Analyze, Investigate and Respond. Live Monitoring and Incident History have their own session and storage controls.

Overview counts alerts from built-in and enabled custom rules. Flagged sources counts distinct source addresses with at least one alert. Its percentage uses all observed IPv4 sources as the denominator. Severity bars show the share of all rule alerts. The topology shows the busiest directed IP pairs after filtering, with coverage measured against all IPv4 packets. The same address can send and receive traffic.

## Quick start

The included demos run without capture privileges or API keys. Keep this release in a separate folder from earlier versions and preserve your old database.

### Windows

Install Python 3.12 (tested baseline). Extract the entire ZIP. Double-click **Start-NetworkGuard.cmd**. The launcher creates a local virtual environment, installs dependencies on the first run, and opens the local dashboard.

If you prefer PowerShell, open it in the extracted project folder.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

If `py` is missing but `python` works, use `python -m venv .venv`. If both commands fail, install Python and enable PATH during setup. Keep the terminal open while using the dashboard; Ctrl+C stops the server.

For Linux/macOS use `python3 -m venv .venv` and `.venv/bin/python` for the two subsequent commands. If a dependency does not support your installed Python version, use Python 3.12.

### Live interface setup

On Windows install [Npcap](https://npcap.com/#download), restart NetworkGuard, and ensure the chosen adapter can be opened by your user account. See [Scapy installation](https://scapy.readthedocs.io/en/latest/installation.html) and the [Npcap user guide](https://npcap.com/guide/npcap-users-guide.html) for driver and permission details. Linux/macOS may also require capture permissions. Capture only interfaces and traffic you are authorized to inspect.

Open **Live Monitoring**, select **Live interface**, pick Wi-Fi or Ethernet, choose a duration, acknowledge authorization and start. New metadata and grouped alerts refresh as packets arrive. For a driver-free demonstration, choose **Demo replay**. It replays the synthetic capture at four times the delivery speed and retains original packet timestamps. Select the retained snapshot under **Active dataset** to inspect it on other pages.

The worker records IPv4 metadata, including DNS query names, in a bounded 5,000-packet session buffer. It keeps up to 500 alert groups by rule/source/target, retaining the strongest severity. The offline analysis pages recompute findings for the selected file or retained window. They may differ from the cumulative live alert list when the buffer rolls over. Detection refreshes approximately every two seconds when data changes. It can lag or miss events under heavy traffic. Capture stops at the selected time limit or on Stop; closing the browser alone does not immediately stop it. Raw payloads are not retained and packet capture is never started automatically.

## Demonstration workflow

1. Select **portfolio_demo.pcap** (98 synthetic packets). Overview and Threat Intelligence show two built-in alerts for 192.168.1.20. Its priority is High, 55/100. Download the intelligence PDF.
2. Visit **Network Topology** and select a focus IP; hover over nodes and conversation edges. Open **Asset Inventory** to explore packet counts, peers and observation times.
3. Open **Behavioral Analysis**. Three review candidates show destination fan-out, periodic attempts and a traffic burst. **My Device** suggests 192.168.1.20 for this synthetic capture.
4. Open **Custom Rules**. Create an enabled **TCP SYN ports** rule at 15 ports within 60 seconds, then check the match table and Threat Detection. Delete or disable that rule to restore the original demo score.
5. Select **traffic_model_demo.pcap**, which contains a varied early baseline and subsequent unusual TCP activity. Open **ML Anomalies**. Review the anomalous source 10.10.0.99 and compare features with baseline medians.
6. Return to the first capture and open **Response Center**. Queue High/Critical cases, inspect the playbook and download a response plan. Open Incident History to document and resolve cases.
7. Run **Live Monitoring → Demo replay**. Enable auto-queue if you wish to demonstrate the response workflow. This stores local cases but never modifies your firewall or isolates hosts.

## Optional IP context

**IP Reputation** accepts an [AbuseIPDB](https://www.abuseipdb.com/) API key in a masked field or the environment variable `ABUSEIPDB_API_KEY`. **GeoIP Map** uses [ipwho.is](https://ipwhois.io/documentation). The bundled synthetic captures intentionally contain no eligible public addresses.

Only an explicit lookup sends the selected public IPv4 address to the provider. Map tiles load externally. Cache entries expire after one hour. Reputation is contextual; geography is approximate. Keep credentials out of screenshots and commits.

## Tests

In an activated virtual environment:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m ruff check .
```

The test suite covers rule boundaries, DNS, reports, all 17 navigation pages, SQLite workflows, provider error handling, topology/inventory, ML determinism, custom rules, synthetic replay, and capture-worker behavior with a simulated driver. GitHub Actions runs the same checks on push or pull request.

## Security and limitations

- Intended for a single analyst running locally on loopback. Keep that binding unless you implement authentication and access controls.
- Offline parsing reads PCAPs into memory. Start with small captures. IPv6, encrypted-content inspection and packet loss measurement are outside this release.
- Live visibility depends on the selected interface, drivers and network placement. The passive graph shows traffic relationships, not physical wiring. Inventory lists IP endpoints, not unique physical assets. No active network scans are performed.
- Rule and ML findings are review candidates. The Isolation Forest learns on earlier occupied time windows of the current capture; an unsuitable baseline can lead to false positives or misses. Scores do not establish attack likelihood.
- Response automation creates local investigation cases and response plans. Any firewall blocking or host isolation requires separate analyst approval and action.
- Rules and incidents are saved under `data/`. This release uses a new database and does not modify or migrate earlier incident history. Back up the folder with the application stopped.
- A clean ZIP and deny-by-default ignore patterns for captures and database files protect the supplied repository. Before public publication, inspect staged files for any newly added secrets, packet captures or analyst records.

For score details and module responsibilities, see [architecture](docs/architecture.md).
