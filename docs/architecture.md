# How NetworkGuard processes a capture

## Packet and evidence flow

```mermaid
flowchart TD
    A["PCAP or PCAPNG"] --> B["Scapy IPv4 parser"]
    B --> C["Rule detectors"]
    B --> D["Behavior windows"]
    B --> E["Device candidates"]
    C --> F["DNS correlation"]
    C --> G["ATT&CK candidates"]
    C --> H["Source ranking"]
    D --> H
    F --> H
    G --> H
    I["Cached manual IP lookups"] --> H
    H --> J["Intelligence CSV and PDF"]
    C --> K["Alert investigation"]
    K --> L["Local SQLite incidents"]
    K --> M["Incident CSV and PDF"]
```

## Module boundaries

| Module in networkguard/ | Responsibility |
|---|---|
| capture.py | Cache and parse local captures into packet rows |
| detector.py | Rule windows, DNS correlation and recommendations |
| behavior.py | Burst, fan-out and periodicity review |
| triage.py | Device evidence and source ranking |
| attack.py | Candidate references and analyst guidance |
| providers.py | Address validation, HTTPS lookups and session cache |
| db.py | Parameterized SQLite operations and incident identity |
| reports.py | Incident and filtered source PDFs |
| ui.py | Shared sidebar navigation and dashboard styling |
| overview.py, timeline.py, network.py, explorer.py | Traffic visualization and packet filtering |
| intelligence.py, threats.py, investigation.py, history.py | Analyst workflows |

The root app.py initializes storage, routes pages and combines raw alerts. Incident History remains available without a capture. A saved incident ID incorporates the capture filename, alert index and normalized evidence. Renaming the file or changing alert order can create a different ID. Keep the original capture with any case records.

## How to read a score

| Component | Points |
|---|---|
| Highest rule severity | Critical 75, High 50, Medium 25, Low 10 |
| Extra distinct rules | 5 each, maximum 10 |
| Different behavioral patterns | 10 each, maximum 20 |
| Fresh reputation lookup | Round 15% of the provider score, maximum 15 |

Clamp the sum to 100. Critical starts at 75, High at 50, Medium at 25 and Low at 1. Zero is unscored. A traffic burst adds no points if high traffic already matched. A missing lookup adds zero. Locations, DNS summaries and ATT&CK references add no points. Rules can share underlying packets, and the ranking covers the entire capture.

DNS correlation separately counts each matching DNS rule once per source, requiring two distinct types. Volume and long queries each add 25, and possible tunneling adds 50. A correlation can span unrelated time windows. Candidate links refer to [T1046](https://attack.mitre.org/techniques/T1046/) and [T1071.004](https://attack.mitre.org/techniques/T1071/004/).

## v10 foundation

The v10 package modularizes the v9 UI and includes a rebuilt SQLite adapter. It restores DNS correlation to the saved detector, preserves peak traffic and DNS volume evidence during continuous alerts, and timestamps long DNS findings. The new report exports the filtered ranking in groups of nine sources per page. Long evidence labels may be shortened in the PDF. Use CSV for full fields.

## Monitoring and response (v11–v18)

```mermaid
flowchart TD
  A["PCAP file"] --> B["IPv4 packet records"]
  C["Authorized interface or demo replay"] --> D["Bounded metadata buffer"]
  D --> B
  B --> E["Built-in and custom rules"]
  B --> F["Behavioral patterns"]
  B --> G["Asset inventory and conversation graph"]
  B --> M["Isolation Forest review"]
  E --> H["Source ranking"]
  F --> H
  E --> I["Case queue and analyst evidence"]
  I --> J["SQLite incident history"]
  H --> K["CSV and PDF exports"]
```

| Added module | Purpose |
|---|---|
| live.py | Timed background capture/replay, bounded session memory and alert groups |
| engine.py | Shared built-in and custom detector execution |
| assets.py | Observed endpoint inventory and interactive conversation graph |
| ml.py | Isolation Forest on source-window features |
| rules.py | Validated declarative window rules and atomic JSON persistence |
| response.py | Idempotent local case creation and downloadable playbooks |
| export.py | CSV text escaping for spreadsheet safety |

For ML, source activity is aggregated into fixed UTC-aligned windows. Features are packets, bytes, distinct destinations, distinct ports, SYN packets and DNS queries. The earlier time split trains the forest; the later time split is evaluated against a threshold from baseline scores. At least 20 training source-windows, 5 evaluation source-windows and 10 occupied time bins are required. Candidate flags do not alter the transparent v9 priority calculation.

Automation in a live/replay session queues High and Critical rule findings only if enabled before start. The response case key combines dataset/session, source and rule. The database uses insert-if-absent so existing notes and status survive repeated queuing. Analyst playbooks are proposed actions; the application never executes network blocking or host isolation.
