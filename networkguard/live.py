from networkguard.export import csv_bytes

"""Bounded passive capture with a background detector and session-local metadata."""

from collections import deque
from pathlib import Path
from threading import Event, Lock, Thread, Timer
from time import monotonic
from uuid import uuid4

import pandas as pd
import streamlit as st
from scapy.all import AsyncSniffer, conf, rdpcap

from networkguard.capture import packet_record
from networkguard.engine import analyze
from networkguard.response import queue_incidents
from networkguard.rules import load_rules


class Monitor:
    def __init__(
        self,
        iface,
        duration=60,
        automatic=False,
        sniffer_factory=AsyncSniffer,
        capacity=5000,
        replay=None,
    ):
        if not 1 <= duration <= 300 or not 1 <= capacity <= 5000:
            raise ValueError("Capture bounds exceeded.")
        self.iface, self.duration, self.automatic = iface, duration, automatic
        self.factory = sniffer_factory
        self.replay = replay
        self.scope = ("replay-" if replay else "live-") + uuid4().hex[:12]
        self.buffer = deque(maxlen=capacity)
        self.lock = Lock()
        self.stop_signal = Event()
        self.ready = Event()
        self.thread = None
        self.count = 0
        self.total = 0
        self.events = {}
        self.status = "Ready"
        self.error = ""
        self.created = 0
        self._queued = set()

    def start(self):
        if self.thread is not None:
            raise RuntimeError("Start a new monitor for another session.")
        self.status = "Starting"
        self.thread = Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_signal.set()

    def _packet(self, packet):
        row = packet_record(packet)
        with self.lock:
            self.total += 1
            if row is not None:
                self.buffer.append(row)
                self.count += 1

    def snapshot(self):
        with self.lock:
            return (
                pd.DataFrame(list(self.buffer)),
                pd.DataFrame(list(self.events.values())),
                self.count,
                self.total,
            )

    def _analyze(self):
        df, _, _, _ = self.snapshot()
        if df.empty:
            return
        alerts = analyze(df, load_rules())
        order = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
        with self.lock:
            for _, r in alerts.iterrows():
                key = (r.get("Source IP"), r.get("Alert"), str(r.get("Target IP")))
                row = r.to_dict()
                before = self.events.get(key)
                # Keep strongest evidence for a rule/source/target over the session.
                if before is None or order.get(row.get("Severity"), 0) > order.get(
                    before.get("Severity"), 0
                ):
                    if len(self.events) >= 500 and key not in self.events:
                        self.events.pop(next(iter(self.events)))
                    self.events[key] = row
            candidates = pd.DataFrame(list(self.events.values()))
        if self.automatic and not candidates.empty:
            pending = candidates[candidates["Severity"].isin(["High", "Critical"])]
            for _, row in pending.iterrows():
                key = (row.get("Source IP"), row.get("Alert"))
                if key not in self._queued:
                    self.created += queue_incidents(
                        pd.DataFrame([row]), self.scope, automatic=True
                    )
                    self._queued.add(key)

    def _run(self):
        sniffer = None
        timer = None
        stop_lock = Lock()
        stopped = False

        def stop_driver():
            nonlocal stopped
            self.stop_signal.set()
            with stop_lock:
                if self.ready.is_set() and sniffer.running and not stopped:
                    sniffer.stop(join=False)
                    stopped = True

        def started():
            self.ready.set()
            if self.stop_signal.is_set():
                stop_driver()

        def receive(packet):
            if not self.stop_signal.is_set() and monotonic() < deadline:
                self._packet(packet)

        try:
            if self.replay is not None:
                self._replay()
                return
            sniffer = self.factory(
                iface=self.iface,
                promisc=False,
                store=False,
                prn=receive,
                started_callback=started,
            )
            # Scapy 2.8 rejects timeout on AsyncSniffer. Stop even during analysis.
            deadline = monotonic() + self.duration
            timer = Timer(self.duration, stop_driver)
            timer.daemon = True
            timer.start()
            sniffer.start()
            last = -float("inf")
            previous = -1
            while monotonic() < deadline and not self.stop_signal.is_set():
                if sniffer.thread is not None and not sniffer.thread.is_alive():
                    break
                if self.ready.is_set():
                    self.status = "Running"
                if monotonic() - last >= 2 and self.count != previous:
                    previous = self.count
                    self._analyze()
                    last = monotonic()
                self.stop_signal.wait(0.2)
            self.status = "Stopping"
            stop_driver()
            sniffer.join(timeout=5)
            if sniffer.thread is not None and sniffer.thread.is_alive():
                raise RuntimeError(
                    "Driver did not stop promptly. Restart the application before retrying."
                )
            self._analyze()
            self.status = "Stopped"
        except Exception as exc:  # noqa: BLE001 - surface driver and detector failures in status
            self.error = f"{type(exc).__name__}: {exc}"
            self.status = "Error"
        finally:
            if timer is not None:
                timer.cancel()
            self.stop_signal.set()
            if sniffer is not None and self.ready.is_set() and sniffer.running:
                try:
                    stop_driver()
                    sniffer.join(timeout=5)
                except (OSError, RuntimeError, AttributeError):
                    pass

    def _replay(self):
        packets = rdpcap(str(self.replay))
        self.ready.set()
        self.status = "Replaying"
        start = monotonic()
        last = 0
        first = float(packets[0].time) if packets else 0
        for packet in packets:
            wait = start + (float(packet.time) - first) / 4 - monotonic()
            if (
                self.stop_signal.wait(max(0, min(wait, self.duration)))
                or monotonic() - start >= self.duration
            ):
                break
            self._packet(packet)
            if monotonic() - last >= 2:
                last = monotonic()
                self._analyze()
        self._analyze()
        self.status = "Stopped"

    @property
    def active(self):
        return self.thread is not None and self.thread.is_alive()


def interfaces():
    return {
        str(dev.network_name): str(dev.description or dev.name)
        for dev in conf.ifaces.values()
    }


def page():
    st.caption(
        "Passive capture on one interface. Capture only traffic you are authorized to monitor. Metadata stays in memory."
    )
    current = st.session_state.get("live_monitor")
    active = current is not None and current.active
    if not active:
        mode = st.radio("Input", ["Demo replay", "Live interface"], horizontal=True)
        automatic = st.checkbox(
            "Automatically queue High / Critical incidents in SQLite"
        )
        if mode == "Demo replay":
            demo = (
                Path(__file__).resolve().parents[1] / "captures" / "portfolio_demo.pcap"
            )
            st.caption(
                "Replay the bundled synthetic capture at 4× delivery speed while preserving its original packet timestamps."
            )
            if st.button("Start demo replay", type="primary"):
                monitor = Monitor(None, 60, automatic, replay=demo)
                st.session_state["live_monitor"] = monitor
                monitor.start()
                st.rerun()
        else:
            if st.button("Refresh interface list"):
                try:
                    conf.ifaces.reload()
                except OSError as exc:
                    st.warning(f"Could not refresh interfaces: {exc}")
            options = interfaces()
            if options:
                iface = st.selectbox(
                    "Network interface", list(options), format_func=lambda i: options[i]
                )
                duration = st.selectbox(
                    "Capture duration (seconds)", [30, 60, 120, 300], index=1
                )
                authorized = st.checkbox("I am authorized to monitor this interface")
                if st.button("Start capture", type="primary", disabled=not authorized):
                    monitor = Monitor(iface, duration, automatic)
                    st.session_state["live_monitor"] = monitor
                    monitor.start()
                    st.rerun()
            else:
                st.info(
                    "No capture interfaces found. On Windows install Npcap and restart the app. Check driver permissions."
                )
    if current is None:
        st.info("Start the demo replay or select an authorized interface.")
        return

    @st.fragment(run_every=1 if active else None)
    def view():
        df, alerts, seen, total = current.snapshot()
        st.write(f"**State:** {current.status}  ·  Session {current.scope}")
        if current.replay:
            st.info("Synthetic replay. No network traffic is being captured.")
        if current.error:
            st.error(
                current.error + " — Check capture driver, adapter and permissions."
            )
        a, b, c, d = st.columns(4)
        a.metric("Packets observed", total)
        b.metric("IPv4 retained", len(df))
        c.metric("Alert groups", len(alerts))
        d.metric("Cases queued", current.created)
        st.caption(
            f"{seen - len(df):,} IPv4 records aged out of the {current.buffer.maxlen:,}-packet buffer. "
            "Alert groups retain strongest severity (up to 500 groups). Detection refreshes about every two seconds when traffic changes."
        )
        if current.active and st.button("Stop capture", key="stop_capture"):
            current.stop()
        if not df.empty:
            p = df.copy()
            p["UTC"] = pd.to_datetime(p["Time"], unit="s", utc=True).dt.floor("s")
            import altair as alt

            samples = (
                p.set_index("UTC").resample("1s").size().reset_index(name="Packets")
            )
            samples["Second"] = samples.UTC.dt.strftime("%H:%M:%S")
            st.markdown("#### IPv4 packets per second")
            chart = (
                alt.Chart(samples)
                .mark_area(
                    color="#38bdf8",
                    fillOpacity=0.2,
                    line={"color": "#38bdf8", "strokeWidth": 2},
                    point=len(samples) == 1,
                )
                .encode(
                    x=alt.X(
                        "UTC:T",
                        scale=alt.Scale(type="utc"),
                        axis=alt.Axis(
                            format="%H:%M:%S",
                            tickCount=6,
                            grid=False,
                            labelOverlap=True,
                        ),
                    ),
                    y=alt.Y(
                        "Packets:Q",
                        title=None,
                        axis=alt.Axis(tickMinStep=1, tickCount=5),
                    ),
                    tooltip=[alt.Tooltip("Second:N", title="UTC"), "Packets:Q"],
                )
            )
            st.altair_chart(
                chart.properties(height=230)
                .configure_axis(
                    labelFontSize=13,
                    labelColor="#c5d6ec",
                    gridColor="#27364a",
                    domain=False,
                )
                .configure_view(stroke=None),
                width="stretch",
                theme=None,
            )
            p["Time"] = (
                pd.to_datetime(df["Time"], unit="s", utc=True)
                .dt.strftime("%H:%M:%S.%f")
                .str[:-3]
            )
            st.markdown("#### Latest packet metadata")
            st.dataframe(
                p.tail(30)
                .sort_values("UTC", ascending=False, kind="stable")
                .drop(columns="UTC")
                .rename(columns={"Time": "Time (UTC)"}),
                hide_index=True,
                width="stretch",
            )
        st.markdown("#### Session alerts")
        if alerts.empty:
            st.info("No alert groups yet.")
        else:
            st.dataframe(alerts.iloc[::-1], hide_index=True, width="stretch")
            st.download_button(
                "Export session alerts",
                csv_bytes(alerts),
                "networkguard-live-alerts.csv",
                "text/csv",
            )
        if active and not current.active:
            st.rerun()

    view()
