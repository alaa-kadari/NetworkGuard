"""Exercise the real Scapy sniffer with a local packet pipe, without a NIC."""

import pytest
from scapy.automaton import ObjectPipe
from scapy.layers.inet import IP, UDP
from scapy.sendrecv import AsyncSniffer

from networkguard.live import Monitor


@pytest.mark.parametrize("manual", [False, True])
def test_scapy_stop(manual):
    pipe = ObjectPipe()
    drivers = []

    def factory(**kwargs):
        assert "timeout" not in kwargs
        kwargs.pop("iface")
        driver = AsyncSniffer(opened_socket=pipe, **kwargs)
        drivers.append(driver)
        return driver

    monitor = Monitor("synthetic", duration=5 if manual else 1, sniffer_factory=factory)
    try:
        monitor.start()
        assert monitor.ready.wait(2), monitor.error
        pipe.send(IP(src="192.0.2.1", dst="192.0.2.2") / UDP())
        for _ in range(50):
            if monitor.count:
                break
            monitor.stop_signal.wait(0.01)
        if manual:
            monitor.stop()
        monitor.thread.join(3)
        assert monitor.status == "Stopped", monitor.error
        assert monitor.count == 1
        assert not drivers[0].thread.is_alive()
    finally:
        monitor.stop()
        monitor.thread.join(6)
        pipe.close()
