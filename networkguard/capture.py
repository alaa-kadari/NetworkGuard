import pandas as pd
import streamlit as st
from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, rdpcap


def packet_record(packet):
    if IP not in packet:
        return None

    ip = packet[IP]

    protocol = "Other"
    source_port = None
    destination_port = None
    dns_query = None

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

        # Initial connection probe: SYN set, ACK not set
        tcp_syn = bool(packet[TCP].flags & 0x02) and not bool(packet[TCP].flags & 0x10)

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport
        tcp_syn = False

    elif ICMP in packet:
        protocol = "ICMP"
        tcp_syn = False

    else:
        protocol = "Other"
        tcp_syn = False

    # Extract DNS query information
    if DNS in packet and DNSQR in packet:
        dns_layer = packet[DNS]

        # Only record DNS queries, not responses
        if dns_layer.qr == 0:
            query_name = packet[DNSQR].qname

            if isinstance(query_name, bytes):
                dns_query = query_name.decode("utf-8", errors="replace").rstrip(".")

    return {
        "Time": float(packet.time),
        "Source IP": ip.src,
        "Destination IP": ip.dst,
        "Protocol": protocol,
        "Source Port": source_port,
        "Destination Port": destination_port,
        "Length (bytes)": len(packet),
        "TCP SYN": tcp_syn,
        "DNS Query": dns_query,
    }


@st.cache_data(max_entries=3)
def analyze_pcap(file_path, file_size, modified_time):
    packets = rdpcap(file_path)
    records = [row for packet in packets if (row := packet_record(packet)) is not None]
    return pd.DataFrame(records), len(packets)
