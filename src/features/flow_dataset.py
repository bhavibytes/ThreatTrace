from datetime import datetime
from collections import defaultdict
import csv
import os

from scapy.all import sniff, IP, TCP, UDP


flows = defaultdict(
    lambda: {
        "start_time": None,
        "last_time": None,
        "packet_count": 0,
        "byte_count": 0,
        "tcp_flags": []
    }
)


def process_packet(packet):
    if not packet.haslayer(IP):
        return

    ip_layer = packet[IP]

    src_ip = ip_layer.src
    dst_ip = ip_layer.dst

    src_port = None
    dst_port = None
    protocol = None
    tcp_flag = None

    if packet.haslayer(TCP):
        tcp_layer = packet[TCP]

        src_port = tcp_layer.sport
        dst_port = tcp_layer.dport
        protocol = "TCP"
        tcp_flag = str(tcp_layer.flags)

    elif packet.haslayer(UDP):
        udp_layer = packet[UDP]

        src_port = udp_layer.sport
        dst_port = udp_layer.dport
        protocol = "UDP"

    else:
        return

    flow_key = (
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol
    )

    current_time = datetime.now()

    if flows[flow_key]["start_time"] is None:
        flows[flow_key]["start_time"] = current_time

    flows[flow_key]["last_time"] = current_time
    flows[flow_key]["packet_count"] += 1
    flows[flow_key]["byte_count"] += len(packet)

    if tcp_flag:
        flows[flow_key]["tcp_flags"].append(tcp_flag)


def save_flows():

    output_file = "data/processed/network_flows.csv"

    os.makedirs(
        os.path.dirname(output_file),
        exist_ok=True
    )

    rows = []

    for flow_key, flow in flows.items():

        src_ip, dst_ip, src_port, dst_port, protocol = flow_key

        duration = (
            flow["last_time"] - flow["start_time"]
        ).total_seconds()

        packet_count = flow["packet_count"]
        byte_count = flow["byte_count"]

        packets_per_second = (
            packet_count / duration
            if duration > 0
            else packet_count
        )

        bytes_per_second = (
            byte_count / duration
            if duration > 0
            else byte_count
        )

        rows.append({
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "packet_count": packet_count,
            "byte_count": byte_count,
            "duration": round(duration, 4),
            "packets_per_second": round(
                packets_per_second, 4
            ),
            "bytes_per_second": round(
                bytes_per_second, 4
            ),
            "tcp_flags": ",".join(
                flow["tcp_flags"]
            )
        })

    fieldnames = [
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "packet_count",
        "byte_count",
        "duration",
        "packets_per_second",
        "bytes_per_second",
        "tcp_flags"
    ]

    with open(
        output_file,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(rows)

    print(f"[*] Saved {len(rows)} flows")
    print(f"[*] Output: {output_file}")


if __name__ == "__main__":

    print("[*] Starting network capture...")
    print("[*] Capturing 1000 packets...\n")

    sniff(
        prn=process_packet,
        count=1000
    )

    print("\n[*] Capture complete.")

    save_flows()