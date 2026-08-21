from datetime import datetime
from collections import defaultdict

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
    # Only process IPv4 traffic
    if not packet.haslayer(IP):
        return

    ip_layer = packet[IP]

    src_ip = ip_layer.src
    dst_ip = ip_layer.dst

    src_port = None
    dst_port = None
    protocol = "OTHER"
    tcp_flag = None

    # TCP
    if packet.haslayer(TCP):
        tcp_layer = packet[TCP]

        src_port = tcp_layer.sport
        dst_port = tcp_layer.dport
        protocol = "TCP"
        tcp_flag = str(tcp_layer.flags)

    # UDP
    elif packet.haslayer(UDP):
        udp_layer = packet[UDP]

        src_port = udp_layer.sport
        dst_port = udp_layer.dport
        protocol = "UDP"

    else:
        return

    # Create a unique flow identifier
    flow_key = (
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol
    )

    current_time = datetime.now()

    # First packet in this flow
    if flows[flow_key]["start_time"] is None:
        flows[flow_key]["start_time"] = current_time

    # Update flow information
    flows[flow_key]["last_time"] = current_time
    flows[flow_key]["packet_count"] += 1
    flows[flow_key]["byte_count"] += len(packet)

    if tcp_flag:
        flows[flow_key]["tcp_flags"].append(tcp_flag)


def display_flows():
    print("\n" + "=" * 80)
    print("NETWORK FLOWS")
    print("=" * 80)

    for flow_key, flow in flows.items():

        src_ip, dst_ip, src_port, dst_port, protocol = flow_key

        duration = (
            flow["last_time"] - flow["start_time"]
        ).total_seconds()

        print(
            f"\nSource:        {src_ip}:{src_port}"
            f"\nDestination:   {dst_ip}:{dst_port}"
            f"\nProtocol:      {protocol}"
            f"\nPackets:       {flow['packet_count']}"
            f"\nBytes:         {flow['byte_count']}"
            f"\nDuration:      {duration:.4f} seconds"
            f"\nTCP Flags:     {flow['tcp_flags']}"
        )


if __name__ == "__main__":

    print("[*] Capturing network traffic...")
    print("[*] Capturing 100 packets...\n")

    sniff(
        prn=process_packet,
        count=100
    )

    print("[*] Capture complete.")

    display_flows()