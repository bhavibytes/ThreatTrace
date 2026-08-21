from datetime import datetime

from scapy.all import sniff, IP, TCP, UDP


def analyze_packet(packet):
    # Ignore packets that don't contain IPv4
    if not packet.haslayer(IP):
        return

    ip_layer = packet[IP]

    # Basic IP information
    timestamp = datetime.now().isoformat()
    src_ip = ip_layer.src
    dst_ip = ip_layer.dst
    protocol = ip_layer.proto
    packet_length = len(packet)

    # Default values
    src_port = None
    dst_port = None
    tcp_flags = None

    # TCP
    if packet.haslayer(TCP):
        tcp_layer = packet[TCP]

        src_port = tcp_layer.sport
        dst_port = tcp_layer.dport
        tcp_flags = str(tcp_layer.flags)

    # UDP
    elif packet.haslayer(UDP):
        udp_layer = packet[UDP]

        src_port = udp_layer.sport
        dst_port = udp_layer.dport

    # Display extracted information
    print(
        f"Time: {timestamp} | "
        f"Source: {src_ip} | "
        f"Destination: {dst_ip} | "
        f"Protocol: {protocol} | "
        f"Src Port: {src_port} | "
        f"Dst Port: {dst_port} | "
        f"Length: {packet_length} | "
        f"TCP Flags: {tcp_flags}"
    )


if __name__ == "__main__":
    print("[*] Starting packet capture...")

    sniff(
        prn=analyze_packet,
        count=10
    )

    print("[*] Capture complete.")