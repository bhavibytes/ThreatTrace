import math
import re
from collections import Counter
from datetime import datetime

from scapy.all import sniff, IP, UDP, DNS, DNSQR


DNS_PORT = 53


def shannon_entropy(text):
    if not text:
        return 0.0

    counts = Counter(text)
    length = len(text)

    entropy = 0.0

    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy


def analyze_domain(domain):
    domain = domain.rstrip(".")

    labels = domain.split(".")

    longest_label = max(
        (len(label) for label in labels),
        default=0
    )

    entropy = shannon_entropy(domain)

    digit_count = sum(
        character.isdigit()
        for character in domain
    )

    special_count = len(
        re.findall(r"[^a-zA-Z0-9.-]", domain)
    )

    return {
        "domain": domain,
        "length": len(domain),
        "label_count": len(labels),
        "longest_label": longest_label,
        "entropy": round(entropy, 3),
        "digit_ratio": round(
            digit_count / max(len(domain), 1),
            3
        ),
        "special_count": special_count
    }


def analyze_dns_packet(packet):
    if not packet.haslayer(DNS):
        return

    if not packet.haslayer(DNSQR):
        return

    dns = packet[DNS]

    query = packet[DNSQR].qname

    if isinstance(query, bytes):
        query = query.decode(
            "utf-8",
            errors="ignore"
        )

    result = analyze_domain(query)

    suspicious_reasons = []

    # Long domain
    if result["length"] > 100:
        suspicious_reasons.append(
            "very_long_domain"
        )

    # Long label
    if result["longest_label"] > 50:
        suspicious_reasons.append(
            "long_subdomain_label"
        )

    # High entropy
    if result["entropy"] > 4.0:
        suspicious_reasons.append(
            "high_entropy"
        )

    # High digit ratio
    if result["digit_ratio"] > 0.30:
        suspicious_reasons.append(
            "high_digit_ratio"
        )

    if suspicious_reasons:
        status = "SUSPICIOUS"
    else:
        status = "NORMAL"

    print(
        f"\nTime: {datetime.now().isoformat()}"
        f"\nQuery: {result['domain']}"
        f"\nLength: {result['length']}"
        f"\nLabels: {result['label_count']}"
        f"\nLongest label: {result['longest_label']}"
        f"\nEntropy: {result['entropy']}"
        f"\nDigit ratio: {result['digit_ratio']}"
        f"\nStatus: {status}"
    )

    if suspicious_reasons:
        print(
            "Reasons:",
            ", ".join(suspicious_reasons)
        )


if __name__ == "__main__":

    print("[*] DNS tunneling detector started...")
    print("[*] Monitoring DNS queries...\n")

    sniff(
        filter="udp port 53",
        prn=analyze_dns_packet,
        count=30
    )

    print("\n[*] DNS monitoring complete.")