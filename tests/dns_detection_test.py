import sys
import os
import random
import string

# Add the project root directory to Python's import path
PROJECT_ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        ".."
    )
)

sys.path.insert(0, PROJECT_ROOT)


from scapy.all import DNS, DNSQR

from src.detection.dns_behavior import (
    analyze_query,
    evaluate_domains,
    DNS_STATS
)


def random_label(length=45):
    """
    Generate a random high-entropy DNS label.
    """

    characters = (
        string.ascii_letters +
        string.digits
    )

    return "".join(
        random.choice(characters)
        for _ in range(length)
    )


def create_dns_packet(domain):
    """
    Create a synthetic DNS query packet.
    """

    return DNS(
        rd=1,
        qd=DNSQR(
            qname=domain
        )
    )


def generate_normal_traffic():
    """
    Generate normal-looking DNS queries.
    """

    print(
        "[*] Generating normal DNS traffic..."
    )

    domains = [
        "www.example.com",
        "api.example.com",
        "mail.example.com",
        "cdn.example.com",
        "login.example.com",
    ]

    for domain in domains:

        packet = create_dns_packet(
            domain
        )

        analyze_query(packet)


def generate_tunnel_traffic():
    """
    Generate synthetic DNS-tunneling-like
    queries using long random labels.
    """

    print(
        "[*] Generating simulated DNS tunnel traffic..."
    )

    for _ in range(30):

        label = random_label(45)

        domain = (
            label +
            ".example.com"
        )

        packet = create_dns_packet(
            domain
        )

        analyze_query(packet)


if __name__ == "__main__":

    print("=" * 80)
    print("DNS TUNNELING DETECTION TEST")
    print("=" * 80)

    # Start with a clean dataset
    DNS_STATS.clear()

    # Generate baseline traffic
    generate_normal_traffic()

    # Generate synthetic tunnel-like traffic
    generate_tunnel_traffic()

    print(
        "\n[*] Test traffic generated."
    )

    # Analyze everything
    evaluate_domains()