import math
from collections import Counter, defaultdict
from datetime import datetime

from scapy.all import sniff, DNSQR


DNS_STATS = defaultdict(
    lambda: {
        "queries": 0,
        "unique_queries": set(),
        "total_length": 0,
        "total_entropy": 0.0,
        "max_label_length": 0,
        "first_seen": None,
        "last_seen": None,
    }
)


def shannon_entropy(text):
    """
    Calculate Shannon entropy for a string.
    Higher values generally indicate greater character diversity.
    """

    if not text:
        return 0.0

    counts = Counter(text)
    length = len(text)

    entropy = 0.0

    for count in counts.values():
        probability = count / length

        entropy -= (
            probability *
            math.log2(probability)
        )

    return entropy


def analyze_query(packet):
    """
    Extract behavioral features from DNS queries.
    """

    if not packet.haslayer(DNSQR):
        return

    query = packet[DNSQR].qname

    if isinstance(query, bytes):
        query = query.decode(
            "utf-8",
            errors="ignore"
        )

    query = query.rstrip(".")

    parts = query.split(".")

    # Ignore malformed DNS names
    if len(parts) < 2:
        return

    # Simple base-domain extraction.
    # Example:
    #
    # abc.example.com
    #
    # base domain = example.com
    base_domain = ".".join(parts[-2:])

    # Everything before the base domain
    # is treated as the subdomain portion.
    labels = parts[:-2]

    # Find the longest label.
    #
    # Example:
    #
    # a8F3k92LmX7.example.com
    #
    # suspicious_label = a8F3k92LmX7
    if labels:
        suspicious_label = max(
            labels,
            key=len
        )
    else:
        suspicious_label = ""

    entropy = shannon_entropy(
        suspicious_label
    )

    longest_label = len(
        suspicious_label
    )

    now = datetime.now()

    stats = DNS_STATS[base_domain]

    if stats["first_seen"] is None:
        stats["first_seen"] = now

    stats["last_seen"] = now

    stats["queries"] += 1

    stats["unique_queries"].add(
        query
    )

    stats["total_length"] += len(query)

    stats["total_entropy"] += entropy

    stats["max_label_length"] = max(
        stats["max_label_length"],
        longest_label
    )


def evaluate_domains():
    """
    Analyze accumulated DNS behavior.
    """

    print("\n" + "=" * 80)
    print("DNS BEHAVIOR ANALYSIS")
    print("=" * 80)

    for domain, stats in DNS_STATS.items():

        queries = stats["queries"]

        unique_queries = len(
            stats["unique_queries"]
        )

        average_length = (
            stats["total_length"] /
            queries
        )

        average_entropy = (
            stats["total_entropy"] /
            queries
        )

        duration = (
            stats["last_seen"] -
            stats["first_seen"]
        ).total_seconds()

        # Only calculate query rate when
        # the observation window is long enough.
        if duration >= 2:
            query_rate = (
                queries / duration
            )
        else:
            query_rate = 0

        suspicious_reasons = []

        # ------------------------------------------------
        # Indicator 1:
        # Many unique queries
        # ------------------------------------------------

        if (
            queries >= 20
            and
            unique_queries >= 10
        ):
            suspicious_reasons.append(
                "many_unique_queries"
            )

        # ------------------------------------------------
        # Indicator 2:
        # Long DNS queries
        # ------------------------------------------------

        if average_length > 60:
            suspicious_reasons.append(
                "long_queries"
            )

        # ------------------------------------------------
        # Indicator 3:
        # Long subdomain label
        # ------------------------------------------------

        if stats["max_label_length"] > 40:
            suspicious_reasons.append(
                "long_subdomain_label"
            )

        # ------------------------------------------------
        # Indicator 4:
        # High entropy + long label
        #
        # Entropy alone is not enough.
        # ------------------------------------------------

        if (
            average_entropy > 4.2
            and
            stats["max_label_length"] >= 20
        ):
            suspicious_reasons.append(
                "high_entropy_long_label"
            )

        # ------------------------------------------------
        # Indicator 5:
        # Sustained high query rate
        #
        # We require enough queries and
        # a sufficiently long observation window.
        # ------------------------------------------------

        if (
            queries >= 20
            and
            duration >= 2
            and
            query_rate > 10
        ):
            suspicious_reasons.append(
                "high_query_rate"
            )

        # ------------------------------------------------
        # Final classification
        #
        # 0 indicators  = NORMAL
        # 1 indicator   = REVIEW
        # 2+ indicators = SUSPICIOUS
        # ------------------------------------------------

        if len(suspicious_reasons) >= 2:

            status = "SUSPICIOUS"

        elif len(suspicious_reasons) == 1:

            status = "REVIEW"

        else:

            status = "NORMAL"

        print(
            f"\nDomain:              {domain}"
            f"\nQueries:             {queries}"
            f"\nUnique queries:      {unique_queries}"
            f"\nAverage length:      {average_length:.2f}"
            f"\nAverage entropy:     {average_entropy:.3f}"
            f"\nMax label length:    "
            f"{stats['max_label_length']}"
            f"\nQueries/second:      "
            f"{query_rate:.2f}"
            f"\nStatus:              {status}"
        )

        if suspicious_reasons:

            print(
                "Indicators:",
                ", ".join(
                    suspicious_reasons
                )
            )


if __name__ == "__main__":

    print(
        "[*] Starting DNS behavioral monitor..."
    )

    print(
        "[*] Capturing 100 DNS queries...\n"
    )

    sniff(
        filter="udp port 53",
        prn=analyze_query,
        count=100
    )

    print(
        "\n[*] Capture complete."
    )

    evaluate_domains()