import random
import string

from scapy.all import IP, UDP, DNS, DNSQR, send


TARGET = "127.0.0.1"


def random_label(length=45):
    characters = (
        string.ascii_letters +
        string.digits
    )

    return "".join(
        random.choice(characters)
        for _ in range(length)
    )


def send_normal_queries():

    domains = [
        "www.example.com",
        "api.example.com",
        "mail.example.com",
        "cdn.example.com",
        "login.example.com",
    ]

    print("[*] Sending normal DNS test traffic...")

    for domain in domains:

        packet = (
            IP(dst=TARGET)
            /
            UDP(
                sport=50000,
                dport=53
            )
            /
            DNS(
                rd=1,
                qd=DNSQR(
                    qname=domain
                )
            )
        )

        send(
            packet,
            verbose=False
        )


def send_tunnel_queries():

    print(
        "[*] Sending simulated DNS-tunnel traffic..."
    )

    for _ in range(30):

        label = random_label(45)

        domain = (
            label +
            ".example.com"
        )

        packet = (
            IP(dst=TARGET)
            /
            UDP(
                sport=50001,
                dport=53
            )
            /
            DNS(
                rd=1,
                qd=DNSQR(
                    qname=domain
                )
            )
        )

        send(
            packet,
            verbose=False
        )


if __name__ == "__main__":

    print("[*] DNS test generator")

    send_normal_queries()

    send_tunnel_queries()

    print("[*] Test traffic generated.")