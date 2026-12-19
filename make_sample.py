"""Write samples/basic.pcap: a few harmless, made-up packets for testing.

The IP addresses come from ranges reserved for documentation (RFC 5737).
No traffic is sent on the network.
"""

from pathlib import Path

from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, wrpcap

CLIENT = "192.0.2.10"
SERVER = "198.51.100.20"
START_TIME = 1_767_225_600  # 2026-01-01 00:00:00 UTC


def build_packets():
    # Fixed MAC addresses keep Scapy from looking up real ones.
    ether = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    packets = [
        ether / ARP(
            hwsrc="02:00:00:00:00:01", psrc=CLIENT, pdst="192.0.2.1"
        ),
        # TCP three-way handshake: SYN, SYN-ACK, ACK
        ether / IP(src=CLIENT, dst=SERVER) / TCP(sport=50000, dport=443, flags="S"),
        ether / IP(src=SERVER, dst=CLIENT) / TCP(sport=443, dport=50000, flags="SA"),
        ether / IP(src=CLIENT, dst=SERVER) / TCP(sport=50000, dport=443, flags="A"),
        ether / IP(src=CLIENT, dst=SERVER) / UDP(sport=50001, dport=53),
        ether / IP(src=CLIENT, dst=SERVER) / ICMP(),
    ]
    for offset, packet in enumerate(packets):
        packet.time = START_TIME + offset
    return packets


if __name__ == "__main__":
    output = Path(__file__).parent / "samples" / "basic.pcap"
    output.parent.mkdir(exist_ok=True)
    wrpcap(str(output), build_packets())
    print(f"Wrote {output}")
