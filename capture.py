"""Read packets from a PCAP file or a live interface and print one line each.

Only capture traffic on networks you own or have permission to monitor.
"""

import argparse
import sys
from datetime import datetime, timezone

from scapy.all import ARP, ICMP, IP, TCP, UDP, IPv6, sniff
from scapy.error import Scapy_Exception


def summarize(packet):
    """Return the fields the IDS cares about, or None for other traffic."""
    info = {
        "time": float(packet.time),
        "protocol": "OTHER",
        "src": None,
        "dst": None,
        "src_port": None,
        "dst_port": None,
        "flags": None,
    }

    if ARP in packet:
        info.update(protocol="ARP", src=packet[ARP].psrc, dst=packet[ARP].pdst)
        return info

    if IP in packet:
        info.update(src=packet[IP].src, dst=packet[IP].dst)
    elif IPv6 in packet:
        info.update(src=packet[IPv6].src, dst=packet[IPv6].dst)
    else:
        return None

    # An ICMP error quotes the packet that caused it, so check ICMP first:
    # otherwise the quoted TCP/UDP header would look like real traffic.
    if ICMP in packet:
        info["protocol"] = "ICMP"
    elif TCP in packet:
        info.update(
            protocol="TCP",
            src_port=packet[TCP].sport,
            dst_port=packet[TCP].dport,
            flags=str(packet[TCP].flags),
        )
    elif UDP in packet:
        info.update(
            protocol="UDP",
            src_port=packet[UDP].sport,
            dst_port=packet[UDP].dport,
        )
    return info


def format_line(info):
    """Turn a summary into a readable line."""
    time = datetime.fromtimestamp(info["time"], tz=timezone.utc)
    src, dst = info["src"], info["dst"]
    if info["src_port"] is not None:
        src = f"{src}:{info['src_port']}"
        dst = f"{dst}:{info['dst_port']}"
    line = f"{time:%Y-%m-%d %H:%M:%S} {info['protocol']:<5} {src} -> {dst}"
    if info["flags"]:
        line += f" [{info['flags']}]"
    return line


def print_packet(packet):
    info = summarize(packet)
    if info is not None:
        print(format_line(info))


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--pcap", help="read packets from this file")
    source.add_argument("--iface", help="capture live from this interface")
    parser.add_argument(
        "--count", type=int, default=0, help="stop after N packets (0 = no limit)"
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    # store=False stops Scapy keeping every packet in memory.
    options = {"prn": print_packet, "store": False, "count": args.count}
    if args.pcap:
        options["offline"] = args.pcap
    elif args.iface:
        options["iface"] = args.iface

    try:
        sniff(**options)
    except (OSError, RuntimeError, ValueError, Scapy_Exception) as error:
        print(f"Capture failed: {error}", file=sys.stderr)
        if not args.pcap:
            print(
                "Live capture needs Npcap on Windows and administrator rights.",
                file=sys.stderr,
            )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
