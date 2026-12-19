from scapy.all import ICMP, IP, TCP, Ether, IPerror, TCPerror, wrpcap

import capture
from make_sample import CLIENT, SERVER, build_packets


def test_tcp_syn_fields():
    info = capture.summarize(build_packets()[1])
    assert info["protocol"] == "TCP"
    assert (info["src"], info["src_port"]) == (CLIENT, 50000)
    assert (info["dst"], info["dst_port"]) == (SERVER, 443)
    assert info["flags"] == "S"


def test_protocols_are_recognised():
    protocols = [capture.summarize(p)["protocol"] for p in build_packets()]
    assert protocols == ["ARP", "TCP", "TCP", "TCP", "UDP", "ICMP"]


def test_non_ip_traffic_is_ignored():
    assert capture.summarize(Ether(type=0x1234)) is None


def test_icmp_error_is_not_reported_as_tcp():
    error = (
        IP(src=SERVER, dst=CLIENT)
        / ICMP(type=3, code=3)
        / IPerror(src=CLIENT, dst=SERVER)
        / TCPerror(sport=50000, dport=443)
    )
    assert capture.summarize(IP(bytes(error)))["protocol"] == "ICMP"


def test_reads_pcap_and_respects_count(tmp_path, capsys):
    path = tmp_path / "sample.pcap"
    wrpcap(str(path), build_packets())

    assert capture.main(["--pcap", str(path), "--count", "2"]) == 0

    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2
    assert lines[1] == (
        f"2026-01-01 00:00:01 TCP   {CLIENT}:50000 -> {SERVER}:443 [S]"
    )


def test_missing_pcap_returns_error(tmp_path, capsys):
    assert capture.main(["--pcap", str(tmp_path / "missing.pcap")]) == 1
    assert "Capture failed" in capsys.readouterr().err
