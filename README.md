# network-ids

A small network intrusion detection system in Python, built to learn how
network attacks look at packet level.

**Status:** early development. It reads and summarizes packets; it does not
detect attacks yet.

## Setup (Windows PowerShell)

Developed and tested with Python 3.11.

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

Live capture also needs [Npcap](https://npcap.com) and a terminal run as
administrator. Reading PCAP files needs neither.

## Usage

```powershell
.venv\Scripts\python capture.py --pcap samples\basic.pcap
.venv\Scripts\python capture.py --count 20
```

Only capture traffic on networks you own or have permission to monitor.

## Tests

```powershell
.venv\Scripts\python -m pytest
```

## Roadmap

- [x] Read packets from PCAP files and live interfaces
- [ ] Port scan detection with JSON alerts
- [ ] SYN flood detection
- [ ] SSH brute force detection
- [ ] ARP spoofing detection
- [ ] Measured results on a public dataset, compared with Suricata
