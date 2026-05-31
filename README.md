# NetScope - Network Packet Sniffer & Analyzer

A lightweight, real-time network packet sniffer and analyzer built with Python and Scapy. Captures live traffic, filters by protocol, detects ARP spoofing attacks, and exports captures to JSON for further analysis.

Built as a hands-on networking project to demonstrate protocol-level understanding and Python automation skills.

![Python](https://img.shields.io/badge/Python-3.8+-blue?logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-2.5+-green)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

---

## Features

- **Real-time Packet Capture** — Sniff live network traffic with colored, formatted terminal output
- **Protocol Filtering** — Filter by TCP, UDP, ICMP, DNS, HTTP, HTTPS, ARP, SSH, FTP, DHCP
- **Smart Protocol Detection** — Automatically identifies application-layer protocols from port numbers (HTTP, SSH, MySQL, RDP, etc.)
- **ARP Spoofing Detection** — Monitors ARP replies and alerts when a MAC address changes for a known IP
- **DNS Query Logging** — Tracks all DNS lookups happening on your network
- **HTTP Request Logging** — Captures unencrypted HTTP methods, URLs, and hostnames
- **Capture Statistics** — Protocol distribution bar charts, top source/destination IPs, packets-per-second
- **JSON Export** — Export full capture data with metadata for analysis in other tools
- **Cross-Platform** — Works on Windows (with Npcap), Linux, and macOS

## Quick Start

### Prerequisites

**Windows:**
1. Install [Npcap](https://npcap.com/#download) (check "Install in WinPcap API-compatible mode" during setup)
2. Python 3.8+

**Linux/macOS:**
1. Python 3.8+
2. Run with `sudo` for raw socket access

### Installation

```bash
git clone https://github.com/nethminisenanayaka/netscope.git
cd netscope
pip install -r requirements.txt
```

### Usage

```bash
# Capture all traffic (Ctrl+C to stop)
python netscope.py

# Capture only DNS traffic
python netscope.py -p dns

# Capture 50 HTTP packets and export to JSON
python netscope.py -p http -c 50 -e capture.json

# Monitor for ARP spoofing with verbose output
python netscope.py --arp-detect -v

# Capture ICMP (ping) on a specific interface
python netscope.py -p icmp -i "Ethernet"
```

### All Options

| Flag | Description | Default |
|------|-------------|---------|
| `-i, --interface` | Network interface to capture on | Auto-detect |
| `-p, --protocol` | Protocol filter (tcp, udp, icmp, dns, http, https, arp, ssh, ftp, dhcp) | All traffic |
| `-c, --count` | Number of packets to capture | Unlimited |
| `-e, --export` | Export to JSON file (saved in `output/` folder) | None |
| `--arp-detect` | Enable ARP spoofing detection | Disabled |
| `-v, --verbose` | Show detailed DNS/HTTP logs inline | Disabled |


## How It Works

1. **Capture Layer** — Scapy's `sniff()` function captures raw packets from the network interface using BPF (Berkeley Packet Filter) for efficient kernel-level filtering.

2. **Processing Layer** — Each packet is parsed through `_extract_packet_info()` which walks the protocol stack: Ethernet → IP → TCP/UDP/ICMP → Application layer. Protocol identification uses port-number mapping for 20+ known services.

3. **Detection Layer** — The ARP spoof detector maintains an IP-to-MAC mapping table. When an ARP reply changes the MAC for a known IP, it triggers an alert. This catches basic MITM attacks.

4. **Display Layer** — Packets are color-coded by protocol and formatted with source/destination addresses, ports, TCP flags, and payload info. Statistics are calculated in real-time and displayed on exit.

5. **Export Layer** — On exit (or after reaching packet count), all captured data is serialized to JSON including metadata, protocol distribution, top talkers, DNS queries, and HTTP requests.


## Technologies Used

- **Python 3** — Core language
- **Scapy** — Packet capture and dissection
- **argparse** — CLI argument parsing
- **json** — Structured data export
- **collections.defaultdict** — Efficient traffic statistics


## Future Improvements

- [ ] PCAP file export (compatible with Wireshark)
- [ ] Live protocol distribution chart using `curses` or `rich`
- [ ] GeoIP lookup for external IP addresses
- [ ] Bandwidth monitoring per host
- [ ] TLS handshake analysis (SNI extraction from HTTPS)
- [ ] Network topology discovery from ARP/LLDP data

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

