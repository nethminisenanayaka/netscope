
import sys
import json
import signal
import argparse
from datetime import datetime
from collections import defaultdict

try:
    from scapy.all import (
        sniff, IP, TCP, UDP, ICMP, DNS, ARP, Ether, Raw,
        DNSQR, DNSRR, conf
    )
except ImportError:
    print("[!] Scapy is not installed. Run: pip install scapy")
    sys.exit(1)

from utils.display import (
    print_banner, print_packet_info, print_stats_summary,
    print_arp_alert, print_dns_info, print_http_info,
    COLOR
)


class NetScope:
    """Main packet sniffer and analyzer class."""

    def __init__(self, interface=None, protocol_filter=None, count=0,
                 export_file=None, detect_arp_spoof=False, verbose=False):
        self.interface = interface
        self.protocol_filter = protocol_filter
        self.count = count
        self.export_file = export_file
        self.detect_arp_spoof = detect_arp_spoof
        self.verbose = verbose

        # Statistics tracking
        self.stats = {
            "total_packets": 0,
            "protocols": defaultdict(int),
            "top_sources": defaultdict(int),
            "top_destinations": defaultdict(int),
            "dns_queries": [],
            "http_requests": [],
            "arp_table": {},  # IP -> MAC mapping for spoof detection
            "arp_alerts": [],
            "start_time": None,
            "bytes_captured": 0,
        }

        
        self.captured_packets = []

        
        signal.signal(signal.SIGINT, self._signal_handler)

    def _signal_handler(self, signum, frame):
        """Handle Ctrl+C for clean shutdown."""
        print(f"\n\n{COLOR['YELLOW']}[*] Capture stopped by user.{COLOR['RESET']}")
        self._finish()
        sys.exit(0)

    def start(self):
        """Start the packet capture."""
        print_banner()
        self.stats["start_time"] = datetime.now()

        print(f"{COLOR['CYAN']}[*] Starting capture...{COLOR['RESET']}")
        print(f"    Interface : {self.interface or 'default'}")
        print(f"    Filter    : {self.protocol_filter or 'all traffic'}")
        print(f"    Count     : {self.count or 'unlimited (Ctrl+C to stop)'}")
        print(f"    ARP Spoof : {'enabled' if self.detect_arp_spoof else 'disabled'}")
        print(f"    Export    : {self.export_file or 'none'}")
        print(f"{COLOR['CYAN']}{'─' * 70}{COLOR['RESET']}\n")

        
        bpf_filter = self._build_bpf_filter()

        try:
            sniff(
                iface=self.interface,
                filter=bpf_filter,
                prn=self._process_packet,
                count=self.count if self.count > 0 else 0,
                store=False
            )
        except PermissionError:
            print(f"\n{COLOR['RED']}[!] Permission denied. Run as Administrator (Windows) or root (Linux).{COLOR['RESET']}")
            sys.exit(1)
        except Exception as e:
            print(f"\n{COLOR['RED']}[!] Error: {e}{COLOR['RESET']}")
            sys.exit(1)

        self._finish()

    def _build_bpf_filter(self):
        """Convert user-friendly filter to BPF filter string."""
        if not self.protocol_filter:
            return None

        filters = {
            "tcp": "tcp",
            "udp": "udp",
            "icmp": "icmp",
            "dns": "udp port 53",
            "http": "tcp port 80",
            "https": "tcp port 443",
            "arp": "arp",
            "ssh": "tcp port 22",
            "ftp": "tcp port 21",
            "dhcp": "udp port 67 or udp port 68",
        }

        selected = self.protocol_filter.lower()
        if selected in filters:
            return filters[selected]

        print(f"{COLOR['YELLOW']}[!] Unknown filter '{selected}'. Capturing all traffic.{COLOR['RESET']}")
        return None

    def _process_packet(self, packet):
        """Process each captured packet."""
        self.stats["total_packets"] += 1

        if hasattr(packet, 'len') and packet.len:
            self.stats["bytes_captured"] += packet.len
        elif hasattr(packet, '__len__'):
            self.stats["bytes_captured"] += len(packet)

        packet_info = self._extract_packet_info(packet)

        if packet_info:
            # Update statistics
            self.stats["protocols"][packet_info["protocol"]] += 1
            if packet_info.get("src_ip"):
                self.stats["top_sources"][packet_info["src_ip"]] += 1
            if packet_info.get("dst_ip"):
                self.stats["top_destinations"][packet_info["dst_ip"]] += 1

           
            if self.export_file:
                self.captured_packets.append(packet_info)

            
            print_packet_info(packet_info, self.stats["total_packets"])

       
        if self.detect_arp_spoof and packet.haslayer(ARP):
            self._check_arp_spoof(packet)

        
        if packet.haslayer(DNSQR) and packet.haslayer(DNS):
            self._log_dns(packet)

        
        if packet.haslayer(TCP) and packet.haslayer(Raw):
            self._log_http(packet)

    def _extract_packet_info(self, packet):
        """Extract relevant information from a packet."""
        info = {
            "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],
            "protocol": "UNKNOWN",
            "src_ip": None,
            "dst_ip": None,
            "src_port": None,
            "dst_port": None,
            "length": len(packet),
            "info": "",
        }

        # ARP packets
        if packet.haslayer(ARP):
            arp = packet[ARP]
            info["protocol"] = "ARP"
            info["src_ip"] = arp.psrc
            info["dst_ip"] = arp.pdst
            op = "Request" if arp.op == 1 else "Reply"
            info["info"] = f"{op}: Who has {arp.pdst}? Tell {arp.psrc}" if arp.op == 1 \
                else f"{op}: {arp.psrc} is at {arp.hwsrc}"
            return info

        
        if not packet.haslayer(IP):
            return None  

        ip = packet[IP]
        info["src_ip"] = ip.src
        info["dst_ip"] = ip.dst

        # TCP
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            info["src_port"] = tcp.sport
            info["dst_port"] = tcp.dport
            info["protocol"] = self._identify_tcp_protocol(tcp.sport, tcp.dport)

            # TCP flags
            flags = []
            if tcp.flags.S: flags.append("SYN")
            if tcp.flags.A: flags.append("ACK")
            if tcp.flags.F: flags.append("FIN")
            if tcp.flags.R: flags.append("RST")
            if tcp.flags.P: flags.append("PSH")
            info["info"] = f"[{','.join(flags)}] Seq={tcp.seq} Ack={tcp.ack} Win={tcp.window}"

        # UDP
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            info["src_port"] = udp.sport
            info["dst_port"] = udp.dport
            info["protocol"] = self._identify_udp_protocol(udp.sport, udp.dport)

            if packet.haslayer(DNS):
                info["protocol"] = "DNS"
                if packet.haslayer(DNSQR):
                    qname = packet[DNSQR].qname.decode(errors='ignore').rstrip('.')
                    info["info"] = f"Query: {qname}"
                elif packet.haslayer(DNSRR):
                    info["info"] = "Response"

        # ICMP
        elif packet.haslayer(ICMP):
            icmp = packet[ICMP]
            info["protocol"] = "ICMP"
            icmp_types = {0: "Echo Reply", 3: "Dest Unreachable", 8: "Echo Request",
                          11: "Time Exceeded"}
            info["info"] = icmp_types.get(icmp.type, f"Type={icmp.type} Code={icmp.code}")

        return info

    def _identify_tcp_protocol(self, sport, dport):
        """Identify application protocol from TCP port numbers."""
        known_ports = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
            53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
            443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
            3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
            6379: "Redis", 8080: "HTTP-ALT", 8443: "HTTPS-ALT",
        }
        return known_ports.get(dport, known_ports.get(sport, "TCP"))

    def _identify_udp_protocol(self, sport, dport):
        """Identify application protocol from UDP port numbers."""
        known_ports = {
            53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP",
            123: "NTP", 161: "SNMP", 162: "SNMP-TRAP",
            500: "IKE", 514: "Syslog", 1194: "OpenVPN",
            5353: "mDNS",
        }
        return known_ports.get(dport, known_ports.get(sport, "UDP"))

    def _check_arp_spoof(self, packet):
        """Detect potential ARP spoofing attacks."""
        if packet[ARP].op == 2:  # ARP Reply
            src_ip = packet[ARP].psrc
            src_mac = packet[ARP].hwsrc

            if src_ip in self.stats["arp_table"]:
                stored_mac = self.stats["arp_table"][src_ip]
                if stored_mac != src_mac:
                    alert = {
                        "timestamp": datetime.now().strftime("%H:%M:%S"),
                        "ip": src_ip,
                        "original_mac": stored_mac,
                        "spoofed_mac": src_mac,
                    }
                    self.stats["arp_alerts"].append(alert)
                    print_arp_alert(alert)
            else:
                self.stats["arp_table"][src_ip] = src_mac

    def _log_dns(self, packet):
        """Log DNS queries."""
        if packet[DNS].qr == 0 and packet.haslayer(DNSQR):  # Query
            query = packet[DNSQR].qname.decode(errors='ignore').rstrip('.')
            src = packet[IP].src if packet.haslayer(IP) else "unknown"
            entry = {
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "source": src,
                "query": query,
            }
            self.stats["dns_queries"].append(entry)
            if self.verbose:
                print_dns_info(entry)

    def _log_http(self, packet):
        """Log HTTP requests (unencrypted only)."""
        tcp = packet[TCP]
        if tcp.dport == 80 or tcp.sport == 80:
            try:
                payload = packet[Raw].load.decode(errors='ignore')
                if any(method in payload[:10] for method in
                       ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'PATCH']):
                    lines = payload.split('\r\n')
                    request_line = lines[0] if lines else ""
                    host = ""
                    for line in lines[1:]:
                        if line.lower().startswith('host:'):
                            host = line.split(':', 1)[1].strip()
                            break
                    entry = {
                        "timestamp": datetime.now().strftime("%H:%M:%S"),
                        "source": packet[IP].src,
                        "request": request_line,
                        "host": host,
                    }
                    self.stats["http_requests"].append(entry)
                    if self.verbose:
                        print_http_info(entry)
            except (UnicodeDecodeError, IndexError):
                pass

    def _finish(self):
        """Print summary and export data."""
        print_stats_summary(self.stats)

        if self.export_file and self.captured_packets:
            self._export_to_json()

    def _export_to_json(self):
        """Export captured packets to JSON file."""
        export_data = {
            "capture_info": {
                "start_time": self.stats["start_time"].isoformat(),
                "end_time": datetime.now().isoformat(),
                "total_packets": self.stats["total_packets"],
                "bytes_captured": self.stats["bytes_captured"],
                "interface": self.interface or "default",
                "filter": self.protocol_filter or "none",
            },
            "protocol_distribution": dict(self.stats["protocols"]),
            "top_sources": dict(sorted(self.stats["top_sources"].items(),
                                       key=lambda x: x[1], reverse=True)[:10]),
            "top_destinations": dict(sorted(self.stats["top_destinations"].items(),
                                            key=lambda x: x[1], reverse=True)[:10]),
            "dns_queries": self.stats["dns_queries"],
            "http_requests": self.stats["http_requests"],
            "arp_alerts": self.stats["arp_alerts"],
            "packets": self.captured_packets,
        }

        filepath = f"output/{self.export_file}"
        try:
            with open(filepath, 'w') as f:
                json.dump(export_data, f, indent=2, default=str)
            print(f"\n{COLOR['GREEN']}[+] Capture exported to {filepath}{COLOR['RESET']}")
        except IOError as e:
            print(f"\n{COLOR['RED']}[!] Export failed: {e}{COLOR['RESET']}")


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="NetScope - Python Network Packet Sniffer & Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        
    )

    parser.add_argument('-i', '--interface', type=str, default=None,
                        help='Network interface to capture on (default: auto-detect)')
    parser.add_argument('-p', '--protocol', type=str, default=None,
                        help='Protocol filter (tcp, udp, icmp, dns, http, https, arp, ssh, ftp, dhcp)')
    parser.add_argument('-c', '--count', type=int, default=0,
                        help='Number of packets to capture (default: unlimited)')
    parser.add_argument('-e', '--export', type=str, default=None,
                        help='Export captured data to JSON file (saved in output/ folder)')
    parser.add_argument('--arp-detect', action='store_true',
                        help='Enable ARP spoofing detection')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Verbose output (show DNS queries and HTTP requests in detail)')

    return parser.parse_args()


if __name__ == "__main__":
    args = parse_arguments()

    sniffer = NetScope(
        interface=args.interface,
        protocol_filter=args.protocol,
        count=args.count,
        export_file=args.export,
        detect_arp_spoof=args.arp_detect,
        verbose=args.verbose,
    )
    sniffer.start()
