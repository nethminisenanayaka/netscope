import os
from datetime import datetime

# Color codes for terminal output

if os.name == 'nt':
    os.system('')  

COLOR = {
    "RED": "\033[91m",
    "GREEN": "\033[92m",
    "YELLOW": "\033[93m",
    "BLUE": "\033[94m",
    "MAGENTA": "\033[95m",
    "CYAN": "\033[96m",
    "WHITE": "\033[97m",
    "GRAY": "\033[90m",
    "BOLD": "\033[1m",
    "DIM": "\033[2m",
    "RESET": "\033[0m",
}

# Protocol color mapping
PROTOCOL_COLORS = {
    "TCP": COLOR["BLUE"],
    "UDP": COLOR["MAGENTA"],
    "ICMP": COLOR["YELLOW"],
    "DNS": COLOR["CYAN"],
    "HTTP": COLOR["GREEN"],
    "HTTPS": COLOR["GREEN"],
    "ARP": COLOR["RED"],
    "SSH": COLOR["BLUE"],
    "FTP": COLOR["BLUE"],
    "DHCP": COLOR["MAGENTA"],
    "SNMP": COLOR["MAGENTA"],
    "NTP": COLOR["MAGENTA"],
    "SMB": COLOR["BLUE"],
    "RDP": COLOR["BLUE"],
    "SMTP": COLOR["GREEN"],
    "IMAP": COLOR["GREEN"],
    "POP3": COLOR["GREEN"],
}


def print_banner():
    """Print the application banner."""
    banner = f"""
{COLOR['CYAN']}{COLOR['BOLD']}
 ╔═══════════════════════════════════════════════════════╗
 ║                                                       ║
 ║   ███╗   ██╗███████╗████████╗███████╗ ██████╗██████╗  ║
 ║   ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔══██╗ ║
 ║   ██╔██╗ ██║█████╗     ██║   ███████╗██║     ██████╔╝ ║
 ║   ██║╚██╗██║██╔══╝     ██║   ╚════██║██║     ██╔═══╝  ║
 ║   ██║ ╚████║███████╗   ██║   ███████║╚██████╗██║      ║
 ║   ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝╚═╝      ║
 ║                                                       ║
 ║   Python Network Packet Sniffer & Analyzer            ║
 ║   v1.0.0                                              ║
 ╚═══════════════════════════════════════════════════════╝
{COLOR['RESET']}"""
    print(banner)


def print_packet_info(packet_info, packet_num):
    """Print formatted packet information to terminal."""
    protocol = packet_info["protocol"]
    color = PROTOCOL_COLORS.get(protocol, COLOR["WHITE"])

    # source and destination
    src = packet_info["src_ip"] or "N/A"
    dst = packet_info["dst_ip"] or "N/A"

    if packet_info.get("src_port"):
        src += f":{packet_info['src_port']}"
    if packet_info.get("dst_port"):
        dst += f":{packet_info['dst_port']}"

    # output line
    timestamp = f"{COLOR['GRAY']}{packet_info['timestamp']}{COLOR['RESET']}"
    num = f"{COLOR['DIM']}#{packet_num:<5}{COLOR['RESET']}"
    proto = f"{color}{COLOR['BOLD']}{protocol:<8}{COLOR['RESET']}"
    addresses = f"{src:<22} → {dst:<22}"
    length = f"{COLOR['DIM']}{packet_info['length']} bytes{COLOR['RESET']}"
    info = f"{COLOR['GRAY']}{packet_info.get('info', '')}{COLOR['RESET']}"

    print(f"  {timestamp}  {num} {proto} {addresses} {length}  {info}")


def print_arp_alert(alert):
    """Print ARP spoofing alert."""
    print(f"\n{COLOR['RED']}{COLOR['BOLD']}")
    print(f"  ╔══════════════════════════════════════════════════════╗")
    print(f"  ║  ⚠  ARP SPOOFING DETECTED!                         ║")
    print(f"  ╠══════════════════════════════════════════════════════╣")
    print(f"  ║  Time     : {alert['timestamp']:<40} ║")
    print(f"  ║  IP       : {alert['ip']:<40} ║")
    print(f"  ║  Real MAC : {alert['original_mac']:<40} ║")
    print(f"  ║  Fake MAC : {alert['spoofed_mac']:<40} ║")
    print(f"  ╚══════════════════════════════════════════════════════╝")
    print(f"{COLOR['RESET']}\n")


def print_dns_info(entry):
    """Print DNS query detail in verbose mode."""
    print(f"    {COLOR['CYAN']}🔍 DNS Query: {entry['query']} "
          f"(from {entry['source']}){COLOR['RESET']}")


def print_http_info(entry):
    """Print HTTP request detail in verbose mode."""
    print(f"    {COLOR['GREEN']}🌐 HTTP: {entry['request']} "
          f"→ {entry['host']}{COLOR['RESET']}")


def print_stats_summary(stats):
    """Print capture statistics summary."""
    if stats["total_packets"] == 0:
        print(f"\n{COLOR['YELLOW']}[*] No packets captured.{COLOR['RESET']}")
        return

    duration = (datetime.now() - stats["start_time"]).total_seconds()
    pps = stats["total_packets"] / duration if duration > 0 else 0

    # Format bytes
    bytes_cap = stats["bytes_captured"]
    if bytes_cap > 1_000_000:
        bytes_str = f"{bytes_cap / 1_000_000:.2f} MB"
    elif bytes_cap > 1_000:
        bytes_str = f"{bytes_cap / 1_000:.2f} KB"
    else:
        bytes_str = f"{bytes_cap} bytes"

    print(f"\n{COLOR['CYAN']}{COLOR['BOLD']}")
    print(f"  ╔══════════════════════════════════════════════════════╗")
    print(f"  ║               CAPTURE SUMMARY                      ║")
    print(f"  ╠══════════════════════════════════════════════════════╣")
    print(f"  ║  Duration       : {duration:>8.1f} seconds                 ║")
    print(f"  ║  Total Packets  : {stats['total_packets']:>8,}                         ║")
    print(f"  ║  Data Captured  : {bytes_str:>12}                     ║")
    print(f"  ║  Packets/sec    : {pps:>8.1f}                         ║")
    print(f"  ╚══════════════════════════════════════════════════════╝")
    print(f"{COLOR['RESET']}")

    # Protocol distribution
    if stats["protocols"]:
        print(f"  {COLOR['BOLD']}Protocol Distribution:{COLOR['RESET']}")
        sorted_protocols = sorted(stats["protocols"].items(),
                                  key=lambda x: x[1], reverse=True)
        total = stats["total_packets"]
        for proto, count in sorted_protocols:
            percentage = (count / total) * 100
            bar_length = int(percentage / 2)
            bar = "█" * bar_length + "░" * (50 - bar_length)
            color = PROTOCOL_COLORS.get(proto, COLOR["WHITE"])
            print(f"    {color}{proto:<10}{COLOR['RESET']} {bar} {count:>6} ({percentage:>5.1f}%)")
        print()

    # Top sources
    if stats["top_sources"]:
        print(f"  {COLOR['BOLD']}Top 5 Source IPs:{COLOR['RESET']}")
        sorted_sources = sorted(stats["top_sources"].items(),
                                key=lambda x: x[1], reverse=True)[:5]
        for ip, count in sorted_sources:
            print(f"    {COLOR['GREEN']}→{COLOR['RESET']} {ip:<20} {count:>6} packets")
        print()

    # Top destinations
    if stats["top_destinations"]:
        print(f"  {COLOR['BOLD']}Top 5 Destination IPs:{COLOR['RESET']}")
        sorted_dests = sorted(stats["top_destinations"].items(),
                              key=lambda x: x[1], reverse=True)[:5]
        for ip, count in sorted_dests:
            print(f"    {COLOR['BLUE']}←{COLOR['RESET']} {ip:<20} {count:>6} packets")
        print()

    # DNS queries summary
    if stats["dns_queries"]:
        print(f"  {COLOR['BOLD']}DNS Queries ({len(stats['dns_queries'])} total):{COLOR['RESET']}")
        # Show unique queries
        unique_queries = {}
        for entry in stats["dns_queries"]:
            q = entry["query"]
            unique_queries[q] = unique_queries.get(q, 0) + 1
        sorted_dns = sorted(unique_queries.items(), key=lambda x: x[1], reverse=True)[:10]
        for query, count in sorted_dns:
            print(f"    {COLOR['CYAN']}🔍{COLOR['RESET']} {query:<40} ({count}x)")
        print()

    # HTTP requests summary
    if stats["http_requests"]:
        print(f"  {COLOR['BOLD']}HTTP Requests ({len(stats['http_requests'])} total):{COLOR['RESET']}")
        for entry in stats["http_requests"][:10]:
            print(f"    {COLOR['GREEN']}🌐{COLOR['RESET']} {entry['request'][:60]} → {entry['host']}")
        print()

    # ARP alerts
    if stats["arp_alerts"]:
        print(f"  {COLOR['RED']}{COLOR['BOLD']}⚠ ARP Spoofing Alerts: {len(stats['arp_alerts'])}{COLOR['RESET']}")
        for alert in stats["arp_alerts"]:
            print(f"    {COLOR['RED']}! {alert['ip']}: "
                  f"MAC changed {alert['original_mac']} → {alert['spoofed_mac']}{COLOR['RESET']}")
        print()
