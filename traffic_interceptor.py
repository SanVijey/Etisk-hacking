#!/usr/bin/env python3
"""
traffic_interceptor.py — Traffic Capture & Analysis Tool for Ethical Hacking Lab
FOR EDUCATIONAL USE ONLY - Use only in isolated lab environments

Task 2: Captures and analyzes intercepted traffic during MitM attack.
Extracts URLs, DNS queries, top talkers, and protocol statistics.
"""

import argparse
import logging
import sys
import csv
import os
from datetime import datetime
from collections import defaultdict, Counter
from scapy.all import sniff, wrpcap, rdpcap, IP, TCP, UDP, DNS, Raw

log = logging.getLogger("traffic_interceptor")

def setup_evidence_directories():
    """Create required directories for lab evidence"""
    directories = ['pcap_files', 'evidence']
    for directory in directories:
        os.makedirs(directory, exist_ok=True)
    
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    return timestamp

class TrafficAnalyzer:
    def __init__(self, session_name=""):
        self.packets = []
        self.urls = []
        self.dns_queries = []
        self.protocol_stats = Counter()
        self.ip_stats = defaultdict(lambda: {"sent": 0, "received": 0, "bytes": 0})
        self.session_name = session_name
        
    def load_pcap(self, pcap_file):
        """Load packets from PCAP file"""
        try:
            self.packets = rdpcap(pcap_file)
            log.info(f"Loaded {len(self.packets)} packets from {pcap_file}")
            return True
        except Exception as e:
            log.error(f"Error loading PCAP: {e}")
            return False
    
    def analyze_packets(self):
        """Analyze packets and extract key information"""
        log.info("Analyzing packets...")
        
        for packet in self.packets:
            if packet.haslayer(IP):
                self._analyze_ip_packet(packet)
            else:
                self.protocol_stats['Other'] += 1
        
        log.info("Analysis complete")
    
    def _analyze_ip_packet(self, packet):
        """Analyze IP packet for protocols and content"""
        ip_layer = packet[IP]
        src_ip, dst_ip = ip_layer.src, ip_layer.dst
        packet_size = len(packet)
        
        self.protocol_stats['IP'] += 1
        
        # Track IP statistics
        self.ip_stats[src_ip]["sent"] += 1
        self.ip_stats[src_ip]["bytes"] += packet_size
        self.ip_stats[dst_ip]["received"] += 1
        
        # Analyze transport layer
        if packet.haslayer(TCP):
            self._analyze_tcp_packet(packet, src_ip, dst_ip)
        elif packet.haslayer(UDP):
            self._analyze_udp_packet(packet, src_ip, dst_ip)
    
    def _analyze_tcp_packet(self, packet, src_ip, dst_ip):
        """Analyze TCP packet for specific services"""
        self.protocol_stats['TCP'] += 1
        tcp_layer = packet[TCP]
        
        # Identify services by port
        port = tcp_layer.dport if tcp_layer.dport in [80, 443, 22, 21] else tcp_layer.sport
        
        if port == 80:
            self.protocol_stats['HTTP'] += 1
            self._extract_http_data(packet, src_ip, dst_ip)
        elif port == 443:
            self.protocol_stats['HTTPS'] += 1
        elif port == 22:
            self.protocol_stats['SSH'] += 1
        elif port == 21:
            self.protocol_stats['FTP'] += 1
    
    def _analyze_udp_packet(self, packet, src_ip, dst_ip):
        """Analyze UDP packet for DNS and other services"""
        self.protocol_stats['UDP'] += 1
        udp_layer = packet[UDP]
        
        if udp_layer.dport == 53 or udp_layer.sport == 53:
            self.protocol_stats['DNS'] += 1
            self._extract_dns_data(packet, src_ip, dst_ip)
    
    def _extract_http_data(self, packet, src_ip, dst_ip):
        """Extract HTTP URLs from packet payload"""
        try:
            if packet.haslayer(Raw):
                payload = packet[Raw].load.decode('utf-8', errors='ignore')
                
                if any(method in payload for method in ['GET ', 'POST ']):
                    lines = payload.split('\n')
                    method, path, host = None, None, None
                    
                    for line in lines:
                        if line.startswith(('GET ', 'POST ')):
                            parts = line.split(' ')
                            method, path = parts[0], parts[1] if len(parts) > 1 else "/"
                        elif line.startswith('Host:'):
                            host = line.split(' ', 1)[1].strip()
                    
                    if method and host:
                        self.urls.append({
                            'timestamp': packet.time,
                            'src_ip': src_ip,
                            'dst_ip': dst_ip,
                            'method': method,
                            'url': f"http://{host}{path or '/'}"
                        })
        except Exception as e:
            log.debug(f"Error extracting HTTP data: {e}")
    
    def _extract_dns_data(self, packet, src_ip, dst_ip):
        """Extract DNS queries and responses"""
        try:
            if packet.haslayer(DNS):
                dns_layer = packet[DNS]
                
                if dns_layer.qr == 0 and dns_layer.qd:  # Query
                    query_name = dns_layer.qd.qname.decode('utf-8').rstrip('.')
                    self.dns_queries.append({
                        'timestamp': packet.time,
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'query': query_name,
                        'type': 'Query'
                    })
                elif dns_layer.qr == 1 and dns_layer.qd:  # Response
                    query_name = dns_layer.qd.qname.decode('utf-8').rstrip('.')
                    self.dns_queries.append({
                        'timestamp': packet.time,
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'query': query_name,
                        'type': 'Response'
                    })
        except Exception as e:
            log.debug(f"Error extracting DNS data: {e}")
    
    def generate_reports(self):
        """Generate all required CSV reports for Task 2"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        session_prefix = f"{self.session_name}_" if self.session_name else ""
        
        log.info("Generating Task 2 deliverables...")
        
        # Protocol statistics
        protocol_file = f"evidence/{session_prefix}protocol_statistics_{timestamp}.csv"
        with open(protocol_file, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Protocol', 'Count', 'Percentage'])
            total = sum(self.protocol_stats.values())
            for protocol, count in self.protocol_stats.most_common():
                pct = (count / total) * 100 if total > 0 else 0
                writer.writerow([protocol, count, f"{pct:.1f}%"])
        log.info(f"Protocol statistics saved: {protocol_file}")
        
        # Captured URLs
        if self.urls:
            urls_file = f"evidence/{session_prefix}captured_urls_{timestamp}.csv"
            with open(urls_file, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['Timestamp', 'Source_IP', 'Destination_IP', 'Method', 'URL'])
                for url in self.urls:
                    writer.writerow([
                        datetime.fromtimestamp(url['timestamp']).strftime('%Y-%m-%d %H:%M:%S'),
                        url['src_ip'], url['dst_ip'], url['method'], url['url']
                    ])
            log.info(f"URLs saved: {urls_file} ({len(self.urls)} URLs)")
        
        # DNS queries
        if self.dns_queries:
            dns_file = f"evidence/{session_prefix}dns_queries_{timestamp}.csv"
            with open(dns_file, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['Timestamp', 'Source_IP', 'Destination_IP', 'Query', 'Type'])
                for dns in self.dns_queries:
                    writer.writerow([
                        datetime.fromtimestamp(dns['timestamp']).strftime('%Y-%m-%d %H:%M:%S'),
                        dns['src_ip'], dns['dst_ip'], dns['query'], dns['type']
                    ])
            log.info(f"DNS queries saved: {dns_file} ({len(self.dns_queries)} queries)")
        
        # Top talkers
        talkers_file = f"evidence/{session_prefix}top_talkers_{timestamp}.csv"
        with open(talkers_file, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Rank', 'IP_Address', 'Packets_Sent', 'Packets_Received', 'Total_Bytes'])
            sorted_ips = sorted(self.ip_stats.items(), 
                              key=lambda x: x[1]['sent'] + x[1]['received'], 
                              reverse=True)
            for rank, (ip, stats) in enumerate(sorted_ips[:20], 1):
                writer.writerow([rank, ip, stats['sent'], stats['received'], stats['bytes']])
        log.info(f"Top talkers saved: {talkers_file}")
        
        # Analysis summary
        summary_file = f"evidence/{session_prefix}analysis_summary_{timestamp}.txt"
        with open(summary_file, 'w') as f:
            f.write("=== TRAFFIC ANALYSIS SUMMARY ===\n")
            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Session: {self.session_name or 'Unknown'}\n")
            f.write(f"Total packets: {len(self.packets)}\n")
            f.write(f"Unique URLs: {len(set(url['url'] for url in self.urls)) if self.urls else 0}\n")
            f.write(f"DNS queries: {len(self.dns_queries)}\n")
            f.write(f"Active IP addresses: {len(self.ip_stats)}\n")
            f.write("\nProtocol distribution:\n")
            total = sum(self.protocol_stats.values())
            for protocol, count in self.protocol_stats.most_common():
                pct = (count / total) * 100 if total > 0 else 0
                f.write(f"  {protocol}: {count} ({pct:.1f}%)\n")
        
        self._print_summary()
        log.info(f"Task 2 deliverables complete! Check evidence/ directory")
    
    def _print_summary(self):
        """Print analysis summary"""
        log.info("=== ANALYSIS SUMMARY ===")
        log.info(f"Total packets: {len(self.packets)}")
        log.info(f"Unique URLs: {len(set(url['url'] for url in self.urls)) if self.urls else 0}")
        log.info(f"DNS queries: {len(self.dns_queries)}")
        log.info(f"Top protocols: {dict(self.protocol_stats.most_common(5))}")

def capture_traffic(interface, duration, session_name=""):
    """Capture traffic to PCAP file"""
    timestamp = setup_evidence_directories()
    session_prefix = f"{session_name}_" if session_name else ""
    output_file = f"pcap_files/{session_prefix}traffic_capture_{timestamp}.pcap"
    
    log.info(f"Capturing on {interface} for {duration}s...")
    log.info(f"Saving to: {output_file}")
    
    try:
        packets = sniff(iface=interface, timeout=duration)
        wrpcap(output_file, packets)
        log.info(f"Captured {len(packets)} packets")
        return packets, output_file
    except Exception as e:
        log.error(f"Capture failed: {e}")
        return None, None

def main():
    parser = argparse.ArgumentParser(description="Traffic Capture & Analysis - Task 2")
    parser.add_argument("--capture", action="store_true", help="Capture live traffic")
    parser.add_argument("--analyze", action="store_true", help="Analyze PCAP file")
    parser.add_argument("-i", "--interface", help="Interface for capture")
    parser.add_argument("-d", "--duration", type=int, default=300, help="Capture duration (seconds)")
    parser.add_argument("--input", help="Input PCAP file for analysis")
    parser.add_argument("--session-name", default="", help="Session name for file organization")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    # Setup logging
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                       format='[%(levelname)s] %(message)s')
    
    log.info("=== Traffic Interceptor - Task 2 ===")
    log.info("FOR EDUCATIONAL USE ONLY")
    
    # Validate arguments
    if not args.capture and not args.analyze:
        log.error("Must specify --capture or --analyze")
        sys.exit(1)
    
    if args.capture and not args.interface:
        log.error("Must specify interface for capture")
        sys.exit(1)
    
    if args.analyze and not args.input and not args.capture:
        log.error("Must specify input file for analysis")
        sys.exit(1)
    
    # Check privileges for capture
    if args.capture and os.geteuid() != 0:
        log.error("Capture requires root privileges")
        sys.exit(1)
    
    try:
        analyzer = TrafficAnalyzer(args.session_name)
        
        # Capture phase
        if args.capture:
            packets, pcap_file = capture_traffic(args.interface, args.duration, args.session_name)
            if packets and args.analyze:
                analyzer.packets = packets
                analyzer.analyze_packets()
                analyzer.generate_reports()
                log.info(f"PCAP saved: {pcap_file}")
        
        # Analysis phase
        elif args.analyze:
            if analyzer.load_pcap(args.input):
                analyzer.analyze_packets()
                analyzer.generate_reports()
        
    except KeyboardInterrupt:
        log.info("Interrupted by user")
    except Exception as e:
        log.error(f"Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
