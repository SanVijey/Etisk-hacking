# Ethical Hacking Lab - Man-in-the-Middle Attack Suite

**FOR EDUCATIONAL USE ONLY** - Use only in isolated lab environments

This repository contains the implementation of a comprehensive Man-in-the-Middle attack suite for ethical hacking education, consisting of ARP spoofing, traffic interception and analysis, and DNS spoofing tools.

## 🏗️ Lab Setup

### Prerequisites
- **Kali Linux VM** (Attacker) with Python 3, Scapy, Wireshark/tcpdump
- **Ubuntu/Windows VM** (Victim) with browser and common client tools  
- **Ubuntu VM** (Gateway/Server) running web server and local DNS
- All VMs on isolated internal network (no external internet access)
- 1-2 vCPU, 1-2 GB RAM per VM is sufficient

### Network Configuration
```
Gateway/Server VM: 192.168.1.1    (Apache/NGINX + local DNS)
Victim VM:        192.168.1.10    (Browser, client tools)
Attacker VM:      192.168.1.100   (Kali with this toolkit)
```

## 📋 Project Structure

```
ethical-hacking-lab/
├── arp_spoof.py           # Task 1: ARP spoofing tool
├── traffic_interceptor.py # Task 2: Traffic capture & analysis
├── dns_spoof.py           # Task 3: DNS spoofing tool
├── README.md              # This file
├── requirements.txt       # Python dependencies
├── pcap_files/           # Generated PCAP captures
└── evidence/             # Screenshots, logs, analysis files
```

## 🚀 Quick Start

### 1. Installation
```bash
# Clone repository
git clone <your-repo-url>
cd ethical-hacking-lab

# Install dependencies  
pip install -r requirements.txt

# Ensure you're running on Kali Linux as root
sudo su
```

### 2. Lab Workflow

#### **Task 1: ARP Spoofing**
```bash
# Start ARP spoofing (run in background)
sudo python3 arp_spoof.py 192.168.1.10 192.168.1.1 -i eth0 --enable-forward &

# Verify attack is working
arp -a  # Check ARP table changes
```

#### **Task 2: Traffic Capture & Analysis**
```bash
# Capture traffic during attack (5 minutes)
sudo python3 traffic_interceptor.py --capture -i eth0 -d 300 --session-name "mitm_attack"

# Or analyze existing PCAP
python3 traffic_interceptor.py --analyze --input pcap_files/some_capture.pcap
```

#### **Task 3: DNS Spoofing**
```bash
# Start DNS spoofing with integrated fake web server
sudo python3 dns_spoof.py -i eth0 --fake-server

# Test from victim VM
nslookup google.com    # Should return 192.168.1.100
curl http://google.com # Should show fake server page
```

#### **Complete Attack Chain**
```bash
# Terminal 1: Start ARP spoofing
sudo python3 arp_spoof.py 192.168.1.10 192.168.1.1 -i eth0 --enable-forward

# Terminal 2: Start DNS spoofing  
sudo python3 dns_spoof.py -i eth0 --fake-server --fake-port 80

# Terminal 3: Capture traffic
sudo python3 traffic_interceptor.py --capture -i eth0 -d 600 --session-name "full_attack"

# From victim VM, browse to facebook.com, google.com, etc.
# Observe redirection to fake server pages
```

## 📖 Detailed Usage

### ARP Spoofing Tool (`arp_spoof.py`)

**Purpose:** Poison ARP caches to establish Man-in-the-Middle position

**Features:**
- Bidirectional ARP poisoning (victim ↔ gateway)
- Automatic evidence collection (ARP tables before/after)
- Graceful network restoration on exit
- Optional IP forwarding for transparent proxying

**Usage:**
```bash
# Basic usage
sudo python3 arp_spoof.py <victim_ip> <gateway_ip> -i <interface>

# With IP forwarding (transparent proxy mode)
sudo python3 arp_spoof.py 192.168.1.10 192.168.1.1 -i eth0 --enable-forward

# Verbose mode
sudo python3 arp_spoof.py 192.168.1.10 192.168.1.1 -i eth0 -v
```

**Generated Evidence:**
- `evidence/arp_table_before_attack.txt` - ARP table before attack
- `evidence/arp_table_after_attack.txt` - ARP table during attack  
- `evidence/arp_attack_log_<timestamp>.txt` - Attack timeline
- `evidence/arp_table_after_restore.txt` - ARP table after cleanup

### Traffic Interceptor (`traffic_interceptor.py`)

**Purpose:** Capture and analyze network traffic during attacks

**Features:**
- Live packet capture with configurable duration
- Protocol analysis (HTTP, HTTPS, DNS, SSH, FTP)
- HTTP URL extraction
- DNS query/response logging
- Top talkers identification
- Automated CSV report generation

**Usage:**
```bash
# Capture live traffic
sudo python3 traffic_interceptor.py --capture -i eth0 -d 300 --session-name "attack1"

# Analyze existing PCAP
python3 traffic_interceptor.py --analyze --input captured_traffic.pcap

# Capture and analyze in one step
sudo python3 traffic_interceptor.py --capture --analyze -i eth0 -d 180
```

**Generated Evidence:**
- `pcap_files/traffic_capture_<timestamp>.pcap` - Raw packet capture
- `evidence/protocol_statistics_<timestamp>.csv` - Protocol breakdown
- `evidence/captured_urls_<timestamp>.csv` - HTTP URLs visited
- `evidence/dns_queries_<timestamp>.csv` - DNS queries/responses
- `evidence/top_talkers_<timestamp>.csv` - Most active IP addresses
- `evidence/analysis_summary_<timestamp>.txt` - Analysis summary

### DNS Spoofer (`dns_spoof.py`)

**Purpose:** Intercept DNS queries and redirect to attacker-controlled servers

**Features:**
- Hybrid operation (packet interception + DNS server)
- Selective domain targeting
- Correct DNS transaction ID matching
- Integrated fake web server for demonstration
- Automatic configuration file creation
- Comprehensive logging

**Usage:**
```bash
# Basic DNS spoofing
sudo python3 dns_spoof.py -i eth0

# With integrated fake web server
sudo python3 dns_spoof.py -i eth0 --fake-server

# Custom configuration file
sudo python3 dns_spoof.py -c my_targets.json -i eth0 --fake-server --fake-port 8080
```

**Configuration File (`dns_config.json`):**
```json
{
  "target_domains": {
    "facebook.com": "192.168.1.100",
    "google.com": "192.168.1.100", 
    "youtube.com": "192.168.1.100",
    "github.com": "192.168.1.100"
  },
  "attacker_ip": "192.168.1.100"
}
```

**Generated Evidence:**
- `dns_config.json` - Target domain configuration
- `evidence/dns_spoof_log_<timestamp>.txt` - DNS spoofing activity log
- `evidence/fake_server_access.log` - Fake web server access log
- PCAP files showing spoofed DNS responses

## 📊 Lab Deliverables

All required deliverables are automatically organized into appropriate directories:

### **Task 1 Deliverables:**
- ✅ `arp_spoof.py` script
- ✅ ARP table screenshots (before/after) in `evidence/`
- ✅ Attack timeline logs in `evidence/`
- ✅ PCAP proving traffic flows through attacker (capture separately)

### **Task 2 Deliverables:** 
- ✅ `traffic_interceptor.py` script
- ✅ PCAP files in `pcap_files/`
- ✅ CSV extracts (URLs, DNS, protocols, top talkers) in `evidence/`
- 📷 **Manual:** Wireshark screenshots with annotations

### **Task 3 Deliverables:**
- ✅ `dns_spoof.py` script + config file
- ✅ DNS spoofing logs in `evidence/`
- ✅ PCAP showing spoofed responses
- 📷 **Manual:** Victim browser screenshots showing redirection
- ✅ Web server access logs

## 🔧 Troubleshooting

### Common Issues

**Permission Errors:**
```bash
# Ensure running as root
sudo su
python3 arp_spoof.py ...
```

**Scapy Import Errors:**
```bash
pip3 install scapy
# Or on Kali:
apt-get install python3-scapy
```

**DNS Server Port 53 Busy:**
```bash
# Stop systemd-resolved if needed
sudo systemctl stop systemd-resolved
sudo python3 dns_spoof.py -i eth0
```

**Network Interface Issues:**
```bash
# List available interfaces
ip addr show
# Use correct interface name (eth0, wlan0, etc.)
```

**ARP Spoofing Not Working:**
```bash
# Check IP forwarding
cat /proc/sys/net/ipv4/ip_forward  # Should be 1 for transparent mode

# Verify ARP poisoning
arp -a  # Check for changed MAC addresses

# Monitor ARP traffic
tcpdump -i eth0 arp
```

### Debug Commands

```bash
# Monitor ARP traffic
tcpdump -i eth0 arp -v

# Monitor DNS traffic  
tcpdump -i eth0 port 53 -v

# Check fake server
curl -v http://192.168.1.100

# Test DNS resolution
nslookup google.com 192.168.1.100
```

## 🛡️ Mitigation Strategies

### ARP Spoofing Mitigation:
- **Static ARP entries:** `arp -s 192.168.1.1 aa:bb:cc:dd:ee:ff`
- **ARP monitoring tools:** arpwatch, XArp
- **Network segmentation and VLANs**
- **Port security on managed switches**

### DNS Spoofing Mitigation:
- **DNS over HTTPS (DoH):** Use 1.1.1.1, 8.8.8.8 with DoH
- **DNS over TLS (DoT):** Encrypted DNS queries
- **DNSSEC validation:** Cryptographic verification
- **Hardcoded DNS servers in application settings**

### General Network Security:
- **HTTPS Everywhere:** Encrypt all web traffic
- **HSTS headers:** Prevent HTTP downgrade attacks
- **Certificate pinning:** Validate expected certificates
- **Network monitoring:** Detect unusual traffic patterns

## 📚 Educational Objectives

This lab demonstrates:

1. **ARP Protocol Vulnerabilities:** How broadcast-based protocols can be exploited
2. **Network Traffic Analysis:** Understanding protocol behaviors and data extraction  
3. **DNS Security Weaknesses:** Risks of unencrypted DNS queries
4. **Defense-in-Depth:** Why multiple security layers are essential
5. **Ethical Hacking Methodology:** Structured approach to security testing

## ⚖️ Ethics and Legal Notice

**CRITICAL:** This toolkit is designed exclusively for educational purposes in controlled environments.

- ✅ **Permitted:** Isolated lab environments you control
- ✅ **Permitted:** Educational network security courses  
- ✅ **Permitted:** Authorized penetration testing with explicit permission
- ❌ **PROHIBITED:** University, corporate, or public networks
- ❌ **PROHIBITED:** Unauthorized testing on any network you don't own
- ❌ **PROHIBITED:** Any malicious or illegal activity

**Unauthorized network attacks are illegal and will result in disciplinary action and/or prosecution.**

## 🤝 Contributing

This is an educational project. Improvements welcome:

1. Fork the repository
2. Create feature branch (`git checkout -b feature/improvement`)
3. Commit changes (`git commit -am 'Add improvement'`)
4. Push to branch (`git push origin feature/improvement`)
5. Create Pull Request

## 📄 License

This project is licensed under the MIT License for educational use. See LICENSE file for details.

---

**Remember:** With great power comes great responsibility. Use this knowledge to protect networks, not attack them.