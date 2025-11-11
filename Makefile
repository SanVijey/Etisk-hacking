# Makefile for Ethical Hacking Lab - ARP Spoofing
# FOR EDUCATIONAL USE ONLY

# Default configuration - modify for your lab setup
VICTIM_IP ?= 192.168.1.10
GATEWAY_IP ?= 192.168.1.1
INTERFACE ?= eth0

.PHONY: help install test demo attack analyze clean

help:
	@echo "🧪 ARP Spoofing Lab - Make Commands"
	@echo "================================="
	@echo ""
	@echo "Setup Commands:"
	@echo "  make install    - Install dependencies"
	@echo "  make test       - Test environment setup"
	@echo ""
	@echo "Lab Commands:"
	@echo "  make attack     - Run ARP spoofing attack"
	@echo "  make demo       - Run full lab demonstration"
	@echo "  make analyze    - Analyze captured traffic"
	@echo ""
	@echo "Utility Commands:"
	@echo "  make clean      - Clean up generated files"
	@echo ""
	@echo "Configuration (set as environment variables):"
	@echo "  VICTIM_IP=${VICTIM_IP}"
	@echo "  GATEWAY_IP=${GATEWAY_IP}"
	@echo "  INTERFACE=${INTERFACE}"
	@echo ""
	@echo "Example: VICTIM_IP=10.0.0.5 make attack"

install:
	@echo "📦 Installing dependencies..."
	pip install -r requirements.txt

test:
	@echo "🧪 Testing environment..."
	python3 test_environment.py

attack:
	@echo "🚀 Starting ARP spoofing attack..."
	@echo "Target: ${VICTIM_IP}, Gateway: ${GATEWAY_IP}, Interface: ${INTERFACE}"
	sudo python3 arp_spoof.py --victim ${VICTIM_IP} --gateway ${GATEWAY_IP} --iface ${INTERFACE} --enable-forward --verbose

demo:
	@echo "🎬 Running full lab demonstration..."
	chmod +x lab_demo.sh
	sudo ./lab_demo.sh

analyze:
	@echo "🔬 Analyzing captured traffic..."
	@if [ -f captures/capture_arp_spoof.pcap ]; then \
		python3 analyze_capture.py captures/capture_arp_spoof.pcap; \
	else \
		echo "❌ No capture file found. Run 'make demo' first."; \
	fi

clean:
	@echo "🧹 Cleaning up generated files..."
	rm -rf captures/
	rm -f *.csv
	rm -f *.pcap
	rm -f arp_before.txt arp_after.txt
	@echo "✅ Cleanup complete"

# Shortcut commands
.PHONY: setup run
setup: install test
run: attack