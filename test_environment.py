#!/usr/bin/env python3
"""
test_environment.py - Verify lab environment setup
FOR EDUCATIONAL USE ONLY
"""

import sys
import subprocess
import os

def test_python_version():
    """Test Python version"""
    print("🐍 Testing Python version...")
    version = sys.version_info
    print(f"   Python {version.major}.{version.minor}.{version.micro}")
    if version.major >= 3 and version.minor >= 6:
        print("   ✅ Python version OK")
        return True
    else:
        print("   ❌ Python 3.6+ required")
        return False

def test_scapy():
    """Test Scapy installation"""
    print("\n📡 Testing Scapy installation...")
    try:
        import scapy
        from scapy.all import ARP, Ether
        print(f"   Scapy version: {scapy.__version__}")
        print("   ✅ Scapy installed and importable")
        return True
    except ImportError as e:
        print(f"   ❌ Scapy not installed: {e}")
        print("   Install with: pip install scapy")
        return False

def test_root_privileges():
    """Test root/admin privileges"""
    print("\n🔐 Testing privileges...")
    if os.name == 'nt':  # Windows
        import ctypes
        if ctypes.windll.shell32.IsUserAnAdmin():
            print("   ✅ Running as Administrator")
            return True
        else:
            print("   ❌ Administrator privileges required")
            return False
    else:  # Unix/Linux
        if os.geteuid() == 0:
            print("   ✅ Running as root")
            return True
        else:
            print("   ❌ Root privileges required (use sudo)")
            return False

def test_network_interfaces():
    """Test network interface availability"""
    print("\n🌐 Testing network interfaces...")
    try:
        if os.name == 'nt':
            # Windows
            result = subprocess.run(['ipconfig'], capture_output=True, text=True)
            if result.returncode == 0:
                print("   ✅ Network interfaces accessible")
                return True
        else:
            # Linux/Unix
            result = subprocess.run(['ip', 'link', 'show'], capture_output=True, text=True)
            if result.returncode == 0:
                interfaces = []
                for line in result.stdout.split('\n'):
                    if ': ' in line and not line.strip().startswith('lo'):
                        interface = line.split(':')[1].strip().split('@')[0]
                        if interface != 'lo':
                            interfaces.append(interface)
                print(f"   Available interfaces: {', '.join(interfaces)}")
                print("   ✅ Network interfaces accessible")
                return True
        
        print("   ❌ Unable to list network interfaces")
        return False
        
    except Exception as e:
        print(f"   ❌ Error checking interfaces: {e}")
        return False

def test_ip_forwarding():
    """Test IP forwarding capability"""
    print("\n🔄 Testing IP forwarding...")
    try:
        if os.name != 'nt':  # Linux/Unix only
            with open('/proc/sys/net/ipv4/ip_forward', 'r') as f:
                current_value = f.read().strip()
            print(f"   Current IP forwarding: {current_value}")
            print("   ✅ IP forwarding accessible")
            return True
        else:
            print("   ⚠️  IP forwarding test skipped on Windows")
            return True
    except Exception as e:
        print(f"   ❌ Error checking IP forwarding: {e}")
        return False

def main():
    print("🧪 ARP Spoofing Lab Environment Test")
    print("=" * 40)
    
    tests = [
        test_python_version,
        test_scapy,
        test_root_privileges,
        test_network_interfaces,
        test_ip_forwarding
    ]
    
    results = []
    for test in tests:
        results.append(test())
    
    print("\n" + "=" * 40)
    print("📊 Test Summary:")
    passed = sum(results)
    total = len(results)
    
    print(f"   Passed: {passed}/{total}")
    
    if passed == total:
        print("   🎉 Environment ready for ARP spoofing lab!")
        print("\n💡 Next steps:")
        print("   1. Set up your VMs in isolated network")
        print("   2. Run: sudo python3 arp_spoof.py --help")
        print("   3. Start with: sudo python3 arp_spoof.py --victim <IP> --gateway <IP> --iface <interface>")
    else:
        print("   ⚠️  Please fix the issues above before proceeding")
        print("\n🔧 Common fixes:")
        print("   - Install Scapy: pip install scapy")
        print("   - Run as root: sudo python3 test_environment.py")
        print("   - Check Python version: python3 --version")

if __name__ == "__main__":
    main()