import requests
import sqlite3
import time
from scapy.all import IP, Ether, Dot1Q, UDP

import sys
sys.path.append("/home/mahanth-s/sdnproject")
from brain.traffic_agent import FlowAggregator

def test_extraction():
    print("Testing MAC extraction...")
    aggregator = FlowAggregator()

    # 1. Ethernet packet
    pkt1 = Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff") / IP(src="192.168.1.100", dst="10.0.0.1") / UDP(sport=1234, dport=80)
    aggregator.process_packet(pkt1)
    
    # 2. No-Ethernet packet
    pkt2 = IP(src="192.168.1.101", dst="10.0.0.2") / UDP(sport=2345, dport=80)
    aggregator.process_packet(pkt2)
    
    # 3. VLAN packet
    pkt3 = Ether(src="11:22:33:44:55:66", dst="bb:cc:dd:ee:ff:aa") / Dot1Q(vlan=100) / IP(src="192.168.1.102", dst="10.0.0.3") / UDP(sport=3456, dport=80)
    aggregator.process_packet(pkt3)
    
    # Check flows dictionary
    flows = list(aggregator.flows.values())
    
    assert len(flows) == 3, "Expected 3 flows"
    
    for f in flows:
        if f["src_ip"] == "192.168.1.100":
            assert f["src_mac"] == "00:11:22:33:44:55"
            assert f["dst_mac"] == "aa:bb:cc:dd:ee:ff"
            print("Ethernet extraction: PASS")
        elif f["src_ip"] == "192.168.1.101":
            assert f["src_mac"] is None
            assert f["dst_mac"] is None
            print("No-Ethernet extraction: PASS")
        elif f["src_ip"] == "192.168.1.102":
            assert f["src_mac"] == "11:22:33:44:55:66"
            assert f["dst_mac"] == "bb:cc:dd:ee:ff:aa"
            print("VLAN extraction: PASS")
            
    # Test flush to API
    print("Flushing to API...")
    aggregator.flush_to_api()
    print("Flush: PASS")
    
    # Verify DB
    print("Verifying SQLite DB...")
    time.sleep(1) # wait for API to process
    conn = sqlite3.connect("/home/mahanth-s/sdnproject/runtime/packet_forensics.db")
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM flows WHERE src_ip IN ('192.168.1.100', '192.168.1.101', '192.168.1.102')")
    rows = cursor.fetchall()
    
    assert len(rows) == 3, "Expected 3 rows in DB"
    
    for row in rows:
        if row["src_ip"] == "192.168.1.100":
            assert row["src_mac"] == "00:11:22:33:44:55"
            assert row["dst_mac"] == "aa:bb:cc:dd:ee:ff"
            print("DB Ethernet check: PASS")
        elif row["src_ip"] == "192.168.1.101":
            assert row["src_mac"] is None
            assert row["dst_mac"] is None
            print("DB No-Ethernet check: PASS")
        elif row["src_ip"] == "192.168.1.102":
            assert row["src_mac"] == "11:22:33:44:55:66"
            assert row["dst_mac"] == "bb:cc:dd:ee:ff:aa"
            print("DB VLAN check: PASS")
            
    conn.close()

if __name__ == "__main__":
    test_extraction()
