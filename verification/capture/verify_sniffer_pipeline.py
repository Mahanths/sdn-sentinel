import sys
import time
import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP
import json

# Add project root to path
sys.path.append("/home/mahanth-s/sdnproject")
from brain.traffic_agent import FlowAggregator, is_monitored_ip, MONITORED_SUBNETS, load_agent_config

print("========================================================================")
print("  SDN SENTINEL — Sniffer Pipeline Verification (Stages A-G)")
print("========================================================================")

print("\n[Stage A & B] Initializing Test Pipeline...")
# Load config just like the agent does
load_agent_config()
INTERFACE = "ovs-router" # Force ovs-router for the test
print(f"  Configuration Loaded:")
print(f"  - Monitored Subnets: {MONITORED_SUBNETS}")
print(f"  - Sniffing Interface: {INTERFACE}")

aggregator = FlowAggregator()

class MockEnforcer:
    def kill_connection(self, pkt):
        pass

enforcer = MockEnforcer()

# Instrumentation counters
counters = {
    "total_entered": 0,
    "rejected_not_ipv4": 0,
    "rejected_subnet": 0,
    "accepted": 0,
    "flows_created": 0,
    "flows_updated": 0,
    "flows_exported": 0
}

print("\n[Stage C, D, F] Instrumenting Callback Pipeline...")

def instrumented_callback(pkt):
    counters["total_entered"] += 1
    
    # 1. IPv4 check
    if IP not in pkt:
        counters["rejected_not_ipv4"] += 1
        return
        
    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    
    # 2. Subnet check
    if not is_monitored_ip(src_ip) and not is_monitored_ip(dst_ip):
        if counters["rejected_subnet"] == 0:
            print(f"  [DEBUG] First rejected packet: {src_ip} -> {dst_ip}")
        counters["rejected_subnet"] += 1
        return
        
    counters["accepted"] += 1
    
    # 3. FlowAggregator insertion
    # We will peek at the aggregator size before and after
    size_before = len(aggregator.flows)
    
    # Call original processing logic
    aggregator.process_packet(pkt, enforcer)
    
    size_after = len(aggregator.flows)
    
    if size_after > size_before:
        counters["flows_created"] += 1
    else:
        counters["flows_updated"] += 1

print("\n[INFO] Starting Scapy Sniff (10 seconds timeout)")
print("       Please run the UDP flood NOW in another terminal: python3 /tmp/udp_flood.py")
print("...")

bpf_filter = "ip or ip6"
print(f"  scapy.sniff(iface='{INTERFACE}', filter='{bpf_filter}', timeout=10)")

try:
    scapy.sniff(
        iface=None if INTERFACE == "any" else INTERFACE,
        prn=instrumented_callback,
        store=0,
        filter=bpf_filter,
        timeout=10
    )
except Exception as e:
    print(f"  🔴 CRITICAL FAILURE in sniff(): {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print("\n========================================================================")
print("  Pipeline Trace Results")
print("========================================================================")
print(f"Packets entering callback : {counters['total_entered']}")
print(f"Packets rejected (Not IP) : {counters['rejected_not_ipv4']}")
print(f"Packets rejected (Subnet) : {counters['rejected_subnet']}")
print(f"Packets accepted by agent : {counters['accepted']}")
print(f"Flows created             : {counters['flows_created']}")
print(f"Flows updated             : {counters['flows_updated']}")

print("\n[Stage G] Flow Extraction & Capture File Writer Test")
print("Forcing FlowAggregator export...")

exported_flows = aggregator.extract_features()
print(f"Flows exported by aggregator: {len(exported_flows) if exported_flows else 0}")

if exported_flows:
    print(f"\n  Attempting to serialize {len(exported_flows)} flows to JSON...")
    try:
        json_data = json.dumps(exported_flows)
        print(f"  [✓] Serialization SUCCESS: {len(json_data)} bytes generated.")
    except Exception as e:
        print(f"  🔴 CRITICAL FAILURE in JSON Serialization: {e}")
else:
    print("\n  [!] No flows to serialize. The aggregator export queue is empty.")
    print("      This happens if the packet count < 3, or FLOW_TIMEOUT hasn't triggered.")
    print("\n  Currently active flows in memory:")
    for key, flow in aggregator.flows.items():
        total_pkts = len(flow['fwd_lengths']) + len(flow['bwd_lengths'])
        print(f"    - {flow['src_ip']} -> {flow['dst_ip']} | Pkts: {total_pkts} | Terminated: {flow['terminated']}")

print("\n========================================================================")
