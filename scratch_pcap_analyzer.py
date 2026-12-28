from scapy.all import rdpcap, IP, TCP
from collections import defaultdict
import datetime

def analyze_pcap(pcap_path):
    print(f"Loading PCAP: {pcap_path}")
    try:
        packets = rdpcap(pcap_path)
    except Exception as e:
        print(f"Failed to load PCAP: {e}")
        return

    # Dictionary to hold flow data
    # Key: Tuple of sorted (IP1, Port1, IP2, Port2) to group bidirectional traffic
    flows = defaultdict(lambda: {
        'fwd_pkts': 0, 'bwd_pkts': 0,
        'fwd_hdr_len': 0, 'bwd_hdr_len': 0,
        'fwd_payload': 0, 'bwd_payload': 0,
        'start_time': None, 'end_time': None,
        'src_ip': None, 'src_port': None,
        'packets': []
    })

    print(f"Total Packets in PCAP: {len(packets)}\n")

    for pkt in packets:
        if IP in pkt and TCP in pkt:
            ip = pkt[IP]
            tcp = pkt[TCP]
            
            # Determine flow direction based on first packet seen
            flow_key = frozenset([ip.src, tcp.sport, ip.dst, tcp.dport])
            
            flow = flows[flow_key]
            
            if flow['src_ip'] is None:
                flow['src_ip'] = ip.src
                flow['src_port'] = tcp.sport
                flow['dst_ip'] = ip.dst
                flow['dst_port'] = tcp.dport
                flow['start_time'] = pkt.time
            
            flow['end_time'] = pkt.time
            
            is_fwd = (ip.src == flow['src_ip'] and tcp.sport == flow['src_port'])
            
            # Calculate L4 Header Length directly from the data offset
            # TCP Data Offset is in 32-bit words. (e.g. 5 words = 20 bytes)
            l4_hdr_len = tcp.dataofs * 4 
            
            payload_len = len(tcp.payload)
            
            pkt_summary = {
                'dir': 'FWD' if is_fwd else 'BWD',
                'flags': tcp.flags,
                'hdr_len': l4_hdr_len,
                'payload': payload_len,
                'options': tcp.options,
                'time': pkt.time
            }
            flow['packets'].append(pkt_summary)
            
            if is_fwd:
                flow['fwd_pkts'] += 1
                flow['fwd_hdr_len'] += l4_hdr_len
                flow['fwd_payload'] += payload_len
            else:
                flow['bwd_pkts'] += 1
                flow['bwd_hdr_len'] += l4_hdr_len
                flow['bwd_payload'] += payload_len

    # Print analysis
    print("=== FORENSIC FLOW ANALYSIS ===\n")
    for key, flow in flows.items():
        # Only care about flows targeting 10.0.0.2 on ports 1-5
        if flow['dst_ip'] != '10.0.0.2': continue
        if int(flow['dst_port']) not in [1, 2, 3, 4, 5]: continue
            
        duration_us = (flow['end_time'] - flow['start_time']) * 1000000
        
        print(f"Flow: {flow['src_ip']}:{flow['src_port']} -> {flow['dst_ip']}:{flow['dst_port']}")
        print("-" * 50)
        print(f"Flow Duration    : {duration_us:,.0f} µs")
        print(f"Tot Fwd Pkts     : {flow['fwd_pkts']}")
        print(f"Tot Bwd Pkts     : {flow['bwd_pkts']}")
        print(f"Fwd Header Len   : {flow['fwd_hdr_len']} bytes")
        print(f"Bwd Header Len   : {flow['bwd_hdr_len']} bytes")
        print(f"Fwd Payload Len  : {flow['fwd_payload']} bytes")
        
        print("\nPacket Sequence:")
        for idx, p in enumerate(flow['packets']):
            rel_time_us = (p['time'] - flow['start_time']) * 1000000
            print(f"  {idx+1:02d}. [{p['dir']}] {str(p['flags']):<4} | Time: +{rel_time_us:,.0f} µs | HdrLen: {p['hdr_len']} | Payload: {p['payload']} | Opts: {p['options']}")
        print("=" * 60 + "\n")

if __name__ == "__main__":
    analyze_pcap('/tmp/mininet_scan.pcap')
