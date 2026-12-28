import queue
from brain.telemetry_agent import ExtractThread, TelemetryConfig, TelemetryMetrics

class MockPacket:
    def __init__(self, src_ip, src_port, dst_ip, dst_port, timestamp):
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.timestamp = timestamp
        self.packet_length = 64
        self.is_tcp = True
        self.tcp_flags = 0x02
        self.is_udp = False
        self.is_icmp = False
        self.protocol = 6
        self.ip_header_length = 20
        self.transport_header_length = 20
        self.tcp_window = 1024
        self.ttl = 64

class MockConfig(TelemetryConfig):
    def __init__(self):
        self.idle_timeout = 10.0
        self.pcap = None
        self.packet_q_size = 100
        self.inference_q_size = 100

class MockMetrics(TelemetryMetrics):
    def inc(self, name):
        if not hasattr(self, 'counts'):
            self.counts = {}
        self.counts[name] = self.counts.get(name, 0) + 1

print("--- Test: Bidirectional flow eligibility ---")

config = MockConfig()
metrics = MockMetrics()
q_pkt = queue.Queue()
q_inf = queue.Queue()
extract = ExtractThread(config, metrics, q_pkt, q_inf)

# Flow 1: 10.10.10.1:50000 -> 10.10.10.103:443
pkt1_fwd = MockPacket("10.10.10.1", 50000, "10.10.10.103", 443, 100.0)
pkt1_rev = MockPacket("10.10.10.103", 443, "10.10.10.1", 50000, 100.1)

# Feed packets to extractor
extract.extractor.observe_packet(pkt1_fwd)
features, meta = extract.extractor.observe_packet(pkt1_rev)

flow_id = meta['flow_id']
extract.flows[flow_id] = {'features': features, 'meta': meta, 'pkt_count': 2, 'last_ts': 100.1, 'start_ts': 100.0}

extract._evaluate_flow(flow_id, "idle")

assert not q_inf.empty(), "Bidirectional flow MUST reach ML"
payload = q_inf.get()
assert payload['flow_id'] == flow_id

print("\nSUCCESS: Bidirectional flow successfully reaches inference queue!")
