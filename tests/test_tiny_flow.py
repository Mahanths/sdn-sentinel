import queue
import time
from brain.telemetry_agent import ExtractThread, TelemetryConfig, TelemetryMetrics
from brain.unified_feature_extractor import UnifiedFeatureExtractor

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

class MockPacket:
    def __init__(self, src_ip, dst_port, timestamp):
        self.src_ip = src_ip
        self.src_port = 50000
        self.dst_ip = "10.10.10.103"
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

print("--- Test: ML Eligibility (Replaces Tiny Flow) ---")

config = MockConfig()
metrics = MockMetrics()
q_pkt = queue.Queue()
q_inf = queue.Queue()

extract = ExtractThread(config, metrics, q_pkt, q_inf)

current_mock_time = 100.0
def trigger_expiration_and_check(pkt_count, expected=True):
    global current_mock_time
    while not q_inf.empty():
        q_inf.get() # clear
        
    flow_id = None
    for i in range(pkt_count):
        pkt = MockPacket("10.10.10.1", 443, current_mock_time)
        current_mock_time += 1.0
        features, meta = extract.extractor.observe_packet(pkt)
        flow_id = meta['flow_id']
        extract.flows[flow_id] = {'features': features, 'meta': meta, 'pkt_count': pkt_count, 'last_ts': pkt.timestamp, 'start_ts': 100.0}

    # expire
    extract._evaluate_flow(flow_id, "idle")
    
    reached_ml = not q_inf.empty()
    return reached_ml

# TEST 1: 1-packet flow
assert trigger_expiration_and_check(1) == True, "1-packet flow MUST reach ML"
# TEST 2: 2-packet flow
assert trigger_expiration_and_check(2) == True, "2-packet flow MUST reach ML"
# TEST 3: 3-packet normal HTTPS flow
assert trigger_expiration_and_check(3) == True, "3-packet flow MUST reach ML"
# TEST 4: Single-destination-port flow (implied since all use 443)
assert trigger_expiration_and_check(10) == True, "10-packet flow MUST reach ML"

print("SUCCESS: No tiny-flow function blocks inference. 1, 2, and 3+ packet flows all reach ML.")

