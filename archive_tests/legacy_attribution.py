import time
import json
import os
import shutil
import unittest
from brain.unified_feature_extractor import UnifiedFeatureExtractor, PacketRecord
import pandas as pd
import numpy as np

class TestAttributionMetadata(unittest.TestCase):
    def setUp(self):
        self.extractor = UnifiedFeatureExtractor(window_duration=1.0, flow_timeout=120.0)
        self.client_ip = "10.10.10.103"
        self.server_ip = "142.251.157.119"
        self.client_port = 38760
        self.server_port = 443

    def test_forward_packet_metadata(self):
        pkt = PacketRecord(
            timestamp=100.0, src_ip=self.client_ip, dst_ip=self.server_ip,
            protocol=6, src_port=self.client_port, dst_port=self.server_port,
            packet_length=100, ip_header_length=20, transport_header_length=20,
            tcp_flags=0x02, tcp_window=1000, ttl=64
        )
        features, meta = self.extractor.observe_packet(pkt)
        self.assertEqual(meta["initiator_ip"], self.client_ip)
        self.assertEqual(meta["initiator_port"], self.client_port)
        self.assertEqual(meta["src_ip"], self.client_ip)
        
        # Test direction mapping logic
        direction = "fwd" if (meta['src_ip'] == meta['initiator_ip'] and meta['src_port'] == meta['initiator_port']) else "bwd"
        self.assertEqual(direction, "fwd")

    def test_reverse_packet_metadata(self):
        # Client SYN
        self.extractor.observe_packet(PacketRecord(
            timestamp=100.0, src_ip=self.client_ip, dst_ip=self.server_ip,
            protocol=6, src_port=self.client_port, dst_port=self.server_port,
            packet_length=100, ip_header_length=20, transport_header_length=20,
            tcp_flags=0x02, tcp_window=1000, ttl=64
        ))
        
        # Server SYN-ACK (reverse)
        pkt2 = PacketRecord(
            timestamp=100.1, src_ip=self.server_ip, dst_ip=self.client_ip,
            protocol=6, src_port=self.server_port, dst_port=self.client_port,
            packet_length=100, ip_header_length=20, transport_header_length=20,
            tcp_flags=0x12, tcp_window=1000, ttl=64
        )
        features, meta = self.extractor.observe_packet(pkt2)
        
        # The initiator should still be the client
        self.assertEqual(meta["initiator_ip"], self.client_ip)
        
        # But the current packet is from the server
        self.assertEqual(meta["src_ip"], self.server_ip)
        
        direction = "fwd" if (meta['src_ip'] == meta['initiator_ip'] and meta['src_port'] == meta['initiator_port']) else "bwd"
        self.assertEqual(direction, "bwd")

    def test_ml_contract_enforcement(self):
        pkt = PacketRecord(
            timestamp=100.0, src_ip=self.client_ip, dst_ip=self.server_ip,
            protocol=6, src_port=self.client_port, dst_port=self.server_port,
            packet_length=100, ip_header_length=20, transport_header_length=20,
            tcp_flags=0x02, tcp_window=1000, ttl=64
        )
        features, meta = self.extractor.observe_packet(pkt)
        
        # Verify 40 features
        self.assertEqual(len(features), 40)
        # Verify NO ip addresses in the features list
        for f in features:
            self.assertTrue(isinstance(f, float))

if __name__ == '__main__':
    unittest.main()
