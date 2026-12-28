import unittest
import time
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from brain.api_server import get_soc_store

class TestIdentityCanonical(unittest.TestCase):
    def setUp(self):
        self.soc_store = get_soc_store()
        self.soc_store.initialize_storage()

    def test_identity_idempotency_mac_ip(self):
        """
        T2 - Identity Idempotency Test
        Tests MAC canonical identity resolution rules.
        """
        # Case A: Same MAC, New IP
        mac_a = "02:00:00:11:11:11"
        ip_1 = "10.10.10.111"
        
        device_id_1 = self.soc_store.sync_onos_host(
            ip=ip_1,
            mac=mac_a,
            vendor="TestVendor"
        )
        time.sleep(0.5)
        self.assertIsNotNone(device_id_1)

        ip_2 = "10.10.10.112"
        device_id_2 = self.soc_store.sync_onos_host(
            ip=ip_2,
            mac=mac_a,
            vendor="TestVendor"
        )
        time.sleep(0.5)
        
        # Should resolve to same device
        self.assertEqual(device_id_2, device_id_1)
        
        dev = self.soc_store.devices[device_id_1]
        self.assertTrue(ip_1 in dev["associated_ips"] or ip_2 in dev["associated_ips"])
        self.assertEqual(self.soc_store.ip_device_map.get(ip_1), device_id_1)
        self.assertEqual(self.soc_store.ip_device_map.get(ip_2), device_id_1)
        
        # Case B: Same IP, Different MAC
        mac_b = "02:00:00:22:22:22"
        device_id_3 = self.soc_store.sync_onos_host(
            ip=ip_1,
            mac=mac_b,
            vendor="OtherVendor"
        )
        time.sleep(0.5)
        self.assertIsNotNone(device_id_3)
        self.assertNotEqual(device_id_3, device_id_1) # Separate identity!

        # Case C: Same MAC, Same IP (Idempotent update)
        device_id_4 = self.soc_store.sync_onos_host(
            ip=ip_1,
            mac=mac_a,
            vendor="TestVendor"
        )
        time.sleep(0.5)
        self.assertEqual(device_id_4, device_id_1)

if __name__ == "__main__":
    unittest.main()
