import sys
import os
import unittest
import asyncio
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

class TestHealthLatency(unittest.TestCase):
    def setUp(self):
        from brain.api_server import get_sdn_status, ready, health, HEALTH_CACHE
        self.get_sdn_status = get_sdn_status
        self.ready = ready
        self.health = health
        self.HEALTH_CACHE = HEALTH_CACHE

    def test_ready_latency(self):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            # Measure ready() route
            start = time.time()
            res = loop.run_until_complete(self.ready())
            duration_ms = (time.time() - start) * 1000.0
            print(f"\n[LATENCY] ready(): {duration_ms:.2f} ms")
            self.assertLess(duration_ms, 5.0, "ready() latency exceeds 5ms target")
            self.assertIn("status", res)
        except Exception as e:
            # If system is not ready, it raises HTTPException which is fine, check latency
            duration_ms = (time.time() - start) * 1000.0
            print(f"\n[LATENCY] ready() (exception path): {duration_ms:.2f} ms")
            self.assertLess(duration_ms, 5.0, "ready() latency exceeds 5ms target")
        finally:
            loop.close()

    def test_health_latency(self):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            # Measure health() route
            start = time.time()
            res = loop.run_until_complete(self.health())
            duration_ms = (time.time() - start) * 1000.0
            print(f"\n[LATENCY] health(): {duration_ms:.2f} ms")
            self.assertLess(duration_ms, 5.0, "health() latency exceeds 5ms target")
            # If it's a JSONResponse (error state) or dict
            if isinstance(res, dict):
                self.assertIn("status", res)
        finally:
            loop.close()

    def test_sdn_status_latency(self):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            # Measure get_sdn_status() route
            start = time.time()
            res = loop.run_until_complete(self.get_sdn_status())
            duration_ms = (time.time() - start) * 1000.0
            print(f"\n[LATENCY] get_sdn_status(): {duration_ms:.2f} ms")
            self.assertLess(duration_ms, 5.0, "get_sdn_status() latency exceeds 5ms target")
            self.assertIn("state", res)
        finally:
            loop.close()

if __name__ == "__main__":
    unittest.main()
