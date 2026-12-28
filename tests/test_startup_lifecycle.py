import sys
import os
import unittest
import asyncio
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from brain.api_server import (
    GLOBAL_CONFIG,
    BootstrapManager,
    start_singleton_thread,
    start_singleton_async_task,
    RUNNING_WORKERS,
    RUNNING_ASYNC_TASKS,
    soc_store
)

class TestStartupLifecycle(unittest.TestCase):
    def setUp(self):
        # Backup original configuration
        self.original_config = dict(GLOBAL_CONFIG)

    def tearDown(self):
        # Restore configuration
        GLOBAL_CONFIG.clear()
        GLOBAL_CONFIG.update(self.original_config)

    def test_validation_correct_config(self):
        """Verify that a valid configuration passes validation checks."""
        # This should pass without raising exceptions
        BootstrapManager.validate_configuration()

    def test_validation_invalid_intervals(self):
        """Verify validation fails when intervals are negative or zero."""
        GLOBAL_CONFIG["onos_poll_interval"] = -1.0
        with self.assertRaises(ValueError) as ctx:
            BootstrapManager.validate_configuration()
        self.assertIn("onos_poll_interval", str(ctx.exception))

        GLOBAL_CONFIG["onos_poll_interval"] = 2.0
        GLOBAL_CONFIG["lifecycle_check_interval"] = 0
        with self.assertRaises(ValueError) as ctx:
            BootstrapManager.validate_configuration()
        self.assertIn("lifecycle_check_interval", str(ctx.exception))

    def test_validation_invalid_timeouts(self):
        """Verify validation fails when timeouts violate logical invariants."""
        # stale_timeout >= offline_timeout
        GLOBAL_CONFIG["host_stale_timeout"] = 30.0
        GLOBAL_CONFIG["host_offline_timeout"] = 15.0
        GLOBAL_CONFIG["host_removal_timeout"] = 60.0
        with self.assertRaises(ValueError) as ctx:
            BootstrapManager.validate_configuration()
        self.assertIn("host_stale_timeout", str(ctx.exception))

        # offline_timeout >= removal_timeout
        GLOBAL_CONFIG["host_stale_timeout"] = 15.0
        GLOBAL_CONFIG["host_offline_timeout"] = 60.0
        GLOBAL_CONFIG["host_removal_timeout"] = 45.0
        with self.assertRaises(ValueError) as ctx:
            BootstrapManager.validate_configuration()
        self.assertIn("host_offline_timeout", str(ctx.exception))

    def test_validation_invalid_queue_sizes(self):
        """Verify validation fails when queue sizes are <= 0."""
        GLOBAL_CONFIG["policy_queue_max_size"] = 0
        with self.assertRaises(ValueError) as ctx:
            BootstrapManager.validate_configuration()
        self.assertIn("policy_queue_max_size", str(ctx.exception))

    def test_singleton_thread_guard(self):
        """Verify start_singleton_thread guards against duplicate workers."""
        flag = False
        def dummy_worker():
            nonlocal flag
            flag = True
            time.sleep(5)

        t1 = start_singleton_thread("dummy-singleton-thread", dummy_worker)
        self.assertIsNotNone(t1)
        self.assertTrue(t1.is_alive())

        # Attempting to start duplicate singleton thread
        t2 = start_singleton_thread("dummy-singleton-thread", dummy_worker)
        self.assertIs(t1, t2, "Duplicate thread should return original thread instance")

    def test_singleton_async_task_guard(self):
        """Verify start_singleton_async_task guards against duplicate tasks."""
        loop = asyncio.new_event_loop()
        
        async def run_test():
            factory_calls = [0]
            async def dummy_coro():
                await asyncio.sleep(5)
            def coro_factory():
                factory_calls[0] += 1
                return dummy_coro()
            
            import warnings
            with warnings.catch_warnings(record=True) as w:
                warnings.simplefilter("always")
                
                task1 = start_singleton_async_task("dummy-singleton-async", coro_factory)
                self.assertEqual(factory_calls[0], 1, "Factory should be called once on first invocation")
                
                task2 = start_singleton_async_task("dummy-singleton-async", coro_factory)
                self.assertIs(task1, task2, "Duplicate async task should return original task instance")
                self.assertEqual(factory_calls[0], 1, "Factory should NOT be called on second invocation")
                
                unawaited = [warn for warn in w if issubclass(warn.category, RuntimeWarning)]
                self.assertEqual(len(unawaited), 0, "Expected zero RuntimeWarnings for unawaited coroutines")
                
                task1.cancel()
                try:
                    await task1
                except asyncio.CancelledError:
                    pass
            
        try:
            loop.run_until_complete(run_test())
        finally:
            loop.close()

    def test_soc_store_worker_start_stop(self):
        """Verify that SOCStore background workers start/stop cleanly without duplication."""
        # Ensure workers are stopped initially
        soc_store.stop_workers()
        
        soc_store.start_workers()
        self.assertTrue(soc_store.running)
        self.assertTrue(soc_store.workers_started)

        # Attempt duplicate start
        soc_store.start_workers()
        self.assertTrue(soc_store.running)
        
        # Stop and verify cooperative shutdown flag
        soc_store.stop_workers()
        self.assertFalse(soc_store.running)
        self.assertFalse(soc_store.workers_started)
        self.assertTrue(soc_store.shutdown_event.is_set())

if __name__ == "__main__":
    unittest.main()
