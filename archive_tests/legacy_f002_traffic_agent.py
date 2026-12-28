import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import runpy
import threading
import time
from unittest import mock

def test_fail_fast():
    def mock_db_writer(*args, **kwargs):
        print("[*] Mock db_writer started. Simulating death in 2 seconds...")
        time.sleep(2)
        print("[*] Mock db_writer dying now!")
        
    # We will mock threading.Thread to return a custom thread that dies if it's db_writer_worker
    original_thread = threading.Thread
    class MockThread(original_thread):
        def __init__(self, *args, **kwargs):
            if kwargs.get("target", None).__name__ == "db_writer_worker":
                kwargs["target"] = mock_db_writer
            super().__init__(*args, **kwargs)
            
    with mock.patch("os.geteuid", return_value=0), mock.patch("threading.Thread", new=MockThread):
        print("[*] Starting traffic agent with mocked dying thread...")
        try:
            runpy.run_module("brain.traffic_agent", run_name="__main__")
            print("[-] traffic_agent did not exit!")
            sys.exit(2)
        except SystemExit as e:
            if e.code == 1:
                print(f"[+] traffic_agent exited with code {e.code} as expected.")
                print("✅ Traffic Agent fail-fast verified.")
                sys.exit(0)
            else:
                print(f"[-] traffic_agent exited with wrong code: {e.code}")
                sys.exit(2)
        except Exception as e:
            print(f"[-] traffic_agent raised unexpected exception: {e}")
            sys.exit(2)

if __name__ == "__main__":
    test_fail_fast()
