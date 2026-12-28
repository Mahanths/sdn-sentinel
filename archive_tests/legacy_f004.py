import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import time
import threading
import ctypes
import uvicorn
from brain.api_server import app, RUNNING_WORKERS, WORKER_REGISTRY, onos_collector, soc_store

def kill_thread(thread_name):
    t = RUNNING_WORKERS.get(thread_name)
    if not t:
        print(f"Thread {thread_name} not found!")
        return False
        
    ident = t.ident
    if not ident:
        print(f"Thread {thread_name} has no ident!")
        return False
        
    print(f"[*] Injecting SystemExit into {thread_name} (ident: {ident})...")
    res = ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_long(ident), ctypes.py_object(SystemExit))
    if res == 0:
        print("Invalid thread id")
        return False
    elif res != 1:
        ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_long(ident), 0)
        print("PyThreadState_SetAsyncExc failed")
        return False
        
    return True

def run_server():
    uvicorn.run(app, host="127.0.0.1", port=5000, log_level="critical")

def test_f004():
    print("[*] Starting API server...")
    server_thread = threading.Thread(target=run_server, daemon=True)
    server_thread.start()
    
    print("[*] Waiting for server and ONOS-Telemetry worker to initialize...")
    for _ in range(20):
        if soc_store and soc_store.workers_started and "ONOS-Telemetry" in RUNNING_WORKERS:
            break
        time.sleep(1)
        
    if "ONOS-Telemetry" not in RUNNING_WORKERS:
        print("[-] API Server failed to initialize ONOS-Telemetry worker.")
        sys.exit(1)
        
    time.sleep(2)
    
    t1 = RUNNING_WORKERS["ONOS-Telemetry"]
    if not t1.is_alive():
        print("[-] ONOS-Telemetry worker is not alive initially!")
        sys.exit(1)
        
    t1_ident = t1.ident
    print(f"[+] Initial ONOS-Telemetry worker is alive (ident: {t1_ident})")
    print(f"[+] Worker registry verified: {WORKER_REGISTRY.get('ONOS-Telemetry') is not None}")
    
    kill_thread("ONOS-Telemetry")
    
    # Wait for the thread to actually process the C-level exception.
    # Since it's likely sleeping in `shutdown_event.wait(10)`, it won't die until that wakes up.
    print("[*] Waiting for thread to die (can take up to 10s due to shutdown_event.wait)...")
    for _ in range(15):
        if not t1.is_alive():
            break
        time.sleep(1)
    
    if t1.is_alive():
        print("[-] Thread survived injection? Test failed.")
        sys.exit(1)
    else:
        print("[+] Thread successfully killed.")
        
    print("[*] Waiting up to 10 seconds for watchdog to respawn thread...")
    recovered = False
    for _ in range(10):
        t2 = RUNNING_WORKERS.get("ONOS-Telemetry")
        if t2 and t2.is_alive() and id(t2) != id(t1):
            print(f"[+] Watchdog successfully respawned worker! New ident: {t2.ident}")
            recovered = True
            break
        time.sleep(1)
        
    if not recovered:
        print("[-] Watchdog failed to respawn the worker.")
        sys.exit(1)
        
    print("[*] Testing functional telemetry execution...")
    # Verify the thread actually updates last_device_poll
    from brain.api_server import onos_collector
    initial_poll = onos_collector.last_device_poll
    
    polled = False
    for _ in range(15):
        if onos_collector.last_device_poll > initial_poll:
            print(f"[+] Recovered worker successfully executed a poll cycle! (Time: {onos_collector.last_device_poll})")
            polled = True
            break
        time.sleep(1)
        
    if not polled:
        print("[-] Recovered worker failed to execute a poll cycle.")
        sys.exit(1)
        
    print("\n✅ All F-004 ONOS Telemetry Worker lifecycle tests passed.")
    
if __name__ == "__main__":
    test_f004()
