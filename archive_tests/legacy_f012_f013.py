import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import time
import threading
import ctypes
import json
import uvicorn
import requests

from brain.api_server import app, RUNNING_WORKERS, soc_store
from brain.api_server import PolicyEvent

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

def test_recovery():
    print("[*] Starting API server...")
    server_thread = threading.Thread(target=run_server, daemon=True)
    server_thread.start()
    
    # Wait for server to boot and workers to start
    print("[*] Waiting for server and background workers to initialize...")
    for _ in range(20):
        if soc_store and soc_store.workers_started:
            break
        time.sleep(1)
        
    if not soc_store or not soc_store.workers_started:
        print("[-] API Server failed to initialize workers.")
        sys.exit(1)
        
    time.sleep(2) # Give watchdog a moment to settle
    
    # Verify original thread is alive
    t1 = RUNNING_WORKERS.get("SOC-Policy-Queue-Worker")
    if not t1 or not t1.is_alive():
        print("[-] Policy queue worker is not alive initially!")
        sys.exit(1)
        
    t1_ident = t1.ident
    print(f"[+] Initial SOC-Policy-Queue-Worker is alive (ident: {t1_ident})")
    
    # Inject death
    kill_thread("SOC-Policy-Queue-Worker")
    time.sleep(2) # Wait for it to die
    
    if t1.is_alive():
        print("[-] Thread survived injection? Test failed.")
        sys.exit(1)
    else:
        print("[+] Thread successfully killed.")
        
    # Wait for watchdog to recover it
    print("[*] Waiting up to 10 seconds for watchdog to respawn thread...")
    recovered = False
    for _ in range(10):
        t2 = RUNNING_WORKERS.get("SOC-Policy-Queue-Worker")
        print(f"[DEBUG] Loop check: t2={t2}, t2.is_alive={t2.is_alive() if t2 else None}, id(t2)={id(t2) if t2 else None}, id(t1)={id(t1)}")
        if t2 and t2.is_alive() and id(t2) != id(t1):
            print(f"[+] Watchdog successfully respawned worker! New ident: {t2.ident}")
            recovered = True
            break
        time.sleep(1)
        
    if not recovered:
        print("[-] Watchdog failed to respawn the worker.")
        sys.exit(1)
        
    # Verify functional recovery by sending an event to the API
    print("[*] Sending functional verification event...")
    event = PolicyEvent(
        event_id="TEST-RECOVERY-EVENT",
        timestamp=time.time(),
        device_id="FF:FF:FF:00:00:00",
        mac="FF:FF:FF:00:00:00",
        source="TEST",
        priority=1,
        action="update",
        expected_state="quarantine",
        policy_generation=999
    )
    
    q_size_before = soc_store.policy_queue.qsize()
    soc_store.submit_policy_event(event)
    print(f"[*] Queue size before: {q_size_before}, after submit: {soc_store.policy_queue.qsize()}")
    
    processed = False
    for _ in range(5):
        if soc_store.policy_queue.qsize() == 0:
            print("[+] Resurrected worker successfully processed the event!")
            processed = True
            break
        time.sleep(1)
        
    if not processed:
        print("[-] Resurrected worker failed to process the event.")
        sys.exit(1)
        
    print("\n✅ All F-012/F-013 API worker lifecycle tests passed.")
    
if __name__ == "__main__":
    test_recovery()
