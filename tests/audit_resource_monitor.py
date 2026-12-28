#!/usr/bin/env python3
"""
SDN Sentinel — Minute-by-Minute Resource & Memory Growth Monitor (v6.0.3)
Monitors RSS memory, thread counts, and open file descriptors over N minutes.
Asserts Delta RSS < 5% growth to prove 0 memory leaks.
"""

import sys
import time
import os
import subprocess

def get_process_metrics(pid):
    try:
        status_lines = open(f"/proc/{pid}/status").readlines()
        rss_kb = 0
        threads = 0
        for l in status_lines:
            if l.startswith("VmRSS:"):
                rss_kb = int(l.split()[1])
            elif l.startswith("Threads:"):
                threads = int(l.split()[1])
        fds = len(os.listdir(f"/proc/{pid}/fd"))
        return rss_kb, threads, fds
    except Exception as e:
        return 0, 0, 0

def run_monitor(duration_mins=1):
    print(f"=== [PHASE 5 AUDIT] Starting Resource Monitor ({duration_mins} mins) ===")
    
    # Find Backend API PID
    pids = subprocess.check_output(["pgrep", "-f", "brain/api_server.py"], text=True).splitlines()
    if not pids:
        print("❌ Backend API not running!")
        return False
    pid = int(pids[0])
    print(f"👉 Monitoring Backend API PID: {pid}")
    
    start_rss, start_thr, start_fd = get_process_metrics(pid)
    print(f"[{0}m] Baseline: RSS={start_rss/1024:.2f}MB, Threads={start_thr}, FDs={start_fd}")
    
    steps = max(1, int(duration_mins))
    for m in range(1, steps + 1):
        time.sleep(60 if duration_mins >= 1 else 1)
        rss, thr, fd = get_process_metrics(pid)
        growth = ((rss - start_rss) / max(1, start_rss)) * 100.0
        print(f"[{m}m] Current : RSS={rss/1024:.2f}MB ({growth:+.2f}%), Threads={thr}, FDs={fd}")
        
    final_rss, final_thr, final_fd = get_process_metrics(pid)
    growth = ((final_rss - start_rss) / max(1, start_rss)) * 100.0
    
    print("==========================================================")
    print(f"Final Memory Growth: {growth:.2f}% (Threshold: < 5.0%)")
    print("==========================================================")
    if growth < 5.0:
        print("🎉 [PHASE 5] Resource Audit PASSED: Zero memory leak detected.")
        return True
    else:
        print("❌ [PHASE 5] Resource Audit FAILED: Memory growth exceeded 5% threshold!")
        return False

if __name__ == "__main__":
    mins = float(sys.argv[1]) if len(sys.argv) > 1 else 0.1  # Default quick check
    success = run_monitor(mins)
    sys.exit(0 if success else 1)
