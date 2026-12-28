import os
import time
import json
import subprocess
import argparse
import sys

RESULTS_FILE = "/home/mahanth-s/sdnproject/phase3/results/volumetric_observations.jsonl"
RAW_DIR = "/home/mahanth-s/sdnproject/phase3/calibration/raw"
os.makedirs(RAW_DIR, exist_ok=True)

def run_cmd(cmd, timeout=None):
    res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    return res.stdout.strip(), res.stderr.strip(), res.returncode

def get_h1_pid():
    stdout, _, _ = run_cmd("ps aux | grep 'mininet:h1' | grep -v grep | awk '{print $2}'")
    pid = stdout.strip()
    if not pid:
        raise RuntimeError("Could not find mininet:h1 PID. Is mininet running?")
    return pid

def get_h3_pid():
    stdout, _, _ = run_cmd("ps aux | grep 'mininet:h3' | grep -v grep | awk '{print $2}'")
    pid = stdout.strip()
    return pid

def run_experiment(scenario, rate_pps, duration_sec, run_number, h1_pid, h3_pid):
    print(f"--- Running {scenario} at {rate_pps} pps for {duration_sec}s (Run {run_number}) ---")
    
    # Capture starting file position
    start_size = 0
    if os.path.exists(RESULTS_FILE):
        start_size = os.path.getsize(RESULTS_FILE)
    
    start_ts = time.time()
    cmd = ""
    
    # Clear any previous processes
    run_cmd("pkill -9 hping3")
    run_cmd("pkill -9 -f http.server")

    if scenario == "L1_FIXED_SYN":
        cmd = f"mnexec -a {h1_pid} hping3 -S -p 80 -i u{int(1000000/rate_pps)} 10.0.0.3"
    elif scenario == "L2_RANDOM_SYN":
        cmd = f"mnexec -a {h1_pid} hping3 -S -p 80 --rand-source -i u{int(1000000/rate_pps)} 10.0.0.3"
    elif scenario == "L3_UDP":
        cmd = f"mnexec -a {h1_pid} hping3 --udp -p 53 -i u{int(1000000/rate_pps)} 10.0.0.3"
    elif scenario == "L4_HTTP":
        pass
    else:
        raise ValueError(f"Unknown scenario {scenario}")

    if scenario == "L4_HTTP":
        print("Starting HTTP server on h3...")
        run_cmd(f"mnexec -a {h3_pid} python3 -m http.server 80 >/dev/null 2>&1 &")
        time.sleep(2)
        
        script = f"""
import time
import urllib.request
import urllib.error
import concurrent.futures

rate = {rate_pps}
interval = 1.0 / rate
duration = {duration_sec}
end_time = time.time() + duration
sent = 0
success = 0
failed = 0

def fetch():
    global success, failed
    try:
        urllib.request.urlopen("http://10.0.0.3/", timeout=2)
        success += 1
    except Exception:
        failed += 1

with concurrent.futures.ThreadPoolExecutor(max_workers=max(10, int(rate * 2))) as executor:
    futures = []
    while time.time() < end_time:
        t0 = time.time()
        futures.append(executor.submit(fetch))
        sent += 1
        t1 = time.time()
        sleep_time = interval - (t1 - t0)
        if sleep_time > 0:
            time.sleep(sleep_time)
            
    concurrent.futures.wait(futures)

print(f"target_pps={{rate}}")
print(f"duration_seconds={{duration}}")
print(f"requests_attempted={{sent}}")
print(f"requests_completed={{success}}")
print(f"requests_failed={{failed}}")
print(f"achieved_pps={{success / duration:.2f}}")
"""
        with open("h1_http_script.py", "w") as f:
            f.write(script)
        cmd = f"mnexec -a {h1_pid} python3 h1_http_script.py"

    print(f"Executing: {cmd}")
    hping_proc = None
    if scenario != "L4_HTTP":
        hping_proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(duration_sec)
        hping_proc.terminate()
        hping_proc.wait()
        run_cmd("pkill -9 hping3")
    else:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        print(res.stdout)
        if res.stderr:
            print(f"STDERR: {res.stderr}")
        run_cmd("pkill -9 -f http.server")
    
    end_ts = time.time()
    print("Waiting for telemetry pipeline to flush (5s)...")
    time.sleep(5)
    
    observations = []
    if os.path.exists(RESULTS_FILE):
        with open(RESULTS_FILE, "r") as f:
            f.seek(start_size)
            for line in f:
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                    obj["experiment_metadata"] = {
                        "scenario": scenario,
                        "rate_pps": rate_pps,
                        "duration_sec": duration_sec,
                        "run_number": run_number,
                        "start_ts": start_ts,
                        "end_ts": end_ts
                    }
                    observations.append(obj)
                except Exception as e:
                    print(f"Parse error: {e}")

    output_file = os.path.join(RAW_DIR, f"{scenario}.jsonl")
    with open(output_file, "a") as f:
        for obs in observations:
            f.write(json.dumps(obs) + "\n")
            
    print(f"Recorded {len(observations)} observation windows.\n")

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("ERROR: This script must be run as root (sudo) to use mnexec.")
        sys.exit(1)
        
    print("Preflight check...")
    try:
        h1 = get_h1_pid()
        h3 = get_h3_pid()
        print(f"h1 PID: {h1}, h3 PID: {h3}")
    except RuntimeError as e:
        print(e)
        sys.exit(1)
    
    # We will test a focused matrix first to avoid extreme times
    scenarios = [
        # ("L1_FIXED_SYN", [500, 1000, 2000]),
        # ("L2_RANDOM_SYN", [500, 1000, 2000]),
        # ("L3_UDP", [500, 1000, 2000]),
        ("L4_HTTP", [10])
    ]
    
    # Clean previous raw files to start fresh
    for s, _ in scenarios:
        fpath = os.path.join(RAW_DIR, f"{s}.jsonl")
        if os.path.exists(fpath):
            os.remove(fpath)
    
    for s, rates in scenarios:
        for r in rates:
            for rep in range(1, 2):  # ONLY ONE REP FOR VALIDATION
                run_experiment(s, r, 15, rep, h1, h3)
                time.sleep(2)
                
    print("Calibration validation experiment completed.")
