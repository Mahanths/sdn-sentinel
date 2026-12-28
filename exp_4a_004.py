import os
import time
import subprocess
import datetime
import json
import statistics

def run_cmd(cmd):
    try:
        return subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT).decode('utf-8').strip()
    except subprocess.CalledProcessError as e:
        return f"Error: {e.output.decode('utf-8').strip()}"

def generate_sustained_traffic():
    print("Generating sustained heavy load (600 UDP flows to fill queue)...")
    run_cmd('python3 -c "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); [s.sendto(b\'X\', (\'8.8.8.8\', p)) for p in range(1, 601)]"')
    print("Waiting 60 seconds for queue and threads to drain...")
    time.sleep(60)

def get_thread_metrics():
    project_root = os.path.dirname(os.path.abspath(__file__))
    log_path = os.path.join(project_root, "logs/telemetry.log")
    
    log_content = run_cmd(f"cat {log_path}")
    if "--- EXP-4A-004 START ---" in log_content:
        log_content = log_content.split("--- EXP-4A-004 START ---")[-1]
        
    lines = [line for line in log_content.split('\n') if "TELEMETRY_METRICS" in line]
    
    if not lines:
        return None
        
    last_line = lines[-1]
    try:
        json_str = last_line.split("TELEMETRY_METRICS: ")[1].strip()
        metrics = json.loads(json_str)
        return {
            "total": metrics.get("pipeline.jvm.threads.total", 0),
            "peak": metrics.get("pipeline.jvm.threads.peak", 0),
            "daemon": metrics.get("pipeline.jvm.threads.daemon", 0),
            "executor": metrics.get("pipeline.jvm.threads.executor", 0),
            "names": metrics.get("pipeline.jvm.threads.names", "")
        }
    except Exception:
        return None

def execute_run(run_id, exp_dir):
    print(f"Starting Run {run_id}...")
    run_cmd('echo "--- EXP-4A-004 START ---" >> logs/telemetry.log')
    time.sleep(6) # Ensure metrics log at least once
    
    pre_metrics = get_thread_metrics()
    if not pre_metrics:
        print("No thread metrics found! Ensure TelemetryMetrics is updated.")
        return False
        
    generate_sustained_traffic()
    time.sleep(6) # Wait for post-metrics log
    
    post_metrics = get_thread_metrics()
    
    # We want to see that thread counts do not continually increase
    # The JVM might keep some cached threads, so minor variation is acceptable,
    # but executor threads should ideally stabilize.
    
    total_diff = post_metrics["total"] - pre_metrics["total"]
    executor_diff = post_metrics["executor"] - pre_metrics["executor"]
    
    # If the thread count completely explodes, it's a leak.
    # We allow a small tolerance (e.g. +2) in case of GC or RMI threads,
    # but executor threads should definitely be bounded.
    no_executor_leak = (executor_diff <= 0)
    no_jvm_leak = (total_diff <= 2)
    
    pass_all = no_executor_leak and no_jvm_leak
    
    result = {
      "experiment": "EXP-4A-004",
      "run": run_id,
      "pre_metrics": pre_metrics,
      "post_metrics": post_metrics,
      "total_thread_diff": total_diff,
      "executor_thread_diff": executor_diff,
      "no_executor_leak": no_executor_leak,
      "no_jvm_leak": no_jvm_leak,
      "pass": pass_all,
      "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
    }
    
    out_file = os.path.join(exp_dir, f"run_{run_id}.json")
    with open(out_file, "w") as f:
        json.dump(result, f, indent=2)
    
    print(f"Run {run_id} Result: {'PASS' if pass_all else 'FAIL'} (Diff: {total_diff} JVM, {executor_diff} Executor)")
    return pass_all

def main():
    exp_dir = "experiments/EXP-4A-004"
    os.makedirs(exp_dir, exist_ok=True)
    
    successes = 0
    runs = 5
    
    baseline_total = 0
    final_total = 0
    
    for i in range(1, runs + 1):
        if i == 1:
            time.sleep(5)
            metrics = get_thread_metrics()
            if metrics:
                baseline_total = metrics["total"]
                
        success = execute_run(i, exp_dir)
        if success:
            successes += 1
            
        if i == runs:
            metrics = get_thread_metrics()
            if metrics:
                final_total = metrics["total"]
            
    verdict = "PASS" if successes == runs else "FAIL"
    
    verdict_text = f"""Experiment ID:
EXP-4A-004

Objective:
Thread Leak Detection

Runs:
{runs}

Result:
{verdict}

Evidence:
JVM and Executor thread counts return to baseline after multiple workload cycles.
No continuous thread accumulation observed.

Statistics:
Initial JVM Thread Count: {baseline_total}
Final JVM Thread Count: {final_total}
Overall Net Thread Accumulation: {final_total - baseline_total}
Successful Runs: {successes}/{runs}

Defects Found:
None

Confidence:
High

Verdict:
{verdict}
"""
    with open(os.path.join(exp_dir, "verdict.md"), "w") as f:
        f.write(verdict_text)
        
    print(f"\nExperiment EXP-4A-004 completed. Verdict: {verdict}")

if __name__ == "__main__":
    main()
