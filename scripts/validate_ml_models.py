import time
import subprocess
import os
import re
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')
logger = logging.getLogger(__name__)

ATTACKS = [
    {
        "name": "DoS SYN Flood (hping3)",
        "cmd": "hping3 -c 10000 -k -i u100 -S -p 80 10.0.0.2",
        "expected": "Attack"
    },
    {
        "name": "UDP Flood (hping3)",
        "cmd": "hping3 -c 10000 -k -i u100 --udp -p 80 10.0.0.2",
        "expected": "Attack"
    },
    {
        "name": "ICMP Flood (hping3)",
        "cmd": "hping3 -c 10000 -k -i u100 -1 10.0.0.2",
        "expected": "Attack"
    },
    {
        "name": "Port Scan (nmap)",
        "cmd": "nmap -sS -p 1-1000 -T4 10.0.0.2",
        "expected": "Attack"
    },
    {
        "name": "Benign HTTP",
        "cmd": "for i in {1..20}; do curl -s --connect-timeout 1 http://10.0.0.3:8080 > /dev/null; done",
        "expected": "Normal"
    },
    {
        "name": "Benign Ping",
        "cmd": "ping -c 20 -i 0.1 10.0.0.3",
        "expected": "Normal"
    }
]

def get_pid(node_name):
    try:
        pid = subprocess.check_output(f"ps aux | grep 'mininet:{node_name}' | grep -v grep | awk '{{print $2}}'", shell=True).decode().strip()
        if not pid:
            raise ValueError(f"Could not find PID for {node_name}")
        return pid.split('\n')[0]
    except Exception as e:
        logger.error(f"Failed to get PID for {node_name}: {e}")
        return None

def run_command(node_name, cmd, bg=False):
    pid = get_pid(node_name)
    if not pid:
        return None
    
    full_cmd = f"mnexec -a {pid} bash -c '{cmd}'"
    if bg:
        return subprocess.Popen(full_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    else:
        return subprocess.run(full_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

def parse_last_trace():
    trace_pattern = re.compile(
        r'\[PIPELINE_TRACE\] ML Prediction -> flowId=(.*?), featuresExtracted=\[.*?\], class=\d+ \((.*?)\), confidence=(.*?), rawAnomalyScore=(.*?), normAnomalyScore=(.*?), outlier=(.*?), latency='
    )
    
    last_traces = {}
    try:
        with open('/tmp/telemetry-service.log', 'r') as f:
            lines = f.readlines()
            for line in lines:
                match = trace_pattern.search(line)
                if match:
                    flowId = match.group(1)
                    pred_class = match.group(2)
                    confidence = float(match.group(3))
                    raw_anomaly = float(match.group(4))
                    norm_anomaly = float(match.group(5))
                    last_traces[flowId] = {
                        "prediction": pred_class,
                        "confidence": confidence,
                        "raw_anomaly": raw_anomaly,
                        "norm_anomaly": norm_anomaly
                    }
        return last_traces
    except Exception as e:
        logger.error(f"Failed to read log: {e}")
        return {}

def main():
    logger.info("Starting ML Detection Validation Matrix...")
    results = []
    
    for attack in ATTACKS:
        logger.info(f"Running {attack['name']}...")
        
        # Clear log to only see recent traces
        os.system("truncate -s 0 /tmp/telemetry-service.log")
        
        proc = run_command("h1", attack["cmd"], bg=True)
        time.sleep(10) # Wait for attack to generate traffic
        
        if proc:
            proc.terminate()
            
        logger.info("Waiting 3s for flow idle timeout and ML evaluation...")
        time.sleep(3)
        
        traces = parse_last_trace()
        
        if not traces:
            results.append([attack['name'], attack['expected'], "NO EVAL", "-", "-", "-", "❌"])
            continue
            
        # Just grab the last evaluated flow's result
        last_flow = list(traces.values())[-1]
        
        predicted = last_flow["prediction"]
        confidence = f"{last_flow['confidence'] * 100:.2f}%"
        raw_anomaly = f"{last_flow['raw_anomaly']:.4f}"
        norm_anomaly = f"{last_flow['norm_anomaly']:.4f}"
        passed = "✅" if predicted == attack["expected"] else "❌"
        
        results.append([attack["name"], attack["expected"], predicted, confidence, raw_anomaly, norm_anomaly, passed])
        
    print("\n--- Phase 9A: ML Detection Validation Results ---\n")
    print(f"{'Attack Type':<25} | {'Expected':<10} | {'Predicted':<10} | {'Confidence':<10} | {'Raw Anom':<10} | {'Norm Anom':<10} | {'Pass'}")
    print("-" * 95)
    for row in results:
        print(f"{row[0]:<25} | {row[1]:<10} | {row[2]:<10} | {row[3]:<10} | {row[4]:<10} | {row[5]:<10} | {row[6]}")
    print("\n")

if __name__ == "__main__":
    main()
