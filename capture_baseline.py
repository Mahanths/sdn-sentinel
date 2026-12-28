import os
import json
import subprocess
import datetime
import hashlib
import re

def run_cmd(cmd, cwd=None):
    try:
        return subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT, cwd=cwd).decode('utf-8').strip()
    except subprocess.CalledProcessError as e:
        return f"Error: {e.output.decode('utf-8').strip()}"

def capture_system_versions():
    versions = {}
    project_root = os.path.dirname(os.path.abspath(__file__))
    versions["git_commit"] = run_cmd("git rev-parse HEAD", cwd=project_root)
    versions["build_timestamp"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    
    java_version = run_cmd("java -version 2>&1 | head -n 1")
    versions["java_version"] = java_version
    versions["python_version"] = run_cmd("python3 --version")
    
    # ONOS Version
    onos_ver = run_cmd("docker exec onos grep 'version' /root/onos/apache-karaf-4.2.14/system/org/onosproject/onos-api/maven-metadata-local.xml | head -n 1")
    if "Error" in onos_ver or not onos_ver:
        # fallback
        onos_ver = run_cmd("curl -s -u onos:rocks http://localhost:8181/onos/v1/system/core/version | grep -o '\"version\":\"[^\"]*\"'")
    versions["onos_version"] = onos_ver

    versions["ubuntu_version"] = run_cmd("lsb_release -d | cut -f2")
    versions["kernel_version"] = run_cmd("uname -r")
    versions["ovs_version"] = run_cmd("ovs-vsctl --version | head -n 1")
    versions["mininet_version"] = run_cmd("mn --version")
    
    with open("experiments/baseline/system_versions.json", "w") as f:
        json.dump(versions, f, indent=2)

def capture_telemetry_config():
    project_root = os.path.dirname(os.path.abspath(__file__))
    config_path = os.path.join(project_root, "telemetry-service/src/main/java/org/sdnsentinel/telemetry/TelemetryConfig.java")
    
    # Defaults
    idle_timeout = 2000
    capture_intf = "mirror0"
    
    if os.path.exists(config_path):
        with open(config_path, "r") as f:
            content = f.read()
            match = re.search(r'flowIdleTimeoutMs\s*=\s*(\d+)', content)
            if match:
                idle_timeout = int(match.group(1))
            match = re.search(r'captureInterface\s*=\s*"([^"]+)"', content)
            if match:
                capture_intf = match.group(1)

    # We also check FlowAssembler.java for executor config
    fa_path = os.path.join(project_root, "telemetry-service/src/main/java/org/sdnsentinel/telemetry/FlowAssembler.java")
    workers = 2
    queue_cap = 512
    policy = "CallerRunsPolicy"
    
    if os.path.exists(fa_path):
        with open(fa_path, "r") as f:
            content = f.read()
            # Simplistic parsing since we know it's hardcoded
            if "ThreadPoolExecutor(2, 2" in content.replace(" ", "") or "ThreadPoolExecutor(\n            2, 2" in content:
                workers = 2
            if "LinkedBlockingQueue<>(512)" in content:
                queue_cap = 512

    config = {
        "idle_timeout_ms": idle_timeout,
        "executor": {
            "workers": workers,
            "queue_capacity": queue_cap,
            "rejection_policy": policy
        },
        "model_version": "v3_frozen",
        "feature_schema": "40_features_frozen",
        "capture_interface": capture_intf
    }
    with open("experiments/baseline/telemetry_config.json", "w") as f:
        json.dump(config, f, indent=2)

def capture_environment():
    env = {
        "mininet_topology": "Custom OVS Topology (s1 + h1-h5)",
        "traffic_generators": ["hping3", "iperf3", "tcpreplay"],
        "dataset_baseline": ["CICIDS2017", "CICIDS2018"],
        "random_seed": 42
    }
    with open("experiments/baseline/environment.json", "w") as f:
        json.dump(env, f, indent=2)

def get_latest_telemetry_metrics():
    project_root = os.path.dirname(os.path.abspath(__file__))
    log_path = os.path.join(project_root, "logs/telemetry.log")
    if not os.path.exists(log_path):
        return None
    try:
        lines = run_cmd(f"grep 'TELEMETRY_METRICS:' {log_path} | tail -n 1").strip()
        if "TELEMETRY_METRICS: " in lines:
            json_str = lines.split("TELEMETRY_METRICS: ")[1]
            return json.loads(json_str)
    except:
        pass
    return None

def capture_health():
    health = {}
    health["onos_rest_api_healthy"] = run_cmd("curl -s -o /dev/null -w '%{http_code}' -u onos:rocks http://localhost:8181/onos/v1/applications") == "200"
    health["ovs_connected"] = "is_connected: true" in run_cmd("ovs-vsctl show")
    
    metrics = get_latest_telemetry_metrics()
    if metrics:
        health["executor_queue_depth"] = metrics.get("pipeline.executor.queue.depth", "unknown")
        # Check if instrumentation failures or http exceptions > 0 recently
        errs = metrics.get("pipeline.instrumentation.failure", 0)
        health["active_errors"] = (errs > 0)
    else:
        health["executor_queue_depth"] = "unknown"
        health["active_errors"] = "unknown"
    
    with open("experiments/baseline/health.json", "w") as f:
        json.dump(health, f, indent=2)

def write_baseline_json():
    files_to_hash = ["system_versions.json", "telemetry_config.json", "environment.json", "health.json"]
    hash_obj = hashlib.sha256()
    
    for fname in files_to_hash:
        fpath = os.path.join("experiments/baseline", fname)
        if os.path.exists(fpath):
            with open(fpath, "rb") as f:
                hash_obj.update(f.read())
                
    baseline_hash = hash_obj.hexdigest()

    master = {
        "experiment_id": "EXP-4A-000",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "status": "frozen",
        "baseline_hash_sha256": baseline_hash
    }
    with open("experiments/baseline/baseline.json", "w") as f:
        json.dump(master, f, indent=2)

if __name__ == "__main__":
    os.makedirs("experiments/baseline", exist_ok=True)
    capture_system_versions()
    capture_telemetry_config()
    capture_environment()
    capture_health()
    write_baseline_json()
    print("Phase 4A-0 Baseline captured successfully.")
