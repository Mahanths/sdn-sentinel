import sys, time
sys.path.insert(0, "/home/mahanth-s/sdnproject")
from brain.api_server import PipelineMetrics, compute_health_score

def test_health_states():
    print("=== Dashboard State Transistions Test ===")
    
    # State 1: Healthy Idle
    metrics = PipelineMetrics()
    metrics.ml_engine_ready = True
    metrics.ml_failing = False
    metrics.telemetry_blind = False
    score, status, fail = compute_health_score(metrics, active_forwarding=False, onos_alive=True, db_ok=True, onos_switches=1)
    print(f"1. Healthy Idle: status={status}, score={score}, fail={fail}")
    assert status == "READY"
    
    # State 2: Healthy Active
    metrics.total_processed_flows = 500
    score, status, fail = compute_health_score(metrics, active_forwarding=True, onos_alive=True, db_ok=True, onos_switches=1)
    print(f"2. Healthy Active: status={status}, score={score}, fail={fail}")
    assert status == "READY"
    
    # State 3: Active traffic with broken telemetry
    metrics.total_processed_flows = 0 # No telemetry received yet
    metrics.telemetry_blind = True # Because forwarding is active but flow=0 for >60s (this logic is usually in health_updater_loop, we just simulate the metric)
    score, status, fail = compute_health_score(metrics, active_forwarding=True, onos_alive=True, db_ok=True, onos_switches=1)
    print(f"3. Active traffic with broken telemetry: status={status}, score={score}, fail={fail}")
    assert status == "DEGRADED"
    
    # State 4: Active telemetry with broken ML
    metrics.telemetry_blind = False
    metrics.total_processed_flows = 500
    metrics.ml_failing = True
    score, status, fail = compute_health_score(metrics, active_forwarding=True, onos_alive=True, db_ok=True, onos_switches=1)
    print(f"4. Active telemetry with broken ML: status={status}, score={score}, fail={fail}")
    assert status == "DEGRADED"
    
    # State 5: ONOS Unavailable
    metrics.ml_failing = False
    score, status, fail = compute_health_score(metrics, active_forwarding=True, onos_alive=False, db_ok=True, onos_switches=1)
    print(f"5. ONOS Unavailable: status={status}, score={score}, fail={fail}")
    assert status == "CRITICAL"

    print("✅ PASS: All Health State tests passed.")

if __name__ == "__main__":
    test_health_states()
