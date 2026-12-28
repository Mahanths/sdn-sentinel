import subprocess
import sys

modules = [
    "test_gate_i.py",
    "test_health_latency.py",
    "test_identity_canonical.py",
    "test_m1_repository.py",
    "test_ml_and_db.py",
    "test_onos_gating_and_tiers.py",
    "test_onos_metrics.py",
    "test_phase2_identity_regression.py",
    "test_phase3_projections.py",
    "test_phase_a_metadata.py",
    "test_policy_engine.py",
    "test_publisher_sequence.py",
    "test_ready_deadlock.py",
    "test_startup_lifecycle.py",
    "test_trust_engine.py",
    "test_version8_phases.py"
]

base = [
    "tests/test_bootstrap_architecture.py",
    "tests/test_c_python_boundaries.py",
    "tests/test_device_projection.py"
]

target = "tests/test_enforcement_safety.py"

for mod in modules:
    print(f"Testing with {mod}...")
    cmd = ["venv/bin/pytest"] + base + [f"tests/{mod}", target]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if "test_autonomous_blocking_true FAILED" in res.stdout or "FAILED tests/test_enforcement_safety.py" in res.stdout:
        print(f"FAILED when adding {mod}")
        sys.exit(1)
    else:
        print(f"PASSED with {mod}")

print("All individual additions passed.")
