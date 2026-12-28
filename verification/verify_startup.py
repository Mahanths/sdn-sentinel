import json
import os
import re

LOG_FILE = "/home/mahanth-s/.gemini/antigravity-ide/brain/9aee0329-4cee-49fd-888c-7ce1ea64dbac/.system_generated/tasks/task-19516.log"
REPORT_FILE = "/home/mahanth-s/sdnproject/verification/startup_report.json"

def verify_startup():
    report = {
        "status": "FAIL",
        "timestamp": None,
        "evidence": {},
        "failure_reason": []
    }

    if not os.path.exists(LOG_FILE):
        report["failure_reason"].append("Log file not found.")
        with open(REPORT_FILE, "w") as f:
            json.dump(report, f, indent=4)
        return

    with open(LOG_FILE, "r") as f:
        log_content = f.read()

    # Verify Bootsteps
    expected_steps = [
        "BOOTSTEP 0.5 BEGIN update_state BOOTING",
        "BOOTSTEP 4 BEGIN database_init",
        "BOOTSTEP 5 BEGIN migrate_db",
        "BOOTSTEP 6 BEGIN schema_compatibility_gate",
        "BOOTSTEP 7 BEGIN initialize_store",
        "BOOTSTEP 8 BEGIN update_state DISCOVERING",
        "BOOTSTEP L5 lifespan YIELDING (server ready to accept requests)"
    ]

    missing_steps = []
    for step in expected_steps:
        if step not in log_content:
            missing_steps.append(step)

    # Verify Compatibility Gate explicitly
    gate_checks = {
        "tables": "COMPATIBILITY GATE: Zero missing tables",
        "columns": "COMPATIBILITY GATE: Zero missing columns",
        "version": "COMPATIBILITY GATE: Schema version verified"
    }

    missing_gate_checks = []
    for key, text in gate_checks.items():
        if text not in log_content:
            missing_gate_checks.append(key)

    # Check for OperationalError
    if "OperationalError" in log_content:
        report["failure_reason"].append("OperationalError detected during startup.")

    if missing_steps:
        report["failure_reason"].append(f"Missing bootsteps: {missing_steps}")

    if missing_gate_checks:
        report["failure_reason"].append(f"Missing compatibility gate checks: {missing_gate_checks}")

    if not report["failure_reason"]:
        report["status"] = "PASS"
        report["evidence"] = {
            "bootsteps_verified": expected_steps,
            "gate_checks_verified": list(gate_checks.keys())
        }
        print("✅ Startup Verification Passed")
    else:
        print("❌ Startup Verification Failed")

    import datetime
    report["timestamp"] = datetime.datetime.now().isoformat()

    os.makedirs(os.path.dirname(REPORT_FILE), exist_ok=True)
    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=4)

if __name__ == "__main__":
    verify_startup()
