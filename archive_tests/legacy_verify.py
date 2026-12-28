import sys
import subprocess

expected_action = "QUARANTINE"
mac = "00:CC:DD:EE:FF:06"
action_matches = False
actual_action = "NONE"
ovs_found = False
out = subprocess.check_output(["sudo", "ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"]).decode()

for line in out.splitlines():
    if mac.lower() in line.lower() and ("priority=22000" in line or "priority=30000" in line or "priority=40000" in line or "priority=50000" in line):
        ovs_found = True
        print(f"Matched line: {line.strip()}")
        if "meter:" in line.lower():
            actual_action = "METER"
        elif "drop" in line.lower():
            actual_action = "DROP"
        elif "controller" in line.lower():
            actual_action = "CONTROLLER"
        
        if expected_action == "DROP" and "drop" in line.lower():
            action_matches = True
        elif expected_action == "METER" and "meter:" in line.lower():
            action_matches = True
        elif expected_action == "QUARANTINE" and ("controller" in line.lower() or "drop" in line.lower()):
            action_matches = True
        elif "clear_actions" in line.lower():
            action_matches = True
            
print(f"ovs_found={ovs_found}, actual_action={actual_action}, action_matches={action_matches}")
