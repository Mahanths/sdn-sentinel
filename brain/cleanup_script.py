import re
import sys

def remove_reconcile():
    with open("api_server.py", "r") as f:
        content = f.read()
    
    # Remove reconcile_onos_flows
    start = content.find("def reconcile_onos_flows():")
    if start != -1:
        end = content.find("def ", start + 10)
        # Find next def which is def migrate_trust_scores() or similar?
        # Actually it's def ... wait, let's just use regex.
        pass

    # A better way is to delete by line ranges using python.
    with open("api_server.py", "r") as f:
        lines = f.readlines()
        
    with open("api_server.py", "w") as f:
        skip = False
        for i, line in enumerate(lines):
            if "def reconcile_onos_flows():" in line:
                skip = True
            if skip and line.startswith("def ") and "reconcile_onos_flows" not in line:
                skip = False
            
            if "GLOBAL_INVALID_MACS =" in line:
                continue
            if "in GLOBAL_INVALID_MACS" in line:
                continue
                
            if not skip:
                f.write(line)

def cleanup_onos_client():
    with open("onos_client.py", "r") as f:
        lines = f.readlines()
        
    funcs_to_delete = [
        "def quarantine_ip", "def block_ip", "def isolate_ip", 
        "def rate_limit_ip", "def allow_ip", "def _push_flow_rule",
        "def _remove_flow_rule", "def _check_priority_collision", 
        "def _verify_ovs_sync", "def _verify_ovs_meter_removed", 
        "def _push_meter", "def _remove_meter", "def install_default_normal_flow"
    ]
    
    with open("onos_client.py", "w") as f:
        skip = False
        for line in lines:
            if any(line.startswith(f"    {func}") for func in funcs_to_delete):
                skip = True
            
            if skip and line.startswith("    def ") and not any(line.startswith(f"    {func}") for func in funcs_to_delete):
                skip = False
                
            if not skip:
                f.write(line)

remove_reconcile()
cleanup_onos_client()
print("Cleanup complete.")
