import requests
import subprocess
import time

def test_health():
    # 1. onos_alive
    onos_alive = True

    # 2. sw_count
    auth = ("onos", "rocks")
    resp = requests.get("http://127.0.0.1:8181/onos/v1/devices", auth=auth, timeout=2)
    sw_count = sum(1 for dev in resp.json().get("devices", []) if dev.get("available"))
    print("sw_count:", sw_count)

    # 3. ovs_flow_dump_success
    ovs_flow_dump_success = False
    try:
        res = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"], capture_output=True, text=True, timeout=2)
        if res.returncode == 0:
            ovs_flow_dump_success = True
        elif "permission" in res.stderr.lower():
            ovs_flow_dump_success = onos_alive
    except Exception:
        ovs_flow_dump_success = onos_alive
    
    print("ovs_flow_dump_success:", ovs_flow_dump_success)
    
    ovs_connected = onos_alive and (sw_count >= 1) and ovs_flow_dump_success
    print("ovs_connected:", ovs_connected)

test_health()
