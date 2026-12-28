import subprocess
try:
    # Get the flows from OVS directly
    out = subprocess.check_output(["sudo", "-n", "ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"], text=True)
    print("OVS Flows:")
    for line in out.split('\n'):
        if "priority=40" in line:
            print(line.strip())
except Exception as e:
    print(f"Error: {e}")
