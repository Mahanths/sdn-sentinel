import subprocess

cmd = ["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"]
print(f"Running command: {' '.join(cmd)}")
try:
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=2)
    print("Return code:", res.returncode)
    print("Stdout:", res.stdout)
    print("Stderr:", res.stderr)
    print("Is 'permission' in stderr.lower():", "permission" in res.stderr.lower())
except Exception as e:
    print("Exception:", e)
