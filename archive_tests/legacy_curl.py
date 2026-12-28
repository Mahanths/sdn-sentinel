import subprocess

print("Running curl via subprocess...")
res = subprocess.run(["curl", "-s", "http://localhost:5000/ready"], capture_output=True, text=True)
print("Return code:", res.returncode)
print("Stdout:", res.stdout)
print("Stderr:", res.stderr)
