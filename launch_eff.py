import os
import subprocess
import sys

print("Running effectiveness test...")
with open("/tmp/eff.txt", "w") as f:
    subprocess.Popen(
        ["python3", "verification/enforcement/verify_enforcement_effectiveness.py"],
        stdout=f, stderr=f
    )
print("Launched.")
