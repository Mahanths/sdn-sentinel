import re
import os

files = [
    "/home/mahanth-s/sdnproject/brain/onos_client.py",
    "/home/mahanth-s/sdnproject/brain/production_verify.py"
]

replacements = [
    (r"UPDATE hosts", r"UPDATE endpoints"),
    (r"FROM hosts", r"FROM endpoints"),
    (r"INTO hosts", r"INTO endpoints"),
]

for target_file in files:
    if os.path.exists(target_file):
        with open(target_file, "r") as f:
            content = f.read()

        for old, new in replacements:
            content = re.sub(old, new, content)

        with open(target_file, "w") as f:
            f.write(content)

print("Migration completed for other files.")
