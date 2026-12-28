with open("brain/api_server.py", "r") as f:
    content = f.read()

import_line = "from fastapi import FastAPI"
content = content.replace(import_line, import_line + "\nfrom brain.volumetric_detector import detector_instance\n")

with open("brain/api_server.py", "w") as f:
    f.write(content)
