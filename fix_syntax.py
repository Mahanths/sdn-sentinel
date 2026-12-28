with open("brain/api_server.py", "r") as f:
    content = f.read()

bad = """from fastapi import FastAPI
from brain.volumetric_detector import detector_instance
, HTTPException, Header, Body, BackgroundTasks, Depends, WebSocket, WebSocketDisconnect, Request"""

good = """from fastapi import FastAPI, HTTPException, Header, Body, BackgroundTasks, Depends, WebSocket, WebSocketDisconnect, Request
from brain.volumetric_detector import detector_instance"""

content = content.replace(bad, good)
with open("brain/api_server.py", "w") as f:
    f.write(content)
