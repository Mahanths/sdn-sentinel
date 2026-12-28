import sys
import uvicorn
sys.path.append("brain")
import api_server

for route in api_server.app.routes:
    print(route.path, getattr(route, 'methods', ''))
