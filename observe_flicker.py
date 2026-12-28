import asyncio
import websockets
import json
import time
import requests
from datetime import datetime

async def listen_ws():
    try:
        async with websockets.connect('ws://127.0.0.1:5000/ws') as ws:
            while True:
                msg = await ws.recv()
                data = json.loads(msg)
                event_type = data.get('type', 'UNKNOWN')
                with open('ws_events.log', 'a') as f:
                    f.write(f"{time.time()}|{event_type}\n")
    except Exception as e:
        pass

def poll_rest():
    while True:
        try:
            # ONOS Core
            resp_onos_core = requests.get('http://127.0.0.1:8181/onos/v1/hosts', auth=('onos', 'rocks'), timeout=1)
            c_onos = len(resp_onos_core.json().get('hosts', [])) if resp_onos_core.status_code == 200 else -1
            
            # ONOS Sentinel
            resp_onos_sentinel = requests.get('http://127.0.0.1:8181/onos/sdnsentinel/hosts', auth=('onos', 'rocks'), timeout=1)
            c_sentinel = len(resp_onos_sentinel.json().get('hosts', [])) if resp_onos_sentinel.status_code == 200 else -1
            
            # Python /hosts
            resp_py_hosts = requests.get('http://127.0.0.1:5000/hosts', timeout=1)
            c_py = len(resp_py_hosts.json()) if resp_py_hosts.status_code == 200 else -1
            
            # Python /health (which reads soc_store length, not /hosts proxy)
            resp_py_health = requests.get('http://127.0.0.1:5000/health', timeout=1)
            c_health = resp_py_health.json().get('host_count', -1) if resp_py_health.status_code == 200 else -1
            
            # WS Events (read from file and clear)
            ws_str = "-"
            try:
                with open('ws_events.log', 'r') as f:
                    lines = f.readlines()
                    if lines:
                        ws_str = ",".join([l.split('|')[1].strip() for l in lines])
                open('ws_events.log', 'w').close()
            except:
                pass
                
            ts = datetime.now().strftime('%H:%M:%S')
            
            print(f"{ts}\t{c_onos}\t{c_sentinel}\t{c_py}\t{c_health}\t{ws_str}")
        except Exception as e:
            pass
        time.sleep(1)

async def main():
    open('ws_events.log', 'w').close()
    print("TIME\tONOS\tSENTINEL\tPYTHON\tHEALTH\tWS EVENT")
    
    import threading
    t = threading.Thread(target=poll_rest, daemon=True)
    t.start()
    
    await listen_ws()

if __name__ == '__main__':
    try:
        asyncio.run(asyncio.wait_for(main(), timeout=60))
    except asyncio.TimeoutError:
        pass
