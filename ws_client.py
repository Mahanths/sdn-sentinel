import asyncio
import websockets
import json

async def listen():
    async with websockets.connect("ws://127.0.0.1:5000/ws") as websocket:
        print("Connected")
        while True:
            try:
                message = await asyncio.wait_for(websocket.recv(), timeout=5.0)
                data = json.loads(message)
                print(f"RCV: {data.get('type')} {data.get('data', {}).get('flow_id', '')}")
            except asyncio.TimeoutError:
                break
        print("Done")

asyncio.run(listen())
