#!/bin/bash
# 1. Clean up existing backend
./kill_backend.sh

# 2. Start backend
./run_backend.sh

PID=$(cat logs/backend.pid 2>/dev/null)
if [ -z "$PID" ]; then
    PID=$(pgrep -f "brain/api_server.py")
fi
echo "Backend running with PID: $PID"

# 3. Wait for backend to start accepting requests
echo "Waiting for backend to open port 5000..."
for i in {1..30}; do
    code=$(curl -s -m 1 -o /dev/null -w "%{http_code}" http://localhost:5000/ready || echo "000")
    if [ "$code" = "503" ]; then
        echo "Port open! Ready endpoint returned HTTP $code"
        break
    fi
    sleep 1
done

# 4. Send /register_observation request in the background
echo "Sending register_observation request..."
curl -s -m 12 -X POST -H "Content-Type: application/json" \
     -d '{"mac": "ea:56:04:c1:31:3b", "ip": "10.10.10.100", "source": "tplink_observed"}' \
     http://localhost:5000/register_observation > logs/observation_response.out 2>&1 &
OBS_PID=$!

# Wait 0.5s for the request to reach the server and block the event loop
sleep 0.5

# 5. Poll /ready and measure response time
echo "Polling /ready while observation request is running..."
t0=$(date +%s.%N)
code=$(curl -s -m 5 -o /dev/null -w "%{http_code}" http://localhost:5000/ready || echo "000")
t1=$(date +%s.%N)
elapsed=$(echo "$t1 - $t0" | bc)
echo "Ready response: HTTP $code (took ${elapsed}s)"

# 6. Send USR1 signal to trigger thread dump
echo "Triggering thread dump via SIGUSR1..."
kill -USR1 $PID

# 7. Wait for background curl to finish
wait $OBS_PID 2>/dev/null || true
echo "Observation response contents:"
cat logs/observation_response.out || true
echo "Done."
