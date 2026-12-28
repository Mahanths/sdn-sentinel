#!/bin/bash
pids=$(lsof -t -i :5000 2>/dev/null || true)
if [ -n "$pids" ]; then
    echo "Killing processes on port 5000: $pids"
    kill -9 $pids 2>/dev/null || true
fi
pids_app=$(pgrep -f "brain/api_server.py" 2>/dev/null || true)
if [ -n "$pids_app" ]; then
    echo "Killing processes matching api_server.py: $pids_app"
    kill -9 $pids_app 2>/dev/null || true
fi
