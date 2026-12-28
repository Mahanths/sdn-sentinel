#!/bin/bash
echo "=== Python Processes ==="
ps -ef | grep -E "python3|uvicorn" | grep -v grep

echo "=== Port 5000 Listener ==="
lsof -i :5000

echo "=== Port 5173 Listener ==="
lsof -i :5173
