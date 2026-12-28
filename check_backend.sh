#!/bin/bash
PID=$(cat logs/backend.pid 2>/dev/null)
if [ -n "$PID" ] && kill -0 $PID 2>/dev/null; then
    echo "Backend is running with PID $PID"
    ps -p $PID -o pid,ppid,cmd,%cpu,%mem
else
    echo "Backend is NOT running"
fi
