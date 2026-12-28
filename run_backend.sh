#!/bin/bash
nohup ./start_project.sh > logs/backend.log 2>&1 &
echo $! > logs/backend.pid
