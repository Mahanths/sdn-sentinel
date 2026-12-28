#!/bin/bash
sudo mn -c
sudo mn --topo single,3 --mac --controller=remote,ip=127.0.0.1 > /tmp/mn.log 2>&1 &
sleep 5
sudo ./scripts/setup_mirror.sh
sudo systemctl restart telemetry-service.service
sleep 5
sudo ./scripts/verify_end_to_end.py
