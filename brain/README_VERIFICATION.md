# Verification Steps

Please run the orchestrator in a terminal where you can type your `sudo` password:

```bash
cd /home/mahanth-s/sdnproject
sudo ./start_project.sh
```

Once it is running (you see "Dashboard listening on 8000" and the ONOS layers have booted), run the verification script in another terminal:

```bash
cd /home/mahanth-s/sdnproject
python3 verify_enforcement_chain.py
```

### Verification Scripts:

1. `verify_end_to_end_ml.py`: Injects a mocked traffic feature array to verify the machine learning model output (prediction and confidence) gets saved to the SQLite DB and synchronized correctly to the Dashboard API.
2. `verify_enforcement_chain.py`: Iterates through the 8 action types (monitor, normal, verify, block, isolate, rate_limit, unblock, restore) directly triggering the backend `POST /enforce` API, verifying ONOS `FlowRules` get installed properly, and that SQLite + Dashboard state match properly.
