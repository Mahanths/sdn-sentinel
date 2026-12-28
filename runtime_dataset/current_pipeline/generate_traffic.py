import requests
import time
import subprocess
import os

def start_collection(session_type, label, attack_type):
    config = {
        "recording_enabled": True,
        "session_type": session_type,
        "traffic_label": label,
        "attack_type": attack_type
    }
    r = requests.post("http://127.0.0.1:5000/dataset/config", json=config)
    print(f"[{session_type}] Started: {r.status_code}")

def stop_collection():
    config = {
        "recording_enabled": False,
        "session_type": "BENIGN_SESSION",
        "traffic_label": "BENIGN",
        "attack_type": "NONE"
    }
    r = requests.post("http://127.0.0.1:5000/dataset/config", json=config)
    print(f"Stopped Recording: {r.status_code}")

def generate_benign():
    print("Generating Benign Traffic...")
    subprocess.run(["ping", "-c", "20", "1.1.1.1"])
    time.sleep(5)

def generate_attack():
    print("Generating Attack Traffic...")
    # Port scan to host 2
    subprocess.run(["python3", "scripts/attack_replay.py", "--attack", "scan", "--target", "10.0.0.2", "--source", "h1"])
    time.sleep(5)

if __name__ == "__main__":
    # A. Benign
    start_collection("BENIGN_SESSION", "BENIGN", "NONE")
    generate_benign()
    stop_collection()
    os.rename("runtime_dataset/csv/benign_session.csv", "runtime_dataset/current_pipeline/current_benign_session.csv")
    
    time.sleep(2)

    # B. Attack
    start_collection("ATTACK_SESSION", "ATTACK", "PORT_SCAN")
    generate_attack()
    stop_collection()
    os.rename("runtime_dataset/csv/attack_session.csv", "runtime_dataset/current_pipeline/current_attack_session.csv")
    print("Done!")
