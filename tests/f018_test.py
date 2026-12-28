import sys
import os

project_root = "/home/mahanth-s/sdnproject"
sys.path.insert(0, project_root)

from db.database import SessionLocal
from brain.api_server import SOCStore
from db.models import Host

def test_persistence():
    store = SOCStore()
    mac = "00:aa:bb:cc:dd:ee"
    device_id = "00:aa:bb:cc:dd:ee"
    
    dev = {
        "mac": mac,
        "trust_score": 20.0,
        "manual_action": "blocked",
        "vendor": "Generic",
        "flow_count": 0,
        "packet_count": 0,
        "byte_count": 0,
        "validated_flows": 0,
        "version": 1,
        "last_seen": 0
    }
    store.devices[device_id] = dev
    
    # Persist
    store._persist_to_sql(mac, dev)
    
    # Close / Reopen
    with SessionLocal() as db:
        host = db.query(Host).filter_by(mac=mac).first()
        print("Reconstructed Host status:", host.status)
        if host.status != "BLOCK":
            print(f"Error: expected BLOCK, got {host.status}")
            return False
            
    print("F-018 OK")
    

if __name__ == "__main__":
    test_persistence()
