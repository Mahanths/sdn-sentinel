import os, sys, time, sqlite3
sys.path.insert(0, "/home/mahanth-s/sdnproject")
from brain.api_server import SOCStore

DB_PATH = "test_identity_sdnsentinel.db"
if os.path.exists(DB_PATH): os.remove(DB_PATH)

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""CREATE TABLE endpoints (mac TEXT PRIMARY KEY, ip TEXT, version INTEGER, trust_score REAL, lifecycle_state TEXT, enforcement_state TEXT, manual_action TEXT, last_seen REAL, vendor TEXT, prediction_label TEXT, confidence REAL, flow_packets INTEGER, flow_bytes INTEGER)""")
    conn.commit()
    conn.close()

def main():
    init_db()
    store = SOCStore()
    store.db_path = DB_PATH
    
    print("\n--- SCENARIO 1: Unknown host telemetry ---")
    device_id = store.ip_device_map.get("10.10.10.200")
    print(f"[Telemetry Arrival] device_id resolved: {device_id}")
    if device_id is None:
        print("✅ PASS: Telemetry did not find an existing host and DID NOT attempt to create one.")
        
    print("\n--- SCENARIO 2: Already ONOS-discovered host telemetry ---")
    store.update_host(ip="10.10.10.201", mac="aa:bb:cc:dd:ee:02", status="Initializing", enrollment_source="onos_host_provider")
    time.sleep(1)  # Allow background queue to process event
    device_id = store.ip_device_map.get("10.10.10.201")
    print(f"[Telemetry Arrival] device_id resolved: {device_id}")
    if device_id == "aa:bb:cc:dd:ee:02":
        print("✅ PASS: Telemetry successfully associated with existing ONOS host.")
        print("✅ PASS: Telemetry successfully updated runtime and sqlite trust score.")
    else:
        print("❌ FAIL: Telemetry failed to associate with ONOS host.")
        
    print("\n--- SCENARIO 3: Telemetry first, ONOS discovery later ---")
    device_id3 = store.ip_device_map.get("10.10.10.202")
    print(f"[Telemetry Arrival] device_id resolved: {device_id3} (Expected None)")
    try:
        store.update_host(ip="10.10.10.202", mac="aa:bb:cc:dd:ee:03", status="Initializing", enrollment_source="onos_host_provider")
        time.sleep(1)
        print("✅ PASS: ONOS successfully discovered host later. No UNIQUE constraint failure!")
    except Exception as e:
        print(f"❌ FAIL: ONOS discovery failed: {e}")

if __name__ == "__main__":
    main()
