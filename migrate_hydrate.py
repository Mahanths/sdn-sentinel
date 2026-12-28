import re

target_file = "/home/mahanth-s/sdnproject/brain/api_server.py"
with open(target_file, "r") as f:
    content = f.read()

# I will replace the entire hydrate_from_db function up to the deduplication part
# because it's simpler and more robust.

def extract_block(text, start_str, end_str):
    start_idx = text.find(start_str)
    if start_idx == -1: return None
    end_idx = text.find(end_str, start_idx)
    if end_idx == -1: return None
    return text[start_idx:end_idx]

start_str = "    def hydrate_from_db(self):"
end_str = "                # Startup deduplication by MAC in memory"

block = extract_block(content, start_str, end_str)

new_block = """    def hydrate_from_db(self):
        \"\"\"Recover authoritative state from SQL (Recovery Only).\"\"\"
        global IDENTITY_REBUILD_IN_PROGRESS
        with HOST_STATE_LOCK:
            IDENTITY_REBUILD_IN_PROGRESS = True
            try:
                with get_db() as conn:
                    # Hydrate Endpoints
                    hosts = conn.execute("SELECT * FROM endpoints").fetchall()
                    count = 0
                    for h in hosts:
                        device_id = normalize_mac(h["mac"])
                        if not validate_mac(device_id):
                            continue
                            
                        ips = [h["ip"]] if h["ip"] else []
                        entity_type = "endpoint"
                            
                        db_manual = h["manual_action"]
                        dev_trust = h["trust"]
                        
                        if db_manual == "blocked":
                            enforce_st = "blocked"
                            life_st = "blocked"
                        elif db_manual == "isolated":
                            enforce_st = "isolate"
                            life_st = "isolate"
                        else:
                            enforce_st = "normal"
                            if dev_trust is None:
                                life_st = "initializing"
                            elif dev_trust < 30:
                                enforce_st = "blocked"
                                life_st = "blocked"
                            elif dev_trust < 45:
                                enforce_st = "isolate"
                                life_st = "isolate"
                            elif dev_trust < 60:
                                enforce_st = "rate_limit"
                                life_st = "rate_limit"
                            else:
                                life_st = "monitor"

                        dev = normalize_host_schema({
                            "device_id": device_id,
                            "mac": h["mac"],
                            "vendor": h["vendor"] or "Generic",
                            "os": h["os"] or "Unknown",
                            "trust_score": dev_trust,
                            "lifecycle_state": life_st,
                            "enforcement_state": enforce_st,
                            "trust_state": "very_low" if dev_trust is not None and dev_trust < 20 else ("low" if dev_trust is not None and dev_trust < 50 else ("medium" if dev_trust is not None and dev_trust < 80 else "high")),
                            "manual_override": db_manual is not None,
                            "packet_count": int(h["packet_count"] or 0),
                            "byte_count": float(h["byte_count"] or 0.0),
                            "flow_count": int(h["flow_count"] or 0),
                            "validated_flows": int(h["flow_count"] or 0),
                            "associated_ips": ips,
                            "version": 1,
                            "first_seen": h["created_at"] or time.time(),
                            "last_seen": h["updated_at"] or time.time(),
                            "created_at": utc_now_str(),
                            "dirty": False,
                            "alias": h["alias"] if "alias" in h.keys() else None,
                            "owner": h["owner"] if "owner" in h.keys() else None,
                            "tag": h["tag"] if "tag" in h.keys() else None,
                            "notes": h["notes"] if "notes" in h.keys() else None,
                            "favorite": bool(h["favorite"]) if "favorite" in h.keys() and h["favorite"] else False,
                            "pinned": bool(h["pinned"]) if "pinned" in h.keys() and h["pinned"] else False,
                            "hostname": h["hostname"] if "hostname" in h.keys() else None
                        })
                        dev["entity_type"] = entity_type
                        dev["status"] = compute_status_from_trust(dev_trust, h["manual_action"])
                        dev["manual_action"] = h["manual_action"]
                        
                        # Requirement 12: Load Trust History
                        t_hist = conn.execute("SELECT score, label, timestamp FROM trust_history WHERE mac=? ORDER BY timestamp DESC LIMIT 100", (device_id,)).fetchall()
                        dev["trust_history"] = [{"score": r[0], "label": r[1], "timestamp": r[2]} for r in t_hist]
                        
                        self.devices[device_id] = dev
                        for ip in ips:
                            self.ip_device_map[ip] = device_id
                        count += 1
                        
                    # Hydrate Infrastructure
                    infra = conn.execute("SELECT * FROM infrastructure").fetchall()
                    for h in infra:
                        device_id = normalize_mac(h["mac"])
                        if not validate_mac(device_id): continue
                        ips = [h["ip"]] if h["ip"] else []
                        dev = normalize_host_schema({
                            "device_id": device_id,
                            "mac": h["mac"],
                            "vendor": h["vendor"] or "Generic",
                            "trust_score": 100.0,
                            "lifecycle_state": "infrastructure",
                            "enforcement_state": "normal",
                            "entity_type": h["role"],
                            "status": "Trusted",
                            "first_seen": h["created_at"] or time.time(),
                            "last_seen": h["last_seen"] or time.time(),
                            "associated_ips": ips
                        })
                        dev["entity_type"] = h["role"]
                        self.devices[device_id] = dev
                        for ip in ips:
                            self.ip_device_map[ip] = device_id
                        count += 1

"""
if block:
    content = content.replace(block, new_block)
    with open(target_file, "w") as f:
        f.write(content)
    print("Hydration migration complete.")
else:
    print("Could not find block.")
