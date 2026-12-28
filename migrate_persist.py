import re

target_file = "/home/mahanth-s/sdnproject/brain/api_server.py"
with open(target_file, "r") as f:
    content = f.read()

def extract_block(text, start_str, end_str):
    start_idx = text.find(start_str)
    if start_idx == -1: return None
    end_idx = text.find(end_str, start_idx)
    if end_idx == -1: return None
    return text[start_idx:end_idx]

# We want to replace _persist_to_sql to write trust history to SQLite
start_str = "    def _persist_to_sql(self, device_id: str, dev: Dict[str, Any]):"
end_str = "    def _delete_from_sql(self, device_id: str):"

block = extract_block(content, start_str, end_str)

new_block = """    def _persist_to_sql(self, device_id: str, dev: Dict[str, Any]):
        \"\"\"Atomic SQL Persistence (Authority -> SQL).\"\"\"
        try:
            device_id = normalize_mac(device_id)
            if not validate_mac(device_id): return
            
            # Hard Guard
            if "%" in device_id:
                logger.critical(f"🛑 SQL-BLOCK: Encoded identity rejected: {device_id}")
                return

            def _action(db):
                from sqlalchemy import text
                host = db.query(Host).filter(Host.device_id == device_id).first()
                if not host:
                    host = Host(device_id=device_id)
                    db.add(host)
                
                host.mac = dev.get("mac")
                host.vendor = dev.get("vendor", "Generic")
                host.lifecycle_state = dev.get("lifecycle_state", "initializing")
                host.enforcement_state = dev.get("enforcement_state", "normal")
                host.manual_override = bool(dev.get("manual_override", False))
                host.enforcement_locked = bool(dev.get("enforcement_locked", False))
                host.override_type = dev.get("override_type")
                host.override_timestamp = dev.get("override_timestamp")
                host.override_reason = dev.get("override_reason")
                host.trust_score = dev.get("trust_score") if dev.get("trust_score") is not None else None
                host.trust_history = json.dumps(dev.get("trust_history", []))
                host.associated_ips = json.dumps(dev.get("associated_ips", []))
                host.manual_action = dev.get("manual_action")
                host.flow_count = dev.get("flow_count", 0)
                host.packet_count = dev.get("packet_count", 0)
                host.byte_count = float(dev.get("byte_count", 0.0))
                host.validated_flows = dev.get("validated_flows", 0)
                host.version = dev.get("version", 1)
                host.port_confidence = dev.get("port_confidence", "HIGH")
                host.visibility = dev.get("visibility", "DIRECT")
                host.is_uplink = bool(dev.get("is_uplink", False))
                
                # Timestamp normalization
                if "first_seen" in dev:
                    if isinstance(dev["first_seen"], (float, int)):
                        host.first_seen = float(dev["first_seen"])
                    else:
                        try:
                            host.first_seen = float(dev["first_seen"])
                        except:
                            host.first_seen = float(time.time())
                if "last_seen" in dev:
                    if isinstance(dev["last_seen"], (float, int)):
                        host.last_seen = float(dev["last_seen"])
                    else:
                        try:
                            host.last_seen = float(dev["last_seen"])
                        except:
                            host.last_seen = float(time.time())
                else:
                    host.last_seen = float(time.time())
                    
                # Requirement 12: Write trust history if available
                if dev.get("trust_history") and len(dev["trust_history"]) > 0:
                    latest = dev["trust_history"][-1]
                    db.execute(
                        text("INSERT INTO trust_history (mac, trust_score, highest, lowest, average, version, reason, updated_at) VALUES (:mac, :score, :highest, :lowest, :average, :version, :reason, :updated_at)"),
                        {"mac": device_id, "score": latest.get("score"), "highest": latest.get("score"), "lowest": latest.get("score"), "average": latest.get("score"), "version": dev.get("version", 1), "reason": latest.get("label"), "updated_at": time.time()}
                    )
                    
                return host.version

            new_version = run_db_transaction_with_retry(_action)
            if new_version is not None:
                logger.info(f"💾 [SQL-PERSIST] {device_id} (v{new_version})")
        except Exception as e:
            logger.error(f"Persistence failed for {device_id}: {e}")

"""

if block:
    content = content.replace(block, new_block)
    with open(target_file, "w") as f:
        f.write(content)
    print("Persist migration complete.")
else:
    print("Block not found!")
