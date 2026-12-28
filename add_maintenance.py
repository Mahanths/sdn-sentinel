import re

target_file = "/home/mahanth-s/sdnproject/brain/api_server.py"
with open(target_file, "r") as f:
    content = f.read()

maintenance_endpoints = """

# ==============================================================================
# V4 Requirement 4: Expanded Dashboard Maintenance
# ==============================================================================

@app.post("/api/v1/maintenance/delete-selected")
async def maint_delete_selected(request: Request, db: Session = Depends(get_db_conn)):
    data = await request.json()
    devices = data.get("devices", [])
    deleted = 0
    with HOST_STATE_LOCK:
        for mac in devices:
            mac_clean = normalize_mac(mac)
            if mac_clean in soc_store.devices:
                del soc_store.devices[mac_clean]
                soc_store._delete_from_sql(mac_clean)
                deleted += 1
    return {"success": True, "message": f"Deleted {deleted} selected devices."}

@app.post("/api/v1/maintenance/delete-offline")
async def maint_delete_offline(db: Session = Depends(get_db_conn)):
    deleted = 0
    with HOST_STATE_LOCK:
        for mac, dev in list(soc_store.devices.items()):
            if dev.get("lifecycle_state") == "offline":
                del soc_store.devices[mac]
                soc_store._delete_from_sql(mac)
                deleted += 1
    return {"success": True, "message": f"Deleted {deleted} offline devices."}

@app.post("/api/v1/maintenance/delete-expired")
async def maint_delete_expired(db: Session = Depends(get_db_conn)):
    deleted = 0
    with HOST_STATE_LOCK:
        for mac, dev in list(soc_store.devices.items()):
            if dev.get("lifecycle_state") == "expired":
                del soc_store.devices[mac]
                soc_store._delete_from_sql(mac)
                deleted += 1
    return {"success": True, "message": f"Deleted {deleted} expired devices."}

@app.post("/api/v1/maintenance/delete-duplicates")
async def maint_delete_duplicates(db: Session = Depends(get_db_conn)):
    deleted = 0
    seen_ips = set()
    with HOST_STATE_LOCK:
        # Sort devices by trust score descending so we keep the most trusted one
        sorted_devs = sorted(soc_store.devices.items(), key=lambda x: x[1].get("trust_score", 0), reverse=True)
        for mac, dev in sorted_devs:
            ip = dev.get("primary_ip")
            if ip:
                if ip in seen_ips:
                    del soc_store.devices[mac]
                    soc_store._delete_from_sql(mac)
                    deleted += 1
                else:
                    seen_ips.add(ip)
    return {"success": True, "message": f"Deleted {deleted} duplicate devices."}

@app.post("/api/v1/maintenance/delete-historical")
async def maint_delete_historical(db: Session = Depends(get_db_conn)):
    deleted = 0
    threshold = time.time() - (86400 * 7) # 7 days
    with HOST_STATE_LOCK:
        for mac, dev in list(soc_store.devices.items()):
            if dev.get("last_seen", 0) < threshold:
                del soc_store.devices[mac]
                soc_store._delete_from_sql(mac)
                deleted += 1
    return {"success": True, "message": f"Deleted {deleted} historical devices."}

@app.post("/api/v1/maintenance/clear-cache")
async def maint_clear_cache(db: Session = Depends(get_db_conn)):
    # Clear discovery cache
    soc_store.ip_device_map.clear()
    with get_db() as conn:
        conn.execute("DELETE FROM discovery_cache") if "discovery_cache" in [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")] else None
        conn.commit()
    return {"success": True, "message": "Discovery cache cleared."}

@app.post("/api/v1/maintenance/resync")
async def maint_resync(db: Session = Depends(get_db_conn)):
    soc_store.hydrate_from_db()
    return {"success": True, "message": "Repository synchronized."}

@app.post("/api/v1/maintenance/refresh-discovery")
async def maint_refresh_discovery():
    import subprocess
    subprocess.Popen(["python3", "brain/tools/run_discovery.py"])
    return {"success": True, "message": "Discovery scan initiated."}

@app.post("/api/v1/maintenance/refresh-trust")
async def maint_refresh_trust():
    with HOST_STATE_LOCK:
        for mac, dev in soc_store.devices.items():
            if dev.get("lifecycle_state") not in ["infrastructure", "blocked", "suspicious"]:
                if dev.get("trust_score") is not None and dev.get("trust_score") < 90:
                    dev["trust_score"] += 1.0
                    dev["version"] += 1
                    soc_store._persist_to_sql(mac, dev)
    return {"success": True, "message": "Trust scores refreshed/evolved."}
"""

replacement = maintenance_endpoints + "\n@app.get(\"/network/topology\")"

content = content.replace("@app.get(\"/network/topology\")", replacement)

with open(target_file, "w") as f:
    f.write(content)
print("Maintenance endpoints added.")
