import os
import sys
import json
import sqlite3

# Add brain to path so we can import things if needed
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), 'brain')))

# Re-implement admission logic here for safety to avoid firing up the whole SOCStore
def admit_host(mac: str, ip: str, env_cfg: dict, global_cfg: dict) -> bool:
    policy = env_cfg.get("admission_policy", "strict")
    
    if policy == "auto":
        return True
        
    if policy == "tag_only":
        return str(mac).startswith("de:ad:be:ef")
        
    # strict policy checks subnets
    monitored = env_cfg.get("monitored_subnets", global_cfg.get("monitored_subnets", []))
    if ip:
        try:
            import ipaddress
            ip_obj = ipaddress.ip_address(ip)
            for subnet in monitored:
                if ip_obj in ipaddress.ip_network(subnet):
                    return True
        except:
            pass
            
    # For cleanup script, if it doesn't match subnet, it's rejected.
    # (The runtime gate admits existing DB entries to allow updates, but here we want to prune)
    return False


def run_cleanup():
    db_path = "sdnsentinel.db"
    config_path = "config.json"
    
    if not os.path.exists(db_path):
        print(f"Database not found at {db_path}")
        return
        
    if not os.path.exists(config_path):
        print(f"Config not found at {config_path}")
        return
        
    with open(config_path, "r") as f:
        global_cfg = json.load(f)
        
    active_env = global_cfg.get("active_environment", "PRODUCTION")
    envs = global_cfg.get("environments", {})
    env_cfg = envs.get(active_env, {})
    
    print(f"Active Environment: {active_env}")
    print(f"Admission Policy: {env_cfg.get('admission_policy', 'strict')}")
    print(f"Monitored Subnets: {env_cfg.get('monitored_subnets', global_cfg.get('monitored_subnets', []))}")
    
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute("SELECT mac, ip FROM endpoints")
    rows = cursor.fetchall()
    
    deleted_count = 0
    for row in rows:
        mac = row["mac"]
        ip = row["ip"]
        
        # Keep switches
        if mac and mac.startswith("of:"):
            continue
            
        if not admit_host(mac, ip, env_cfg, global_cfg):
            print(f"Removing orphaned host: MAC={mac}, IP={ip}")
            cursor.execute("DELETE FROM endpoints WHERE mac = ?", (mac,))
            deleted_count += 1
            
    conn.commit()
    conn.close()
    print(f"\nCleanup complete. Removed {deleted_count} orphaned hosts.")

if __name__ == "__main__":
    run_cleanup()
