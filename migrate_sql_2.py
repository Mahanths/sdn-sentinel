import re

target_file = "/home/mahanth-s/sdnproject/brain/api_server.py"
with open(target_file, "r") as f:
    content = f.read()

# Fix INSERT INTO endpoints
old_insert = """                            INSERT INTO endpoints (mac, ip, entity_type, trust, status, manual_action, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """, (mac, ip or None, "endpoint", new_trust, new_status, manual_action, now, now))"""

new_insert = """                            if dev.get("entity_type") in ["switch", "controller", "gateway"]:
                                conn.execute(\"\"\"
                                    INSERT INTO infrastructure (mac, ip, role, created_at, last_seen)
                                    VALUES (?, ?, ?, ?, ?)
                                \"\"\", (mac, ip or None, dev.get("entity_type"), now, now))
                            else:
                                conn.execute(\"\"\"
                                    INSERT INTO endpoints (mac, ip, trust, status, manual_action, created_at, updated_at)
                                    VALUES (?, ?, ?, ?, ?, ?, ?)
                                \"\"\", (mac, ip or None, new_trust, new_status, manual_action, now, now))"""

content = content.replace(old_insert, new_insert)

with open(target_file, "w") as f:
    f.write(content)

print("Migration step 2 complete.")
