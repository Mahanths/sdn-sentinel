import re

target_file = "/home/mahanth-s/sdnproject/brain/api_server.py"
with open(target_file, "r") as f:
    content = f.read()

target = """            new_health = {
                "status": overall_status,
                "health_score": overall_score,
                "control_plane": control_plane,
                "data_plane": data_plane,
                "health_state": health_score_data["state"],
                "health_breakdown": health_score_data["breakdown"],
                "overall_breakdown": overall_breakdown,
                "hard_failures": health_score_data["hard_failures"],
                "onos_connected": onos_alive,
                "ovs_connected": ovs_connected,
                "hosts_synced": endpoint_count,
                "switches": sw_count,
                "timestamp": time.time(),
                "infrastructure": sdn_state,
                "sdn_flows": getattr(model_manager, "sdn_flows", 0),
                "active_flows": getattr(model_manager, "deep_packet_flow_count", 0),
                "resources": {"""

replacement = """            try:
                import sqlite3
                pf_conn = sqlite3.connect("packet_forensics.db")
                pf_count = pf_conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0]
                pf_conn.close()
            except Exception:
                pf_count = 0

            new_health = {
                "status": overall_status,
                "health_score": overall_score,
                "control_plane": control_plane,
                "data_plane": data_plane,
                "health_state": health_score_data["state"],
                "health_breakdown": health_score_data["breakdown"],
                "overall_breakdown": overall_breakdown,
                "hard_failures": health_score_data["hard_failures"],
                "onos_connected": onos_alive,
                "ovs_connected": ovs_connected,
                "hosts_synced": endpoint_count,
                "switches": sw_count,
                "timestamp": time.time(),
                "infrastructure": sdn_state,
                "sdn_flows": getattr(model_manager, "sdn_flows", 0),
                "active_flows": pf_count,
                "resources": {"""

content = content.replace(target, replacement)

with open(target_file, "w") as f:
    f.write(content)
print("Updated health flows")
