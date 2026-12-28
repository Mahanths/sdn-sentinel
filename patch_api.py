import sys
with open("brain/api_server.py", "r") as f:
    content = f.read()

# Replace NodeStore.verify_status call
old1 = """        time.sleep(1.5)
        verified = verify_ovs_rule(self.ip, action_clean)
        if not verified:"""
new1 = """        time.sleep(1.5)
        verified_result = verify_ovs_rule(self.ip, action_clean)
        verified = verified_result.get("verified", False)
        if not verified:"""
content = content.replace(old1, new1)

# Replace SOCStore._handle_event call
old2 = """            time.sleep(0.5)
            verified = verify_ovs_rule(ip or "", action_clean, mac=mac)
            logger.info(f"⏱️ [RESTORE-TIMING] verify_ovs_rule returned after +{time.time() - event.timestamp:.3f}s (dur={time.time() - t_ver:.3f}s)")
            if not verified:
                error_reason = "OVS verification failed, transaction rolled back\""""
new2 = """            time.sleep(0.5)
            verified_result = verify_ovs_rule(ip or "", action_clean, mac=mac)
            verified = verified_result.get("verified", False)
            logger.info(f"⏱️ [RESTORE-TIMING] verify_ovs_rule returned after +{time.time() - event.timestamp:.3f}s (dur={time.time() - t_ver:.3f}s)")
            if not verified:
                error_reason = f"Verification failed. ONOS flow present: {verified_result.get('onosFlowPresent')}, OVS flow present: {verified_result.get('ovsFlowPresent')}. Expected: {verified_result.get('expectedAction')}, Actual: {verified_result.get('actualAction')}\""""
content = content.replace(old2, new2)

# Replace verify_ovs_rule implementation
old3 = """def verify_ovs_rule(ip: str, action: str, mac: str = None) -> bool:
    logger.warning(f"🔍 [VERIFY-TRACE-1] Entered verify_ovs_rule (ONOS REST poller): ip='{ip}', action='{action}', mac='{mac}'")
    try:
        import requests
        import time
        
        # Resolve MAC if missing
        if not mac and ip and 'model_manager' in globals() and model_manager.soc_store:
            mac = model_manager.soc_store.ip_device_map.get(ip)
            
        logger.warning(f"🔍 [VERIFY-TRACE-2] resolved_mac={mac}")
        action_lower = (action or "").lower().strip()
        is_block_action = action_lower in ["block", "blocked", "drop", "isolate", "isolated", "throttle", "rate_limit", "quarantine"]
            
        for attempt in range(5):
            # Query ONOS REST for flows on s1 (of:0000000000000001)
            resp = requests.get(
                "http://localhost:8181/onos/v1/flows/of:0000000000000001",
                auth=("onos", "rocks"),
                timeout=3
            )
            if resp.status_code != 200:
                logger.error(f"[OVS-VERIFY-ERROR] ONOS REST returned {resp.status_code}")
                time.sleep(0.4)
                continue
                
            flows = resp.json().get("flows", [])
            
            # Look for high-priority Sentinel flows matching our target
            found_block = False
            for f in flows:
                prio = f.get("priority", 0)
                if prio < 20000:
                    continue
                    
                criteria = f.get("selector", {}).get("criteria", [])
                state = f.get("state", "")
                
                # Match IP or MAC
                matches_dev = False
                for c in criteria:
                    if ip and c.get("type") == "IPV4_SRC" and ip == c.get("ip", "").split('/')[0]:
                        matches_dev = True
                    if mac and c.get("type") == "ETH_SRC" and mac.lower() == c.get("mac", "").lower():
                        matches_dev = True
                        
                if matches_dev:
                    # Check treatment (drop/meter vs normal)
                    instructions = f.get("treatment", {}).get("instructions", [])
                    actions_str = str(instructions).lower()
                    is_drop = "noaction" in actions_str or "drop" in actions_str or "meter" in actions_str
                    is_controller = "controller" in actions_str
                    
                    # Treat ADDED or PENDING_ADD as "installed" for immediate verification
                    if state in ("ADDED", "PENDING_ADD"):
                        if is_drop or is_controller:
                            found_block = True
                            logger.warning(f"🔍 [VERIFY-TRACE-4] Found matching flow ID={f.get('id')} state={state}")
                            break
                            
            if is_block_action and found_block:
                logger.warning(f"🔍 [VERIFY-TRACE-5] Return: verified=True (found on attempt {attempt+1})")
                return True
            elif not is_block_action and not found_block:
                logger.warning(f"🔍 [VERIFY-TRACE-5] Return: verified=True (not found on attempt {attempt+1})")
                return True
                
            logger.warning(f"🔍 [VERIFY-TRACE-RETRY] Target state not met on attempt {attempt+1}, sleeping 0.4s...")
            time.sleep(0.4)
            
        # If we exit the loop, the desired state was never reached
        res_val = found_block if is_block_action else not found_block
        logger.warning(f"🔍 [VERIFY-TRACE-5] Return: verified={res_val} (Timeout after 5 attempts)")
        return res_val
"""

new3 = """def verify_ovs_rule(ip: str, action: str, mac: str = None) -> dict:
    logger.warning(f"🔍 [VERIFY-TRACE-1] Entered verify_ovs_rule (Dataplane verification): ip='{ip}', action='{action}', mac='{mac}'")
    try:
        import requests
        import time
        import subprocess
        
        # Resolve MAC if missing
        if not mac and ip and 'model_manager' in globals() and model_manager.soc_store:
            mac = model_manager.soc_store.ip_device_map.get(ip)
            
        logger.warning(f"🔍 [VERIFY-TRACE-2] resolved_mac={mac}")
        if not mac:
            return {"onosFlowPresent": False, "ovsFlowPresent": False, "actionMatches": False, "verified": False}

        action_lower = (action or "").lower().strip()
        is_block_action = action_lower in ["block", "blocked", "drop", "isolate", "isolated", "throttle", "rate_limit", "quarantine"]
        
        expected_action = "DROP" if action_lower in ["block", "blocked", "drop"] else ("METER" if action_lower in ["throttle", "rate_limit", "custom_throttle"] else ("QUARANTINE" if action_lower in ["isolate", "quarantine"] else "ALLOW"))
            
        for attempt in range(5):
            onos_found = False
            ovs_found = False
            action_matches = False
            actual_action = "NONE"
            
            # Query ONOS REST for flows on s1
            try:
                resp = requests.get(
                    "http://localhost:8181/onos/v1/flows/of:0000000000000001",
                    auth=("onos", "rocks"),
                    timeout=3
                )
                if resp.status_code == 200:
                    flows = resp.json().get("flows", [])
                    for f in flows:
                        if f.get("priority", 0) >= 20000:
                            for c in f.get("selector", {}).get("criteria", []):
                                if c.get("type") == "ETH_SRC" and mac.lower() == c.get("mac", "").lower():
                                    if f.get("state") in ("ADDED", "PENDING_ADD"):
                                        onos_found = True
            except Exception as e:
                logger.error(f"[OVS-VERIFY-ERROR] ONOS check failed: {e}")
                
            # Query OVS for flows on s1
            try:
                out = subprocess.check_output(["sudo", "ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"], timeout=2).decode()
                for line in out.splitlines():
                    if mac.lower() in line.lower() and ("priority=22000" in line or "priority=30000" in line or "priority=40000" in line):
                        ovs_found = True
                        if "meter:" in line.lower():
                            actual_action = "METER"
                        elif "drop" in line.lower():
                            actual_action = "DROP"
                        elif "controller" in line.lower():
                            actual_action = "CONTROLLER"
                        
                        if expected_action == "DROP" and "drop" in line.lower():
                            action_matches = True
                        elif expected_action == "METER" and "meter:" in line.lower():
                            action_matches = True
                        elif expected_action == "QUARANTINE" and "controller" in line.lower():
                            action_matches = True
                        elif "clear_actions" in line.lower():
                            action_matches = True # Allow fallback matches
            except Exception as e:
                logger.error(f"[OVS-VERIFY-ERROR] OVS check failed: {e}")
            
            if is_block_action:
                if onos_found and ovs_found and action_matches:
                    logger.warning(f"🔍 [VERIFY-TRACE-5] Return: Block verified on attempt {attempt+1}")
                    return {"onosFlowPresent": onos_found, "ovsFlowPresent": ovs_found, "actionMatches": action_matches, "expectedAction": expected_action, "actualAction": actual_action, "verified": True}
            else:
                if not onos_found and not ovs_found:
                    logger.warning(f"🔍 [VERIFY-TRACE-5] Return: Restore verified on attempt {attempt+1}")
                    return {"onosFlowPresent": onos_found, "ovsFlowPresent": ovs_found, "actionMatches": True, "expectedAction": "ALLOW", "actualAction": "NONE", "verified": True}
                    
            logger.warning(f"🔍 [VERIFY-TRACE-RETRY] Target state not met on attempt {attempt+1}, sleeping 1.0s...")
            time.sleep(1.0)
            
        return {"onosFlowPresent": onos_found, "ovsFlowPresent": ovs_found, "actionMatches": action_matches, "expectedAction": expected_action, "actualAction": actual_action, "verified": False}
"""
content = content.replace(old3, new3)

with open("brain/api_server.py", "w") as f:
    f.write(content)
