import sys
with open("brain/api_server.py", "r") as f:
    content = f.read()

# Replace verify_ovs_rule signature and initial block
old1 = """        is_block_action = action_lower in ["block", "blocked", "drop", "isolate", "isolated", "throttle", "rate_limit", "quarantine"]
            
        for attempt in range(5):
            onos_found = False
            ovs_found = False
            action_matches = False
            
            # Query ONOS REST for flows on s1"""
new1 = """        is_block_action = action_lower in ["block", "blocked", "drop", "isolate", "isolated", "throttle", "rate_limit", "quarantine"]
        
        expected_action = "DROP" if action_lower in ["block", "blocked", "drop"] else ("METER" if action_lower in ["throttle", "rate_limit", "custom_throttle"] else ("QUARANTINE" if action_lower in ["isolate", "quarantine"] else "ALLOW"))
            
        for attempt in range(5):
            onos_found = False
            ovs_found = False
            action_matches = False
            actual_action = "NONE"
            
            # Query ONOS REST for flows on s1"""
content = content.replace(old1, new1)

# Replace OVS parsing block
old2 = """                for line in out.splitlines():
                    if mac.lower() in line.lower() and ("priority=22000" in line or "priority=30000" in line or "priority=40000" in line):
                        ovs_found = True
                        if "meter:" in line.lower() or "drop" in line.lower() or "clear_actions" in line.lower() or "controller" in line.lower():
                            action_matches = True"""
new2 = """                for line in out.splitlines():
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
                            action_matches = True # Allow fallback matches"""
content = content.replace(old2, new2)

# Replace return blocks
old3 = """            if is_block_action:
                if onos_found and ovs_found and action_matches:
                    logger.warning(f"🔍 [VERIFY-TRACE-5] Return: Block verified on attempt {attempt+1}")
                    return {"onosFlowPresent": onos_found, "ovsFlowPresent": ovs_found, "actionMatches": action_matches, "verified": True}
            else:
                if not onos_found and not ovs_found:
                    logger.warning(f"🔍 [VERIFY-TRACE-5] Return: Restore verified on attempt {attempt+1}")
                    return {"onosFlowPresent": onos_found, "ovsFlowPresent": ovs_found, "actionMatches": True, "verified": True}
                    
            logger.warning(f"🔍 [VERIFY-TRACE-RETRY] Target state not met on attempt {attempt+1}, sleeping 1.0s...")
            time.sleep(1.0)
            
        return {"onosFlowPresent": onos_found, "ovsFlowPresent": ovs_found, "actionMatches": action_matches, "verified": False}
    except Exception as e:
        logger.error(f"Error in verify_ovs_rule: {e}", exc_info=True)
        return {"onosFlowPresent": False, "ovsFlowPresent": False, "actionMatches": False, "verified": False}"""
new3 = """            if is_block_action:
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
    except Exception as e:
        logger.error(f"Error in verify_ovs_rule: {e}", exc_info=True)
        return {"onosFlowPresent": False, "ovsFlowPresent": False, "actionMatches": False, "expectedAction": "UNKNOWN", "actualAction": "ERROR", "verified": False}"""
content = content.replace(old3, new3)

# Replace Caller formatting string
old4 = """error_reason = f"Verification failed. ONOS flow present: {verified_result.get('onosFlowPresent')}, OVS flow present: {verified_result.get('ovsFlowPresent')}\""""
new4 = """error_reason = f"Verification failed. ONOS flow present: {verified_result.get('onosFlowPresent')}, OVS flow present: {verified_result.get('ovsFlowPresent')}. Expected: {verified_result.get('expectedAction')}, Actual: {verified_result.get('actualAction')}\""""
content = content.replace(old4, new4)

with open("brain/api_server.py", "w") as f:
    f.write(content)
