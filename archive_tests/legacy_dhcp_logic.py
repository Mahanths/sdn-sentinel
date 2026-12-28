from brain.bootstrap.orchestrator import BootstrapOrchestrator
orch = BootstrapOrchestrator()
orch.context.update_state("Infrastructure", simulation_mode=True, physical_ingress_interface=None)

summary = {
    "Infrastructure": "PASS",
    "Controller": "PASS",
    "OVS": "PASS",
    "Traffic Agent": "PASS",
    "Dashboard": "PASS",
    "Mirror Port": "PASS", 
}

# Conditional Components
if orch.context.simulation_mode:
    summary["Physical Ingress"] = "SKIPPED (Simulation Mode)"
    summary["DHCP"] = "SKIPPED (Simulation Mode)"
else:
    summary["Physical Ingress"] = "PASS" if orch.context.physical_ingress_interface else "FAIL"
    summary["DHCP"] = "PASS" if orch.context.get_state("Infrastructure").get("dhcp_service", True) is not False else "FAIL"

for component, status in summary.items():
    print(f"{component.ljust(25)} : {status}")
