import os


def physical_ingress_enabled() -> bool:
    """Return True only when operator explicitly approves attaching physical ingress NIC to OVS."""
    return os.environ.get("SENTINEL_ATTACH_PHYSICAL_INGRESS", "").strip().lower() in ("1", "true", "yes")


class DeploymentProfile:
    def __init__(self, mode: str, capture_interface: str = ""):
        self.mode = mode.lower()
        attach_physical = physical_ingress_enabled()
        
        if self.mode == "production":
            self.manage_host_network = True
            self.attach_physical_interface = attach_physical
            self.enable_nat = True
            self.enable_ip_forwarding = True
            self.auto_repair_network = True
            self.capture_interface = capture_interface
            self.ingress_interface = capture_interface
        else:
            # Development / Mininet / Testing Mode
            self.manage_host_network = True
            self.attach_physical_interface = attach_physical
            self.enable_nat = True                 # Host manages its own NAT/forwarding
            self.enable_ip_forwarding = True       # Host manages its own IP forwarding
            self.auto_repair_network = True
            self.capture_interface = "mirror0"
            self.ingress_interface = capture_interface

    def print_banner(self):
        print("====================================")
        print(f"Deployment Mode       : {self.mode.upper()}")
        print(f"Capture Interface     : {self.capture_interface}")
        print(f"Ingress Interface     : {self.ingress_interface}")
        print(f"Host NIC Managed      : {'YES' if self.attach_physical_interface else 'NO'}")
        print(f"Host Routing Managed  : {'YES' if self.enable_nat else 'NO'}")
        print(f"Host iptables Managed : {'YES' if self.enable_nat else 'NO'}")
        print(f"Auto Network Repair   : {'ENABLED' if self.auto_repair_network else 'DISABLED'}")
        print("====================================")
