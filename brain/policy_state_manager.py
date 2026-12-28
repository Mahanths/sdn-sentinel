import logging
import subprocess
from typing import Set, Dict, List

logger = logging.getLogger(__name__)

class PolicyStateManager:
    """
    Phase 5: Enforcement Stabilization
    Tracks inserted rules and manages rollback states to prevent duplicate DROP stacking.
    """
    def __init__(self):
        # Maps IP -> Set of chains where rules were added
        self.active_blocks: Dict[str, Set[str]] = {}
        
    def flush_all_rules(self):
        """Phase 1B: Flush all SDN Sentinel firewall rules and conntrack cache."""
        logger.info("🧹 Flushing all SDN Sentinel firewall rules...")
        for tool in ["iptables", "ip6tables"]:
            try:
                subprocess.run(["sudo", "-n", tool, "-F", "SDN_SENTINEL"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception as e:
                logger.error(f"Failed to flush {tool} SDN_SENTINEL rules: {e}")
        
        try:
            subprocess.run(["sudo", "-n", "conntrack", "-F"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            logger.info("🧹 Conntrack cache flushed.")
        except Exception:
            pass
            
        self.active_blocks.clear()
        
    def add_block_rules(self, ip: str, tag: str):
        """Add block rules avoiding duplicates."""
        chains = ["SDN_SENTINEL"]
        tool = "iptables" if "." in ip else "ip6tables"
        
        if ip not in self.active_blocks:
            self.active_blocks[ip] = set()
            
        for chain in chains:
            for flag in ["-s", "-d"]:
                # Check if we already added it
                state_key = f"{chain}_{flag}"
                if state_key in self.active_blocks[ip]:
                    continue # Prevent stacking
                    
                cmd = ["sudo", "-n", tool, "-I", chain, "1", flag, ip, "-m", "comment", "--comment", tag, "-j", "DROP"]
                try:
                    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    self.active_blocks[ip].add(state_key)
                except subprocess.CalledProcessError as e:
                    logger.error(f"Failed to add rule {state_key} for {ip}: {e}")

        # Clear active connection tracking to drop immediate existing sessions
        self._clear_conntrack(ip)

    def remove_block_rules(self, ip: str, tag: str):
        """Remove all matching rules from SDN_SENTINEL in both directions."""
        chains = ["SDN_SENTINEL"]
        tool = "iptables" if "." in ip else "ip6tables"
        
        for chain in chains:
            for flag in ["-s", "-d"]:
                # Remove until exhausted to ensure no duplicates exist from previous crashes
                count = 0
                while count < 20:
                    del_cmd = ["sudo", "-n", tool, "-D", chain, flag, ip, "-m", "comment", "--comment", tag, "-j", "DROP"]
                    try:
                        subprocess.run(del_cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        count += 1
                    except subprocess.CalledProcessError:
                        break # Rule gone
                        
        if ip in self.active_blocks:
            del self.active_blocks[ip]
            
        # Reset conntrack to restore connectivity immediately
        self._clear_conntrack(ip)

    def _clear_conntrack(self, ip: str):
        """Clear connection tracking state for an IP."""
        try:
            subprocess.run(["sudo", "-n", "conntrack", "-D", "-s", ip], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["sudo", "-n", "conntrack", "-D", "-d", ip], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as e:
            logger.debug(f"Conntrack clear failed (normal if not installed or no active conns): {e}")

# Global singleton
state_manager = PolicyStateManager()
