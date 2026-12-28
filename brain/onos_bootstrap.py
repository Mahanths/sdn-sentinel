#!/usr/bin/env python3
import os
import requests
import time
import logging

logger = logging.getLogger(__name__)


def _resolve_onos_auth(user=None, password=None):
    u = (user if user is not None else os.environ.get("ONOS_USERNAME") or "").strip()
    p = (password if password is not None else os.environ.get("ONOS_PASSWORD") or "").strip()
    return (u, p) if (u and p) else None


REQUIRED_APPS = [
    "org.onosproject.openflow-base",
    "org.onosproject.packet",
    "org.onosproject.hostprovider",
    "org.onosproject.proxyarp",
    "org.onosproject.lldpprovider"
]

class ONOSBootstrap:
    def __init__(self, onos_ip="127.0.0.1", onos_port=8181, user=None, password=None):
        self.base_url = f"http://{onos_ip}:{onos_port}/onos/v1"
        self.auth = _resolve_onos_auth(user, password)
        self.session = requests.Session()
        if self.auth:
            self.session.auth = self.auth
        self.headers = {"Content-Type": "application/json"}

    def wait_for_rest_api(self, max_attempts=10, interval=3):
        """Hardened readiness check for ONOS REST API (Phase 7.1)."""
        if not self.auth:
            logger.error("❌ [ONOS-BOOTSTRAP] ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables.")
            return False
        logger.info(f"⏳ [ONOS-BOOTSTRAP-WAIT] Checking ONOS REST API at {self.base_url}...")
        for attempt in range(1, max_attempts + 1):
            try:
                resp = self.session.get(f"{self.base_url}/applications", timeout=2)
                if resp.status_code == 200:
                    logger.info(f"✅ [ONOS-BOOTSTRAP-READY] REST API accessible (Attempt {attempt})")
                    return True
            except Exception as e:
                logger.debug(f"[ONOS-BOOTSTRAP] Attempt {attempt} failed: {e}")
            
            logger.warning(f"⏳ [ONOS-BOOTSTRAP-WAIT] REST API not ready, retrying in {interval}s... ({attempt}/{max_attempts})")
            time.sleep(interval)
        
        logger.error("❌ [ONOS-BOOTSTRAP-FAILED] ONOS REST API timed out after 10 attempts.")
        return False

    def verify_and_fix_apps(self):
        """Checks and activates missing ONOS applications with headers and existence checks."""
        if not self.wait_for_rest_api():
            return False

        logger.info("🛠️ [ONOS-BOOTSTRAP] Validating required applications...")
        try:
            resp = self.session.get(f"{self.base_url}/applications", timeout=5)
            if resp.status_code != 200: return False

            apps_data = resp.json().get("applications", [])
            installed_apps = {app["name"] for app in apps_data}
            active_apps = {app["name"] for app in apps_data if app["state"] == "ACTIVE"}

            activated_any = False
            for app in REQUIRED_APPS:
                if app not in installed_apps:
                    logger.info(f"⏭️ [ONOS-APP-NOT-INSTALLED] Optional app missing: {app}")
                    continue
                
                if app not in active_apps:
                    logger.warning(f"⚠️ [ONOS-APP-RECOVERY] Activating: {app}")
                    # Use correct headers and endpoint (POST /active)
                    act_resp = self.session.post(
                        f"{self.base_url}/applications/{app}/active", 
                        headers=self.headers,
                        timeout=5
                    )
                    if act_resp.status_code in [200, 201]:
                        logger.info(f"✅ [ONOS-BOOTSTRAP] Successfully activated {app}")
                        activated_any = True
                    else:
                        logger.error(f"❌ [ONOS-BOOTSTRAP] Failed to activate {app}: {act_resp.status_code}")

            if activated_any:
                time.sleep(1)
            
            self.cleanup_stale_meters()
            return True
        except Exception as e:
            logger.error(f"❌ [ONOS-BOOTSTRAP] App activation failed: {e}")
            return False

    def cleanup_stale_meters(self):
        """Removes orphaned REST-created meters (B4)."""
        if not self.auth:
            logger.error("❌ [ONOS-BOOTSTRAP] ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables.")
            return
        logger.info("🛠️ [ONOS-BOOTSTRAP] Checking for stale REST meters...")
        try:
            resp = self.session.get(f"{self.base_url}/meters", timeout=5)
            if resp.status_code != 200: return
            meters = resp.json().get("meters", [])
            for m in meters:
                app_id = m.get("appId", "")
                if app_id == "org.sdnsentinel.security":
                    continue # NEVER delete Sentinel meters
                if app_id == "org.onosproject.rest" and m.get("referenceCount", 1) == 0 and m.get("packets", 1) == 0:
                    dev_id = m.get("deviceId")
                    meter_id = m.get("id")
                    logger.warning(f"⚠️ [ONOS-BOOTSTRAP] Stale meter candidate: device={dev_id} meter={meter_id} appId={app_id} referenceCount=0 packets=0")
                    del_resp = self.session.delete(f"{self.base_url}/meters/{dev_id}/{meter_id}", headers=self.headers, timeout=5)
                    if del_resp.status_code in [200, 204]:
                        logger.info(f"✅ [ONOS-BOOTSTRAP] Successfully deleted stale meter {meter_id}")
        except Exception as e:
            logger.error(f"❌ [ONOS-BOOTSTRAP] Meter cleanup failed: {e}")


    def get_active_apps_count(self):
        """Phase 7.3: Authority check for security applications."""
        if not self.auth:
            return 0
        try:
            resp = self.session.get(f"{self.base_url}/applications", timeout=5)
            if resp.status_code != 200: return 0
            apps = resp.json().get("applications", [])
            return len([a for a in apps if a["state"] == "ACTIVE" and a["name"] in REQUIRED_APPS])
        except: return 0

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    bootstrap = ONOSBootstrap()
    bootstrap.verify_and_fix_apps()
