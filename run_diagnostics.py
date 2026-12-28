import sys
import unittest
from unittest.mock import patch, MagicMock

# 1. Capture BEFORE
try:
    import brain.onos_client
    from brain.onos_client import ONOSController
    before_onos_type = type(ONOSController.request)
    before_onos_id = id(ONOSController.request)
except ImportError:
    before_onos_type = "Not imported yet"
    before_onos_id = "N/A"

# 2. Run contaminating file
import tests.test_ready_deadlock

# 3. Capture AFTER
import brain.onos_client
from brain.onos_client import ONOSController
after_onos_type = type(ONOSController.request)
after_onos_id = id(ONOSController.request)

print(f"BEFORE: type={before_onos_type} id={before_onos_id}")
print(f"AFTER: type={after_onos_type} id={after_onos_id}")

client = ONOSController(enabled=True)
print(f"CLIENT: enabled={client.enabled} use_onos_api={getattr(client, 'use_onos_api', None)} auto_block={getattr(client, 'autonomous_blocking', None)}")

