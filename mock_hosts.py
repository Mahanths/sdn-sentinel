import requests
import json

data = {
  "hosts": [
    {
      "mac": "00:00:00:00:00:99",
      "ip": "10.10.10.99",
      "currentState": "TRUSTED",
      "finalTrust": 90.5
    }
  ]
}

# The actual mock is useless because /hosts proxies to ONOS.
