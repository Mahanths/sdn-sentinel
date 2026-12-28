curl -u onos:rocks -X POST -H "Content-Type: application/json" -d '{
  "hosts": {
    "00:00:00:00:00:99/None": {
      "basic": {
        "ips": ["10.10.10.99"],
        "locations": ["of:0000000000000001/2"]
      }
    }
  }
}' http://127.0.0.1:8181/onos/v1/network/configuration
