import re

with open("regression_test.sh", "r") as f:
    content = f.read()

content = content.replace('onos_macs = {h["mac"] for h in onos_data.get("hosts", [])}', 'onos_macs = {h["mac"].lower() for h in onos_data.get("hosts", [])}')
content = content.replace('api_macs = {h["mac"] for h in api_data.get("hosts", [])}', 'api_macs = {h["mac"].lower() for h in api_data.get("hosts", [])}')

with open("regression_test.sh", "w") as f:
    f.write(content)
