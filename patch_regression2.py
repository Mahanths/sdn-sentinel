with open("regression_test.sh", "r") as f:
    content = f.read()

bad = 'api_macs = {h["mac"].lower() for h in api_data.get("hosts", [])}'
good = 'api_macs = {h["mac"].lower() for h in api_data if "mac" in h}'

content = content.replace(bad, good)
with open("regression_test.sh", "w") as f:
    f.write(content)
