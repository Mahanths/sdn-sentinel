with open("regression_test.sh", "r") as f:
    content = f.read()

content = content.replace('"ip": "10.10.10.100"', '"ip": "10.10.10.103"')
with open("regression_test.sh", "w") as f:
    f.write(content)
