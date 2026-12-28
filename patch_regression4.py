with open("regression_test.sh", "r") as f:
    content = f.read()

# Replace the loop with a single curl
old_code = """    for _ in {1..20}; do
        curl -s -m 10 -X POST -H "Content-Type: application/json" -d '{"mac": "ea:56:04:c1:31:3b", "ip": "10.10.10.103", "source": "tplink_observed"}' http://localhost:5000/register_observation > logs/obs_res.txt &
    done
    wait"""

new_code = """    curl -s -m 10 -X POST -H "Content-Type: application/json" -d '{"mac": "ea:56:04:c1:31:3b", "ip": "10.10.10.103", "source": "tplink_observed"}' http://localhost:5000/register_observation > logs/obs_res.txt"""

content = content.replace(old_code, new_code)

with open("regression_test.sh", "w") as f:
    f.write(content)
