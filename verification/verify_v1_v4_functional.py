import urllib.request
import json
import datetime
import time

REPORT_PATH = "verification/v1_v4_functional_report.json"
API_ENROLL = "http://127.0.0.1:5000/enroll-device"
API_ACTION = "http://127.0.0.1:5000/api/action"

def write_report(status, reason, evidence):
    report = {
        "status": status,
        "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
        "evidence": evidence,
        "failure_reason": reason
    }
    with open(REPORT_PATH, "w") as f:
        json.dump(report, f, indent=4)
    print(f"[{status}] V1-V4 Functional Tests - {reason}")
    print(json.dumps(report, indent=4))

def enroll_device(mac, ip):
    data = json.dumps({"mac": mac, "ip": ip, "vendor": "Test Vendor"}).encode('utf-8')
    req = urllib.request.Request(API_ENROLL, data=data, headers={'Content-Type': 'application/json'}, method='POST')
    try:
        urllib.request.urlopen(req)
        time.sleep(2)  # Wait for Reconcile Loop
    except Exception as e:
        print("Enrollment failed:", e)

def trigger_action(mac, ip, action):
    data = json.dumps({"mac": mac, "ip": ip, "action": action}).encode('utf-8')
    req = urllib.request.Request(API_ACTION, data=data, headers={'Content-Type': 'application/json'}, method='POST')
    try:
        with urllib.request.urlopen(req) as response:
            return response.status == 200
    except urllib.error.HTTPError as e:
        print(f"HTTPError: {e.code} - {e.read().decode('utf-8')}")
        return e.code == 200
    except Exception as e:
        print(f"Exception: {e}")
        return False

def main():
    mac = "aa:bb:cc:dd:ee:ff"
    ip = "10.10.10.100"
    
    enroll_device(mac, ip)
    
    evidence = {}
    failures = []
    
    # Test Block
    print("Testing block...")
    if trigger_action(mac, ip, "block"):
        evidence["block"] = "SUCCESS"
    else:
        evidence["block"] = "FAIL"
        failures.append("Block action failed")
        
    time.sleep(2)
        
    # Test Rate Limit
    print("Testing rate_limit...")
    if trigger_action(mac, ip, "rate_limit"):
        evidence["rate_limit"] = "SUCCESS"
    else:
        evidence["rate_limit"] = "FAIL"
        failures.append("Rate Limit action failed")
        
    time.sleep(2)
        
    # Test Isolate
    print("Testing isolate...")
    if trigger_action(mac, ip, "isolate"):
        evidence["isolate"] = "SUCCESS"
    else:
        evidence["isolate"] = "FAIL"
        failures.append("Isolate action failed")
        
    if failures:
        write_report("FAIL", failures, evidence)
    else:
        write_report("PASS", [], evidence)

if __name__ == "__main__":
    main()
