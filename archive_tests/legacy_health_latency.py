import subprocess
import time
import requests
import sys
import os

def main():
    port = 5055
    print(f"Starting API server on port {port}...")
    
    # Run API server with temporary environment/config if needed
    env = dict(os.environ)
    env["API_PORT"] = str(port)
    env["API_HOST"] = "127.0.0.1"
    
    process = subprocess.Popen(
        [sys.executable, "brain/api_server.py"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
    
    # Wait for server to come up
    time.sleep(3.0)
    
    endpoints = ["/healthz", "/ready", "/health", "/sdn/status"]
    url_base = f"http://127.0.0.1:{port}"
    
    print("\nMeasuring response times (5 requests each):")
    passed = True
    for endpoint in endpoints:
        print(f"\nEndpoint: {endpoint}")
        latencies = []
        for i in range(5):
            start = time.time()
            try:
                resp = requests.get(url_base + endpoint, timeout=2.0)
                duration_ms = (time.time() - start) * 1000.0
                latencies.append(duration_ms)
                print(f"  Request {i+1}: {resp.status_code} - {duration_ms:.2f} ms")
            except Exception as e:
                print(f"  Request {i+1}: Failed ({e})")
                passed = False
        
        if latencies:
            avg_latency = sum(latencies) / len(latencies)
            max_latency = max(latencies)
            print(f"  Average Latency: {avg_latency:.2f} ms")
            print(f"  Max Latency: {max_latency:.2f} ms")
            if avg_latency > 5.0:
                print(f"  ⚠️ Warning: Average latency {avg_latency:.2f} ms is > 5 ms target")
            else:
                print("  ✅ Under 5 ms target!")
    
    # Clean up
    print("\nStopping API server...")
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        
    if not passed:
        print("❌ Latency test failed to complete successfully.")
        sys.exit(1)
    else:
        print("✅ Latency verification complete.")

if __name__ == "__main__":
    main()
