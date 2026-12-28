
import time
import urllib.request
import urllib.error
import concurrent.futures

rate = 10
interval = 1.0 / rate
duration = 15
end_time = time.time() + duration
sent = 0
success = 0
failed = 0

def fetch():
    global success, failed
    try:
        urllib.request.urlopen("http://10.0.0.3/", timeout=2)
        success += 1
    except Exception:
        failed += 1

with concurrent.futures.ThreadPoolExecutor(max_workers=max(10, int(rate * 2))) as executor:
    futures = []
    while time.time() < end_time:
        t0 = time.time()
        futures.append(executor.submit(fetch))
        sent += 1
        t1 = time.time()
        sleep_time = interval - (t1 - t0)
        if sleep_time > 0:
            time.sleep(sleep_time)
            
    concurrent.futures.wait(futures)

print(f"target_pps={rate}")
print(f"duration_seconds={duration}")
print(f"requests_attempted={sent}")
print(f"requests_completed={success}")
print(f"requests_failed={failed}")
print(f"achieved_pps={success / duration:.2f}")
