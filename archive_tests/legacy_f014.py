import threading
import time
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from brain.dataset_exporter import exporter
from brain.inference_engine import SentinelInferenceEngine

def main():
    print("Testing F-014 Thread Explosion Fix...")
    
    # 1. Config exporter
    exporter.config(recording=True, session="TEST_F014")
    csv_path = "/home/mahanth-s/sdnproject/runtime_dataset/csv/test_f014.csv"
    if os.path.exists(csv_path):
        os.remove(csv_path)

    # 2. Load model
    engine = SentinelInferenceEngine()
    engine.load_models()
    
    # 3. Check thread count
    time.sleep(1) # wait for any initialization threads
    start_threads = threading.active_count()
    print(f"Initial thread count: {start_threads}")
    
    # 4. Generate batch of 2000 flows (enough to prove no threads are spawned)
    # Using 2000 to keep the test extremely fast while definitely proving it
    N_FLOWS = 2000
    dummy_features = [0.0] * 40
    batch = [dummy_features for _ in range(N_FLOWS)]
    
    print(f"Executing predict_batch for {N_FLOWS} flows...")
    engine.predict_batch(batch)
    
    # 5. Check thread count during/after
    end_threads = threading.active_count()
    print(f"Thread count immediately after predict_batch: {end_threads}")
    
    if end_threads > start_threads + 5:
        print("❌ FAILED: Thread explosion detected!")
        sys.exit(1)
    else:
        print("✅ SUCCESS: No thread explosion.")
        
    # 6. Verify queue processing
    time.sleep(2)
    stats = exporter.get_status()
    print(f"Exporter stats: written={stats['rows_written']}, failed={stats['rows_failed']}")
    
    if stats['rows_written'] != N_FLOWS:
        print(f"❌ FAILED: Expected {N_FLOWS} rows written, got {stats['rows_written']}")
        sys.exit(1)
        
    if not os.path.exists(csv_path):
        print(f"❌ FAILED: CSV file not found at {csv_path}")
        sys.exit(1)
        
    with open(csv_path, 'r') as f:
        lines = len(f.readlines())
        print(f"CSV lines: {lines}")
        if lines != N_FLOWS + 1:
            print(f"❌ FAILED: Expected {N_FLOWS+1} lines in CSV, got {lines}")
            sys.exit(1)

    print("✅ All F-014 verifications passed.")

if __name__ == "__main__":
    main()
