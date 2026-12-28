import sys, json, os, time
from brain.inference_engine import SentinelInferenceEngine

def main():
    engine = SentinelInferenceEngine(base_dir="/home/mahanth-s/sdnproject/ml_training_v2")
    engine.load_models()

    # Simulate payload from Java with 80+ keys
    payload = {
        "Fwd Packet Length Mean": 50.0,
        "Fwd Pkt Len Mean": 50.0,
        "Bwd IAT Std": 0.0,
        "Flow Bytes/s": 200.0,
        "Flow Byts/s": 200.0,
        "Pkt Len Min": 50.0,
        "Pkt Len Var": 0.0,
        "Fwd Seg Size Avg": 50.0,
        "Fwd IAT Total": 1.0,
        "Fwd IAT Tot": 1.0,
        "Fwd Seg Size Min": 50.0,
        "Fwd IAT Mean": 1.0,
        "Fwd Packet Length Max": 50.0,
        "Fwd Pkt Len Max": 50.0,
        "Fwd Packet Length Std": 0.0,
        "Fwd Pkt Len Std": 0.0,
        "Subflow Fwd Packets": 2.0,
        "Pkt Len Max": 50.0,
        "Fwd IAT Min": 1.0,
        "Pkt Size Avg": 50.0,
        "Subflow Bwd Bytes": 100.0,
        "Fwd IAT Max": 1.0,
        "Flow Pkts/s": 4.0,
        "Bwd IAT Max": 1.0,
        "Packet Length Mean": 50.0,
        "Flow IAT Std": 0.0,
        "Bwd IAT Tot": 1.0,
        "Flow IAT Mean": 0.25,
        "Bwd Pkts/s": 2.0,
        "Init Bwd Win Byts": 0.0,
        "Bwd Packet Length Mean": 50.0,
        "Bwd Pkt Len Mean": 50.0,
        "Fwd Packets/s": 2.0,
        "Fwd Pkts/s": 2.0,
        "Bwd IAT Min": 1.0,
        "Init Fwd Win Byts": 0.0,
        "Packet Length Std": 0.0,
        "Bwd Packet Length Std": 0.0,
        "Subflow Fwd Bytes": 100.0,
        "Fwd IAT Std": 0.0,
        "Fwd Header Len": 40.0,
        "Bwd IAT Mean": 1.0,
        "TotLen Bwd Pkts": 100.0,
        "Bwd Seg Size Avg": 50.0,
        "Fwd Packet Length Min": 50.0,
        "Bwd Pkt Len Max": 50.0,
        "Bwd Packet Length Min": 50.0,
        
        # some random extra keys
        "Garbage Key": 999.0
    }
    
    print(f"Total keys sent by Java simulator: {len(payload)}")
    
    # Track the pipeline steps inside our script manually to print evidence
    flow_dict = {}
    feature_array = []
    for feat in engine.preprocessor.feature_list:
        if feat in payload:
            flow_dict[feat] = payload[feat]
            feature_array.append(payload[feat])
            
    print(f"Keys extracted by preprocessor logic: {len(feature_array)}")
    
    # Now run the actual inference_engine
    result = engine.predict_vector(payload)
    print("Inference Result:", result)

if __name__ == "__main__":
    main()
