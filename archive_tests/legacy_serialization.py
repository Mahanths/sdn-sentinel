import sys
import os
import json
import math
sys.path.append("/home/mahanth-s/sdnproject")
from brain.api_server import NetworkFlow, SafeJSONEncoder

def test():
    # Simulate traffic_agent.py output
    raw_features = {
        "Flow Duration": 12345.6,
        "Flow Byts/s": 0.0,
        "NaN_Feature": float('nan'),
        "Inf_Feature": float('inf'),
        "Set_Feature": {1, 2, 3}
    }
    
    # traffic_agent.py handles NaN/Inf before serialization
    for k, v in raw_features.items():
        if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
            raw_features[k] = 0.0
            
    payload = {
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "mac": "aa:bb:cc:dd:ee:ff",
        "features": raw_features
    }
    
    # traffic_agent uses json.dumps
    json_str = json.dumps(payload, cls=SafeJSONEncoder)
    
    # api_server uses Pydantic
    try:
        parsed = NetworkFlow.parse_raw(json_str)
        print("SUCCESS")
        print(parsed.features)
    except Exception as e:
        print("FAIL", e)

test()
