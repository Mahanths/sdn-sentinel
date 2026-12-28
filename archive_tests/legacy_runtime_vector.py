import numpy as np
from v2_pipeline.inference_v2 import V2InferenceEngine

engine = V2InferenceEngine(base_dir="/home/mahanth-s/sdnproject")

# exact feature vector from karaf log
features = [
    6011000.0, 3.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 
    0.49908501081350853, 3005500.0, 2051316.7722221743, 4456000.0, 1555000.0, 
    6011000.0, 3005500.0, 2051316.7722221743, 4456000.0, 1555000.0, 0.0, 0.0, 
    0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 60.0, 0.0, 0.49908501081350853, 0.0, 0.0, 
    0.0, 0.0
]

res = engine.predict(features)
print(res)
