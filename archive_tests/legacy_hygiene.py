import numpy as np
import pandas as pd
import joblib
import warnings

# Suppress sklearn warnings just for this test
warnings.filterwarnings("ignore", category=UserWarning)

model_path = "/home/mahanth-s/sdnproject/phase4/data/training/models/isolation_forest/isolation_forest.pkl"
clf = joblib.load(model_path)

FEATURES = [
    "PktLen", "IPHdrLen", "TransHdrLen", "Proto",
    "IsSYN", "IsACK", "IsRST", "IsPSH",
    "TCPWin", "TTL", "PktCount", "Dur", "FwdCount", "BwdCount",
    "Bytes", "MinLen", "MaxLen", "MeanLen",
    "VarLen", "MeanIAT", "MaxIAT", "MinIAT",
    "FwdPSH", "BwdPSH", "W_PktsPerSec", "W_BytesPerSec",
    "W_UniqueSrcIP", "W_UniqueSrcPort", "W_NewFlows",
    "W_1PktRatio", "W_SYNPerSec", "W_SYNRatio",
    "W_ACKPerSec", "W_RSTPerSec", "W_UDPPerSec", "W_ICMPPerSec",
    "W_UniqueDstPort", "W_Entropy", "W_FlowDensity", "W_ICMPRatio"
]

# Create a random feature vector matching the length
dummy = np.random.rand(1, 40)

# Evaluate using numpy (the old way)
score_np = clf.decision_function(dummy)[0]

# Evaluate using DataFrame (the new way)
df = pd.DataFrame(dummy, columns=FEATURES)
score_df = clf.decision_function(df)[0]

print("Numpy Array Score:", score_np)
print("DataFrame Score:  ", score_df)
print("Equivalent:       ", score_np == score_df)
