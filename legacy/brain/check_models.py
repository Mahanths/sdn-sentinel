import joblib
import warnings

def check():
    warnings.simplefilter('always')
    print("Loading scaler...")
    scaler = joblib.load('/home/mahanth-s/sdnproject/brain/models_v2/scaler_v2.pkl')
    print("Scaler loaded!")

if __name__ == "__main__":
    check()
