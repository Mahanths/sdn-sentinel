import re
code = open("brain/inference_engine.py").read()
match = re.search(r'def predict_vector.*?(?=def |$)', code, re.DOTALL)
if match:
    print(match.group(0))
