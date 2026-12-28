import re

with open('/tmp/java_features.txt', 'r') as f:
    features = [line.strip().strip(',').strip('"') for line in f if line.strip()]

schema_lines = []
for f in features:
    schema_lines.append(f'        "{f}"')
    
replacement = '    public static final List<String> FEATURE_SCHEMA = Arrays.asList(\n' + ',\n'.join(schema_lines) + '\n    );'

with open('common-ml-core/src/main/java/org/sdnsentinel/ml/FeatureExtractor.java', 'r') as f:
    content = f.read()

new_content = re.sub(r'    public static final List<String> FEATURE_SCHEMA = Arrays\.asList\(.*?\);', replacement, content, flags=re.DOTALL)

with open('common-ml-core/src/main/java/org/sdnsentinel/ml/FeatureExtractor.java', 'w') as f:
    f.write(new_content)

print("Replaced successfully")
