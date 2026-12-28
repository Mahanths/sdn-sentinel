import re

with open("brain/api_server.py", "r") as f:
    content = f.read()

models = '''
class VolumetricTelemetry(BaseModel):
    queue_depth: int
    volumetric_packet_drops: int
    aggregation_keys_dropped: int
    processing_lag_ms: int

class VolumetricVictim(BaseModel):
    dst_ip: str
    packets_per_sec: int
    bytes_per_sec: int
    syn_per_sec: int
    ack_per_sec: int
    unique_src_ips: int
    unique_src_ips_capped: bool
    unique_dst_ports: int
    unique_dst_ports_capped: bool

class VolumetricIngestRequest(BaseModel):
    schema_version: int
    timestamp_ms: int
    window_ms: int
    source: str
    telemetry: VolumetricTelemetry
    victims: List[VolumetricVictim]
'''

if 'class VolumetricIngestRequest' not in content:
    # Insert after BatchPredictionRequest
    match = re.search(r'class BatchPredictionRequest\(BaseModel\):.*?flows: List\[NetworkFlow\]', content, re.DOTALL)
    if match:
        content = content[:match.end()] + '\n' + models + content[match.end():]
    else:
        print("BatchPredictionRequest not found!")

with open("brain/api_server.py", "w") as f:
    f.write(content)
