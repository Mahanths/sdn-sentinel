import re

with open('brain/api_server.py', 'r') as f:
    content = f.read()

# Insert import
app_def = 'app = FastAPI(\n    title="Sentinel Core Analytics Platform",\n    description="Scalable Inference & Policy Coordination Hub",\n    version="6.2.0-RELEASE"\n)'
content = content.replace(app_def, app_def + '\n\nfrom volumetric_detector import detector_instance')

# Insert models
batch_req = 'class BatchPredictionRequest(BaseModel):\n    flows: List[NetworkFlow]'
new_models = '''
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
content = content.replace(batch_req, batch_req + '\n' + new_models)

# Insert endpoint before the end of file or at the end
endpoint = '''
@app.post("/volumetric/ingest")
async def ingest_volumetric_metrics(request: VolumetricIngestRequest, x_api_key: Optional[str] = Header(None)):
    if not x_api_key:
        pass 
    try:
        payload = request.dict()
        detector_instance.ingest(payload)
        return {"status": "success", "message": "Volumetric data ingested (Observation Only)"}
    except Exception as e:
        logger.error(f"Error processing volumetric ingest: {e}")
        return JSONResponse(status_code=500, content={"error": "Internal server error during volumetric ingest"})
'''
content = content + '\n' + endpoint

with open('brain/api_server.py', 'w') as f:
    f.write(content)
