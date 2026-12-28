with open("brain/api_server.py", "r") as f:
    content = f.read()

# Remove the incorrectly placed endpoint
endpoint = '''@app.post("/volumetric/ingest")
async def ingest_volumetric_metrics(request: VolumetricIngestRequest, x_api_key: Optional[str] = Header(None)):
    if not x_api_key:
        raise HTTPException(status_code=401, detail="X-API-Key header required")
    try:
        payload = request.dict()
        detector_instance.ingest(payload)
        return {"status": "success", "message": "Volumetric data ingested (Observation Only)"}
    except Exception as e:
        logger.error(f"Error processing volumetric ingest: {e}")
        return JSONResponse(status_code=500, content={"error": "Internal server error during volumetric ingest"})
'''
content = content.replace(endpoint, "")

# Insert it before if __name__ == "__main__":
main_block = 'if __name__ == "__main__":'
content = content.replace(main_block, endpoint + '\n' + main_block)

with open("brain/api_server.py", "w") as f:
    f.write(content)
