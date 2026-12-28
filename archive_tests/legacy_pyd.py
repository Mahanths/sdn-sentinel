from pydantic import BaseModel, Field
class HostProjection(BaseModel):
    mac: str
    class Config:
        extra = "allow"

kwargs = {"mac": "aa:bb:cc:dd:ee:ff", "entity_type": "physical_endpoint"}
proj = HostProjection(**kwargs)
print(proj.dict())
