import sys
import json
import logging
from pathlib import Path
from sqlalchemy import func

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).parent.parent))

from db.database import SessionLocal
from db.models import Host

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def cleanup_duplicates():
    db = SessionLocal()
    try:
        # 1. Normalize all MACs in DB first
        hosts = db.query(Host).all()
        for h in hosts:
            if h.mac:
                h.mac = h.mac.lower().strip()
        db.commit()

        # 2. Find MACs with multiple entries
        duplicates = db.query(Host.mac).filter(Host.mac != None).group_by(Host.mac).having(func.count(Host.mac) > 1).all()
        
        for (mac,) in duplicates:
            logger.info(f"🔄 Merging duplicates for MAC: {mac}")
            records = db.query(Host).filter(Host.mac == mac).all()
            
            # Prefer the record where device_id already matches MAC
            primary = next((r for r in records if r.device_id == mac), records[0])
            to_delete = [r for r in records if r.device_id != primary.device_id]
            
            # Aggregate IPs
            all_ips = set()
            def extract_ips(record):
                if not record.associated_ips: return
                try:
                    data = json.loads(record.associated_ips)
                    if isinstance(data, list): all_ips.update(data)
                    else: all_ips.add(str(data))
                except:
                    all_ips.add(str(record.associated_ips))
            
            extract_ips(primary)
            for r in to_delete:
                extract_ips(r)
                if (r.trust_score or 0) > (primary.trust_score or 0):
                    primary.trust_score = r.trust_score
                db.delete(r)
            
            primary.associated_ips = json.dumps(list(all_ips))
            primary.device_id = mac # Enforce MAC-based identity
            
        db.commit()
        logger.info("✅ Database de-duplication complete.")
    except Exception as e:
        logger.error(f"Cleanup failed: {e}")
        db.rollback()
    finally:
        db.close()

if __name__ == "__main__":
    cleanup_duplicates()
