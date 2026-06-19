import sys
sys.path.insert(0, '/opt/vhunt')
from modules.stix_export import export_stix

def run(input_data: dict, config: dict) -> dict:
    try:
        bundle = export_stix(limit=input_data.get("limit", 10))
        return {"status": "ok", "objects": len(bundle.get("objects", []))}
    except Exception as e:
        return {"status": "error", "error": str(e)}
