import sys
sys.path.insert(0, '/opt/vhunt')
from modules.enrichment import enrich_ioc

def run(input_data: dict, config: dict) -> dict:
    try:
        ioc = input_data.get("ioc", "8.8.8.8")
        ioc_type = input_data.get("type", "ip")
        result = enrich_ioc(ioc, ioc_type, use_ai=False)
        return {"status": "ok", "result": result}
    except Exception as e:
        return {"status": "error", "error": str(e)}
