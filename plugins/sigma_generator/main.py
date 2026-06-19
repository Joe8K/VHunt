import sys
sys.path.insert(0, '/opt/vhunt')
from modules.sigma_factory import ioc_to_sigma

def run(input_data: dict, config: dict) -> dict:
    try:
        ioc = input_data.get("ioc", "192.168.1.1")
        ioc_type = input_data.get("type", "ip")
        rule = ioc_to_sigma(ioc, ioc_type)
        return {"status": "ok", "rule": rule}
    except Exception as e:
        return {"status": "error", "error": str(e)}
