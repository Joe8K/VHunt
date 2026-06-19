import sys
sys.path.insert(0, '/opt/vhunt')
from modules.ai_engine import predict_novel_attack_pattern

def run(input_data: dict, config: dict) -> dict:
    try:
        result = predict_novel_attack_pattern()
        return {"status": "ok", "result": str(result)[:500]}
    except Exception as e:
        return {"status": "error", "error": str(e)}
