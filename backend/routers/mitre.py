"""V Hunt MITRE ATT&CK Router"""
from fastapi import APIRouter

router = APIRouter()

TACTICS = [
    {"id":"TA0043","name":"Reconnaissance","count":36,"techniques":["T1595","T1592","T1589","T1590","T1591","T1598"]},
    {"id":"TA0042","name":"Resource Dev.","count":18,"techniques":["T1583","T1584","T1585","T1586","T1587","T1588"]},
    {"id":"TA0001","name":"Initial Access","count":47,"techniques":["T1189","T1190","T1133","T1200","T1566","T1091","T1195","T1199"]},
    {"id":"TA0002","name":"Execution","count":39,"techniques":["T1059","T1203","T1559","T1106","T1053","T1129","T1072","T1204"]},
    {"id":"TA0003","name":"Persistence","count":51,"techniques":["T1547","T1037","T1176","T1197","T1554","T1136","T1543","T1546"]},
    {"id":"TA0004","name":"Privilege Esc.","count":33,"techniques":["T1548","T1134","T1547","T1037","T1543","T1484","T1611"]},
    {"id":"TA0005","name":"Defense Evasion","count":67,"techniques":["T1548","T1134","T1197","T1140","T1006","T1484","T1480","T1211"]},
    {"id":"TA0006","name":"Cred. Access","count":28,"techniques":["T1110","T1555","T1212","T1187","T1606","T1056","T1557","T1558"]},
    {"id":"TA0007","name":"Discovery","count":44,"techniques":["T1087","T1010","T1217","T1580","T1538","T1526","T1619","T1613"]},
    {"id":"TA0008","name":"Lateral Movement","count":22,"techniques":["T1210","T1534","T1570","T1563","T1021","T1550","T1080"]},
    {"id":"TA0009","name":"Collection","count":19,"techniques":["T1557","T1560","T1123","T1119","T1185","T1115","T1530","T1213"]},
    {"id":"TA0011","name":"C2","count":55,"techniques":["T1071","T1092","T1132","T1001","T1568","T1573","T1008","T1105"]},
    {"id":"TA0010","name":"Exfiltration","count":31,"techniques":["T1048","T1041","T1011","T1052","T1567","T1029","T1030"]},
    {"id":"TA0040","name":"Impact","count":24,"techniques":["T1485","T1486","T1491","T1498","T1499","T1489","T1490","T1529"]},
]

@router.get("/tactics")
async def get_tactics():
    return TACTICS

@router.get("/techniques/{tactic_id}")
async def get_techniques(tactic_id: str):
    tactic = next((t for t in TACTICS if t["id"] == tactic_id), None)
    if not tactic:
        from fastapi import HTTPException
        raise HTTPException(404, "Tactic not found")
    return tactic

@router.get("/coverage")
async def coverage_summary():
    total = sum(t["count"] for t in TACTICS)
    return {
        "total_observations": total,
        "tactics_covered": len(TACTICS),
        "tactics": [{"id":t["id"],"name":t["name"],"count":t["count"]} for t in TACTICS]
    }
