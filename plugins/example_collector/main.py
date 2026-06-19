"""
Example V Hunt Collector Plugin
Implement the run() function to collect IOCs from any source.
"""

def run(input_data: dict, config: dict) -> dict:
    """
    Main plugin entry point.
    Args:
        input_data: Runtime data passed by V Hunt
        config: Plugin configuration from plugin.json
    Returns:
        dict with results
    """
    source_url = config.get("source_url", "")
    api_key = config.get("api_key", "")

    # Your collection logic here
    iocs = []

    # Example: fetch from a URL
    # import requests
    # r = requests.get(source_url, headers={"Authorization": f"Bearer {api_key}"})
    # for item in r.json():
    #     iocs.append({"type": "ip", "value": item["ip"], "confidence": 0.8})

    return {
        "status": "success",
        "iocs_collected": len(iocs),
        "iocs": iocs,
        "source": source_url
    }
